#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
artdump.py v2 —— 360 函数抽取壳 / Android 16 / 不注入版 ArtMethod + CodeItem dump
================================================================================
v1 的毛病：对全部匿名段做 4 字节步进扫池，纯 Python 在 1GB 内存上要几亿次
迭代，手机上每轮几分钟，40 轮根本跑不完。v2 改成「定点读」：

  1) 在 dalvik / ashmem 段前 512KB 自校准 ArtMethod 数组
     （穷举 stride + 字段位，找 method_idx 严格 +1 的连续窗口，不写死 Android 16 偏移）
  2) 固定 (stride, idx_field) 全段滑窗，恢复 method_idx -> 候选 code_off 字段
  3) 对每个候选 off，在已知段基址上直接读 16 字节 code_item 头验证，
     命中就读出 insns_size*2 的真实指令
  4) 每轮 am start 一个 Activity 逼壳懒解密，跨轮累积命中

全程 root 读 /proc/pid/mem：不注入 agent、不开端口、不加载 so、不碰 frida 检测面。

产物（out 目录）：
  ins_records.jsonl   ★ method_idx + code_off + ins_base64 —— 回填用
  artmethods.tsv      ArtMethod 自校准结果
  codeitem_pool.idx   命中的真实 code_item
  report.txt          覆盖率与判据
"""
import os, re, sys, struct, hashlib, base64, json, time, subprocess

STRIDES = (32, 40, 48, 56, 64, 24, 28, 36, 44)
MAX_IDX = 800000
MAX_SEG = 64 * 1024 * 1024


def u16(b, o): return struct.unpack_from('<H', b, o)[0]
def u32(b, o): return struct.unpack_from('<I', b, o)[0]


def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=20).stdout
    except Exception:
        return b''


def get_pid(pkg):
    v = sh('pidof ' + pkg).split()
    if v:
        return int(v[0])
    for l in sh('ps -A').decode('utf8', 'replace').splitlines():
        if l.rstrip().endswith(pkg):
            try: return int(l.split()[1])
            except Exception: pass
    return None


def get_activities(pkg):
    out = sh("dumpsys package %s | grep -oE '%s/[A-Za-z0-9_.$]+'" %
             (pkg, re.escape(pkg)))
    acts = []
    for l in out.decode('utf8', 'replace').splitlines():
        a = l.strip()
        if a and a not in acts:
            acts.append(a)
    return acts


def read_maps(pid):
    segs = []
    for l in open('/proc/%d/maps' % pid).read().splitlines():
        p = l.split(None, 5)
        if len(p) < 2 or 'r' not in p[1]:
            continue
        path = p[5].strip() if len(p) > 5 else ''
        a, b = p[0].split('-')
        s, e = int(a, 16), int(b, 16)
        if e <= s or e - s > 128 * 1024 * 1024:
            continue
        if '[stack]' in path or '[vvar]' in path or '[vectors]' in path:
            continue
        if re.search(r'\.(so|oat|vdex|odex|art|apk|jar|ttf|pak|bin|db|dex)(\s|$)', path, re.I):
            continue
        if path.startswith('/system/') or path.startswith('/apex/') or path.startswith('/data/app/'):
            continue
        # /dev/ashmem/dalvik-* 是 ART 的 dex/CodeItem 常见落点，必须保留
        segs.append((s, e, path))
    return segs


def read_mem(fd, start, size):
    try:
        b = os.pread(fd, size, start)
        if len(b) == size:
            return b
    except OSError:
        pass
    out = bytearray()
    off, step = start, 1 << 20
    while off < start + size:
        n = min(step, start + size - off)
        try:
            c = os.pread(fd, n, off)
            if len(c) < n: c += b'\0' * (n - len(c))
        except OSError:
            c = b'\0' * n
        out += c
        off += n
    return bytes(out)


def probe(buf):
    """前 512KB 找 (stride, idx_field)：method_idx 严格 +1 连续 >=16。
    同时统计哪些字段值像 dex 内偏移，作为候选 code_off 字段。"""
    lim = min(len(buf), 512 * 1024)
    res = []
    for st in STRIDES:
        nf = st // 4
        for start in (0, 4):
            for fi in range(nf):
                p = start; prev = None; run = 0; fh = [0] * nf
                while p + st <= lim:
                    v = u32(buf, p + fi * 4)
                    if v < MAX_IDX and (prev is None or v - prev == 1):
                        run += 1; prev = v
                        for k in range(nf):
                            if k != fi:
                                x = u32(buf, p + k * 4)
                                if 0x70 <= x < MAX_SEG: fh[k] += 1
                        p += st
                    else:
                        if run >= 16:
                            offs = [k for k in range(nf) if k != fi and fh[k] >= run // 4]
                            res.append((run, st, fi, offs[:4]))
                        run = 0; prev = None; fh = [0] * nf; p += st
                if run >= 16:
                    offs = [k for k in range(nf) if k != fi and fh[k] >= run // 4]
                    res.append((run, st, fi, offs[:4]))
    res.sort(key=lambda x: -x[0])
    return res


def recover(buf, st, fi, offs):
    """固定 (stride, idx_field) 全段滑窗，返回 {method_idx: [(field_idx, off)]}"""
    out = {}
    for start in range(0, st, 4):
        p = start; prev = None
        while p + st <= len(buf):
            v = u32(buf, p + fi * 4)
            if v < MAX_IDX and (prev is None or v - prev == 1):
                c = [(k, u32(buf, p + k * 4)) for k in offs]
                c = [(k, x) for k, x in c if 0x70 <= x < MAX_SEG]
                if c: out[v] = c
                prev = v; p += st
            else:
                prev = None; p += st
    return out


def verify_seg(b, seg_base, off_index, hits):
    """在单个段上按已知 off 定点验证 code_item 头，命中即记录 ins"""
    n = 0
    sz = len(b)
    for off, mis in off_index.items():
        if off + 16 > sz:
            continue
        regs, ins, outs, tries = u16(b, off), u16(b, off + 2), u16(b, off + 4), u16(b, off + 6)
        insns = u32(b, off + 12)
        if not (1 <= regs <= 255 and ins <= regs and outs <= 64 and tries <= 8
                and 1 <= insns <= (1 << 20)):
            continue
        end = off + 16 + insns * 2
        if end > sz:
            continue
        body = b[off + 16:end]
        if not any(body):
            continue
        for mi in mis:
            if mi not in hits:
                hits[mi] = (off, seg_base + off, body)
                n += 1
    return n


def main():
    pkg = sys.argv[1] if len(sys.argv) > 1 else 'net.xrcloud'
    out = sys.argv[2] if len(sys.argv) > 2 else '/sdcard/Download/artdump'
    rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 12
    gap = float(sys.argv[4]) if len(sys.argv) > 4 else 4.0
    os.makedirs(out, exist_ok=True)

    acts = get_activities(pkg)
    print('[*] 可拉起 Activity: %d' % len(acts), flush=True)
    art = {}     # method_idx -> [(field_idx, off)]
    hits = {}    # method_idx -> (off, addr, ins)
    ai = 0
    best_info = None

    for r in range(1, rounds + 1):
        if acts:
            a = acts[ai % len(acts)]
            ai += 1
            sh("am start -n '%s' >/dev/null 2>&1" % a)
        pid = get_pid(pkg)
        if not pid:
            print('[%d/%d] 进程不在，点一下图标' % (r, rounds), flush=True)
            time.sleep(gap)
            continue
        try:
            fd = os.open('/proc/%d/mem' % pid, os.O_RDONLY)
            segs = read_maps(pid)
        except Exception as e:
            print('[%d/%d] 打不开 mem: %s' % (r, rounds, e), flush=True)
            time.sleep(gap)
            continue

        # ---- 1. 自校准 ArtMethod ----
        best = None
        for s, e, path in segs:
            if e - s > 16 * 1024 * 1024:
                continue
            if not ('dalvik' in path or '[anon' in path or path == ''
                    or path.startswith('/dev/ashmem')):
                continue
            b = read_mem(fd, s, e - s)
            pr = probe(b)
            if pr and (best is None or pr[0][0] > best[0]):
                best = (pr[0][0], s, e, path, pr[0][1], pr[0][2], pr[0][3], b)
        rec = {}
        if best:
            score, s, e, path, st, fi, offs, b = best
            best_info = (st, fi, offs, path)
            rec = recover(b, st, fi, offs)
            for mi, c in rec.items():
                art[mi] = c
        try: os.close(fd)
        except Exception: pass

        # ---- 2. 定点验证（重新开一次 mem，按 off 直接读）----
        off_index = {}
        for mi, c in art.items():
            for k, off in c:
                off_index.setdefault(off, []).append(mi)
        cur = 0
        try:
            fd = os.open('/proc/%d/mem' % pid, os.O_RDONLY)
            for s, e, path in segs:
                sz = e - s
                if sz < 64 * 1024 or sz > MAX_SEG:
                    continue
                b = read_mem(fd, s, sz)
                cur += verify_seg(b, s, off_index, hits)
            os.close(fd)
        except Exception as e:
            print('[%d/%d] 定点读挂了: %s' % (r, rounds, e), flush=True)

        info = ('stride=%d fi=%d offs=%s' % best_info[:3]) if best_info else '未校准'
        print('[%d/%d] pid=%d segs=%d ArtMethod=%d 候选off=%d 新增命中=%d 累计=%d | %s act=%s' %
              (r, rounds, pid, len(segs), len(rec), len(off_index), cur, len(hits), info,
               acts[(ai - 1) % len(acts)].split('/')[-1] if acts else '-'), flush=True)
        if r < rounds:
            time.sleep(gap)

    # ---- 写出 ----
    with open(os.path.join(out, 'artmethods.tsv'), 'w') as f:
        f.write('method_idx\tfield_off_pairs\n')
        for mi in sorted(art):
            f.write('%d\t%s\n' % (mi, ';'.join('%d:%d' % c for c in art[mi])))

    with open(os.path.join(out, 'codeitem_pool.idx'), 'w') as f:
        f.write('addr\tcode_off\tins_len\tsha1\tins_base64\n')
        for mi in sorted(hits):
            off, addr, body = hits[mi]
            f.write('0x%x\t%d\t%d\t%s\t%s\n' %
                    (addr, off, len(body), hashlib.sha1(body).hexdigest()[:16],
                     base64.b64encode(body).decode()))

    with open(os.path.join(out, 'ins_records.jsonl'), 'w') as f:
        for mi in sorted(hits):
            off, addr, body = hits[mi]
            f.write(json.dumps({'method_idx': mi, 'code_off': off, 'addr': hex(addr),
                                'ins_len': len(body),
                                'ins_sha1': hashlib.sha1(body).hexdigest()[:16],
                                'ins_base64': base64.b64encode(body).decode()}) + '\n')

    lines = ['包名: %s' % pkg, '轮数: %d' % rounds, 'Activity: %d' % len(acts),
             'ArtMethod 恢复: %d' % len(art),
             '有候选 code_off 的 method_idx: %d' % len(off_index),
             '自校准: %s' % (str(best_info) if best_info else '未命中'),
             '精确归属命中: %d' % len(hits), '',
             '判据: 命中 >= 1000 且覆盖启动类 method_idx = 基本全量；',
             '      命中 0 但 ArtMethod 恢复很多 = 壳改了 entrypoint 不走 code_item 指针，',
             '      贴 report.txt 和 artdump.log 最后十行，我换定点路线。',
             '', '回填输入: ins_records.jsonl（method_idx + ins_base64）']
    open(os.path.join(out, 'report.txt'), 'w').write('\n'.join(lines) + '\n')
    print('==== 扫完 / ART DUMP DONE ====', flush=True)
    print('ArtMethod=%d 命中=%d 报告=%s/report.txt' %
          (len(art), len(hits), out), flush=True)


if __name__ == '__main__':
    main()
