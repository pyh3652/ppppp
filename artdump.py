#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
artdump.py v3 —— 360 函数抽取壳 / Android 16 / 不注入版 ArtMethod + CodeItem dump
================================================================================
v2 的毛病：get_pid 只认「ps -A 行尾恰好等于包名」，Android 16 / HyperOS 上
进程名常带 :remote / :service 或被截断，明明 App 开着也打印「进程不在」。
dumpsys 的 grep 正则也过窄，Activity=0 导致不会主动拉页面。
v3 修：
  - get_pid：pidof -> ps -A 任意列含包名取第一个数字 PID -> pgrep 兜底
  - get_activities：宽匹配 + cmd package resolve-activity --brief 补 launcher
  - 进程不在时自动 monkey 拉起，不用你手点
  - Activity 为 0 时每轮用 launcher 拉起，照样逼壳解密

核心不变：root 读 /proc/pid/mem，不注入 agent、不开端口、不加载 so。
  1) 在 dalvik / ashmem / 匿名段前 512KB 自校准 ArtMethod 数组
  2) 固定 (stride, idx_field) 全段滑窗恢复 method_idx -> 候选 code_off
  3) 按 off 定点读 16 字节 code_item 头验证，命中即取真实 ins
  4) 跨 12 轮累积，每轮拉起一个页面逼壳懒解密

产物：ins_records.jsonl / artmethods.tsv / codeitem_pool.idx / report.txt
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
    # 1) pidof 主进程 + 常见子进程
    for c in ('pidof %s' % pkg, 'pidof %s:remote' % pkg, 'pidof %s:service' % pkg):
        for v in sh(c).split():
            try:
                return int(v)
            except Exception:
                pass
    # 2) ps -A 任意列含包名，取第一个纯数字（PID）；兼容 :remote / 截断名
    for l in sh('ps -A').decode('utf8', 'replace').splitlines():
        if pkg in l:
            for tok in l.split():
                if tok.isdigit():
                    return int(tok)
    # 3) pgrep 兜底（排除自己是 shell 的情况靠 /proc 校验）
    for v in sh('pgrep -f %s' % pkg).split():
        try:
            p = int(v)
            cl = open('/proc/%d/cmdline' % p, 'rb').read().replace(b'\0', b' ').decode('utf8', 'replace')
            if pkg in cl and 'pgrep' not in cl:
                return p
        except Exception:
            pass
    return None


def get_activities(pkg):
    acts = []
    out = sh('dumpsys package %s' % pkg).decode('utf8', 'replace')
    for m in re.finditer(re.escape(pkg) + r'/([A-Za-z0-9_.$]+)', out):
        a = pkg + '/' + m.group(1)
        if a not in acts:
            acts.append(a)
    for a in sh('cmd package resolve-activity --brief %s' % pkg).decode('utf8', 'replace').split():
        if '/' in a and a not in acts:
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


def launch(pkg, acts, ai):
    if acts:
        a = acts[ai % len(acts)]
        sh("am start -n '%s' >/dev/null 2>&1" % a)
    else:
        sh("monkey -p %s -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1" % pkg)


def main():
    pkg = sys.argv[1] if len(sys.argv) > 1 else 'net.xrcloud'
    out = sys.argv[2] if len(sys.argv) > 2 else '/sdcard/Download/artdump'
    rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 12
    gap = float(sys.argv[4]) if len(sys.argv) > 4 else 4.0
    os.makedirs(out, exist_ok=True)

    acts = get_activities(pkg)
    print('[*] 可拉起 Activity: %d' % len(acts), flush=True)
    art = {}
    hits = {}
    ai = 0
    best_info = None

    for r in range(1, rounds + 1):
        launch(pkg, acts, ai)
        ai += 1
        pid = get_pid(pkg)
        if not pid:
            # 自动拉起，不用你手点
            sh("monkey -p %s -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1" % pkg)
            time.sleep(1.5)
            pid = get_pid(pkg)
        if not pid:
            print('[%d/%d] 进程确实没起来（可能被壳杀），跳本轮' % (r, rounds), flush=True)
            time.sleep(gap)
            continue
        try:
            fd = os.open('/proc/%d/mem' % pid, os.O_RDONLY)
            segs = read_maps(pid)
        except Exception as e:
            print('[%d/%d] 打不开 mem: %s' % (r, rounds, e), flush=True)
            time.sleep(gap)
            continue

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
        print('[%d/%d] pid=%d segs=%d ArtMethod=%d 候选off=%d 新增命中=%d 累计=%d | %s' %
              (r, rounds, pid, len(segs), len(rec), len(off_index), cur, len(hits), info), flush=True)
        if r < rounds:
            time.sleep(gap)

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
