#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
artdump.py —— 360 函数抽取壳 / Android 16 / 不注入版 ArtMethod + CodeItem dump
================================================================================
为什么这个能拿到「非常完整」的：
  前几轮扫 /proc/pid/mem 里的 dex\n035 段，拿到的是 dex 文件映射页，
  9 个 dex 和静态包逐字节一致（code_off 变化=0）。360 不往 dex 页回填，
  它把解密后的 CodeItem 放在自己 malloc 的匿名页里，再把 ArtMethod 的
  dex_code_item_offset_ 指过去（ART 解释器就是按这个指针取指令）。
  所以本脚本不再扫 dex magic，改做两件事：
    1) 扫全部可读匿名段，按 code_item 头约束捞出「真实指令池」；
    2) 在 dalvik-* 段里自校准 ArtMethod 数组（不写死 Android 16 偏移），
       恢复 method_idx -> dex_code_item_offset_ 映射；
    3) 用「段基址反推」把两者对上：seg_base + off 命中池里某个 code_item，
       即得到 method_idx -> ins 的精确归属。
  全程 root 读 /proc/pid/mem：不注入 agent、不开端口、不加载 so、
  不碰 frida 检测面。脚本每轮自己 am start 一个 Activity 逼壳懒解密。

产物（out 目录）：
  codeitem_pool.idx      每条 code_item 的 addr/size/sha/ins(base64)
  artmethods.tsv         method_idx  code_off  entrypoint  src_segment
  ins_records.jsonl      ★ method_idx/dex_hint/code_off/ins_base64 —— 回填用
  report.txt             覆盖率与判据
"""
import os, re, sys, struct, hashlib, base64, json, time, subprocess

MAX_METHOD_IDS = 800000
STRIDES = (24, 28, 32, 36, 40, 44, 48, 56, 64)
CODE_HDR = 16


def u16(b, o): return struct.unpack_from('<H', b, o)[0]
def u32(b, o): return struct.unpack_from('<I', b, o)[0]
def u64(b, o): return struct.unpack_from('<Q', b, o)[0]


def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=15).stdout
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
    out = sh("dumpsys package %s | grep -oE '%s/[A-Za-z0-9_.$]+'" % (pkg, re.escape(pkg)))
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
        # 跳过设备/文件映射；匿名段全留（壳的 code buffer 就在这里）
        if path.startswith('/dev/') or path.startswith('/system/') or \
           path.startswith('/apex/') or path.startswith('/data/app/') or \
           re.search(r'\.(so|oat|vdex|odex|art|apk|jar|dex|ttf|pak)(\s|$)', path, re.I):
            continue
        if '[stack]' in path or '[vvar]' in path or '[vectors]' in path:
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


def scan_codeitems(buf, base):
    """按 code_item 头约束捞真实指令；返回 {addr: (size, ins_bytes)}"""
    out = {}
    n = len(buf)
    p = 0
    while p + CODE_HDR <= n:
        # code_item 必须 4 字节对齐
        p = (p + 3) & ~3
        if p + CODE_HDR > n:
            break
        regs, ins, outs, tries = u16(buf, p), u16(buf, p + 2), u16(buf, p + 4), u16(buf, p + 6)
        dbg, insns = u32(buf, p + 8), u32(buf, p + 12)
        if (1 <= regs <= 255 and 0 <= ins <= regs and outs <= 64 and tries <= 8 and
                1 <= insns <= (1 << 20) and p + CODE_HDR + insns * 2 <= n):
            body = buf[p + CODE_HDR:p + CODE_HDR + insns * 2]
            # 滤掉全 0 / 全 nop / 全同一字的填充区
            words = struct.unpack('<%dH' % insns, body)
            if (any(w for w in words) and len(set(words)) > 1 and
                    sum(1 for w in words if w == 0) < insns * 0.9):
                out[base + p] = (CODE_HDR + insns * 2, body)
                p += CODE_HDR + insns * 2
                p = (p + 3) & ~3
                continue
        p += 4
    return out


def find_artmethods(buf, base, seg_name):
    """
    自校准 ArtMethod 数组：不写死偏移。
    对每个 stride/对齐，一次滑窗同时维护「每个 u32 字段」的递增 run，
    取最长且 slot 内有非零指针的 (stride, field_idx)。
    返回 (score, stride, idx_field, [(method_idx, slot_abs, slot_bytes)])
    """
    n = len(buf)
    best = (0, 0, 0, [])
    for stride in STRIDES:
        nf = stride // 4
        for start in (0, 4):
            runs = [[] for _ in range(nf)]
            prevs = [None] * nf
            p = start
            while p + stride <= n:
                slot = bytes(buf[p:p + stride])
                for fi in range(nf):
                    v = u32(slot, fi * 4)
                    ok = v < MAX_METHOD_IDS and (prevs[fi] is None or 0 < v - prevs[fi] <= 4)
                    if ok:
                        runs[fi].append((v, base + p, slot))
                        prevs[fi] = v
                    else:
                        if len(runs[fi]) >= 32:
                            nz = sum(1 for _, _, s in runs[fi]
                                     if any(s[k:k + 8] != b'\0' * 8
                                            for k in range(0, len(s) - 7, 8)))
                            score = len(runs[fi]) * 2 + nz
                            if score > best[0]:
                                best = (score, stride, fi, runs[fi])
                        runs[fi] = []
                        prevs[fi] = None
                p += stride
            for fi in range(nf):
                if len(runs[fi]) >= 32:
                    nz = sum(1 for _, _, s in runs[fi]
                             if any(s[k:k + 8] != b'\0' * 8
                                    for k in range(0, len(s) - 7, 8)))
                    score = len(runs[fi]) * 2 + nz
                    if score > best[0]:
                        best = (score, stride, fi, runs[fi])
            if len(best[3]) > 200000:
                break
    return best


def slot_fields(slot, stride):
    """返回 slot 里所有 u32 字段值"""
    return [u32(slot, k) for k in range(0, stride - 3, 4)]


def main():
    pkg = sys.argv[1] if len(sys.argv) > 1 else 'net.xrcloud'
    out = sys.argv[2] if len(sys.argv) > 2 else '/sdcard/Download/artdump'
    rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 40
    gap = float(sys.argv[4]) if len(sys.argv) > 4 else 5.0
    os.makedirs(out, exist_ok=True)

    acts = get_activities(pkg)
    print('[*] 可拉起 Activity: %d' % len(acts), flush=True)
    pool = {}            # addr -> (size, ins)
    art = {}             # method_idx -> (cands[(field_idx,off)], slot_abs, stride, fi, segbase)
    pool_segs = set()    # 含 code_item 的段基址，用作壳基址候选
    ai = 0

    for r in range(1, rounds + 1):
        # 每轮主动拉起一个页面，逼壳懒解密（纯 am，不注入）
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

        cur_pool = {}
        cur_best = (0, 0, 0, [])
        for s, e, path in segs:
            buf = read_mem(fd, s, e - s)
            ci = scan_codeitems(buf, s)
            if ci:
                pool_segs.add(s)
                cur_pool.update(ci)
            if (e - s) <= 24 * 1024 * 1024 and ('dalvik' in path or '[anon' in path or path == ''):
                cand = find_artmethods(buf, s, path)
                if cand[0] > cur_best[0]:
                    cur_best = cand
        try: os.close(fd)
        except Exception: pass

        pool.update(cur_pool)
        score, stride, fi, run = cur_best
        if run:
            for mi, slot_abs, slot in run:
                f = slot_fields(slot, stride)
                cands = [(k, v) for k, v in enumerate(f)
                         if k != fi and 0x70 <= v < 64 * 1024 * 1024]
                art[mi] = (cands, slot_abs, stride, fi, s)

        print('[%d/%d] pid=%d segs=%d 池=%d ArtMethod=%d (stride=%d fi=%d) act=%s' %
              (r, rounds, pid, len(segs), len(cur_pool), len(run), stride, fi,
               acts[(ai - 1) % len(acts)].split('/')[-1] if acts else '-'), flush=True)
        if r < rounds:
            time.sleep(gap)

    # ---- 基址反推：对每个「含 code_item 的段基址」和「候选字段下标」计命中 ----
    # off_index: off -> [(method_idx, field_idx)]，避免 O(段数×字段×方法数) 硬扫
    off_index = {}
    for mi, (cands, _, _, _, _) in art.items():
        for fi2, v in cands:
            off_index.setdefault(v, []).append((mi, fi2))
    votes = {}
    for sb in pool_segs:
        for addr in pool:
            off = addr - sb
            if 0x70 <= off < 64 * 1024 * 1024:
                for mi, fi2 in off_index.get(off, ()):
                    votes[(sb, fi2)] = votes.get((sb, fi2), 0) + 1
    best_key, best_n = (0, -1), 0
    for k, v in votes.items():
        if v > best_n:
            best_key, best_n = k, v
    best_base, best_fi = best_key
    print('[*] 壳 dex 基址反推: 0x%x 字段#%d 命中 %d' %
          (best_base, best_fi, best_n), flush=True)

    hits = {}
    if best_n:
        for mi, (cands, _, _, _, _) in art.items():
            for fi2, co in cands:
                if fi2 != best_fi:
                    continue
                addr = best_base + co
                if addr in pool:
                    hits[mi] = (co, addr, pool[addr][1])
                break

    with open(os.path.join(out, 'artmethods.tsv'), 'w') as f:
        f.write('method_idx\tcand_field_and_off\tslot_abs\tstride\tidx_field\n')
        for mi in sorted(art):
            cands, sa, st, fi, sb = art[mi]
            f.write('%d\t%s\t0x%x\t%d\t%d\n' %
                    (mi, ';'.join('%d:%d' % c for c in cands), sa, st, fi))

    with open(os.path.join(out, 'codeitem_pool.idx'), 'w') as f:
        f.write('addr\tsize\tsha1\tins_base64\n')
        for a in sorted(pool):
            sz, ins = pool[a]
            f.write('0x%x\t%d\t%s\t%s\n' %
                    (a, sz, hashlib.sha1(ins).hexdigest()[:16], base64.b64encode(ins).decode()))

    with open(os.path.join(out, 'ins_records.jsonl'), 'w') as f:
        for mi in sorted(hits):
            co, addr, ins = hits[mi]
            f.write(json.dumps({'method_idx': mi, 'code_off': co, 'addr': hex(addr),
                                'ins_len': len(ins),
                                'ins_sha1': hashlib.sha1(ins).hexdigest()[:16],
                                'ins_base64': base64.b64encode(ins).decode()}) + '\n')

    nonzero = sum(1 for v in art.values() if v[0])
    lines = ['包名: %s' % pkg, '轮数: %d' % rounds, 'Activity: %d' % len(acts),
             'CodeItem 池: %d' % len(pool), 'ArtMethod 恢复: %d' % len(art),
             '有候选 code_off 的 method_idx: %d' % nonzero,
             '壳基址: 0x%x  字段#%d' % (best_base, best_fi),
             '精确归属命中: %d' % len(hits), '',
             '判据: 命中 >= 1000 且覆盖启动类 method_idx = 基本全量；',
             '      命中 0 但上面「有候选」很多 = 壳改了 entrypoint 不走 code_item 指针，贴报告我换定点路线。',
             '', '回填输入: ins_records.jsonl（method_idx + ins_base64）']
    open(os.path.join(out, 'report.txt'), 'w').write('\n'.join(lines) + '\n')
    print('==== 扫完 / ART DUMP DONE ====', flush=True)
    print('池=%d ArtMethod=%d 候选=%d 归属=%d 报告=%s/report.txt' %
          (len(pool), len(art), nonzero, len(hits), out), flush=True)


if __name__ == '__main__':
    main()
