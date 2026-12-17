#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""nebula_dump.py —— 星云教程 360 企业版抽取壳，运行时方法体全量采集
在已注入临时 root 的 Android 16 手机上跑，不注入 agent、不开端口、不加载 so。

两条路并行，数据都落到 /sdcard/Download/nebula_dump/：
  A) 扫 /proc/pid/maps 的 [anon:dalvik-DEX data] 段，按 dex header 的
     file_size 截断导出已回填 CodeItem 的完整 dex（主路，最可靠）
  B) ArtMethod 数组自校准 → method_idx -> code_off -> 定点读 code_item，
     产出 ins_records.jsonl（method_idx + ins_base64），按 method_idx 回填用

前置自动做：卸掉无壳版 → 装回 360 壳原包 → setenforce 0 → 拉起 12 轮逼壳懒解密。
不需要抓 logcat，不需要抓栈。
"""
import os, re, sys, struct, time, json, base64, hashlib, subprocess

PKG = 'com.iosstyle.tutorial'
OUT = '/sdcard/Download/nebula_dump'
ROUNDS = 12
GAP = 4.0
PART = 8 * 1024 * 1024
STRIDES = (32, 40, 48, 56, 64, 24, 28, 36, 44)
MAX_IDX = 800000
MAX_SEG = 64 * 1024 * 1024

def u16(b, o): return struct.unpack_from('<H', b, o)[0]
def u32(b, o): return struct.unpack_from('<I', b, o)[0]

def sh(cmd, timeout=30):
    try:
        return subprocess.run(cmd, shell=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=timeout).stdout
    except Exception:
        return b''

def log(s): print(s, flush=True)

def get_pid():
    for c in ('pidof %s' % PKG, 'pidof %s:remote' % PKG, 'pidof %s:service' % PKG):
        for v in sh(c).split():
            try: return int(v)
            except Exception: pass
    for l in sh('ps -A').decode('utf8', 'replace').splitlines():
        if PKG in l:
            for tok in l.split():
                if tok.isdigit(): return int(tok)
    return None

def get_activities():
    acts = []
    out = sh('dumpsys package %s' % PKG).decode('utf8', 'replace')
    for m in re.finditer(re.escape(PKG) + r'/([A-Za-z0-9_.$]+)', out):
        a = PKG + '/' + m.group(1)
        if a not in acts: acts.append(a)
    for a in sh('cmd package resolve-activity --brief %s' % PKG).decode('utf8', 'replace').split():
        if '/' in a and a not in acts: acts.append(a)
    return acts

def read_mem(fd, start, size):
    try:
        b = os.pread(fd, size, start)
        if len(b) == size: return b
    except OSError: pass
    out = bytearray(); off = start; step = 1 << 20
    while off < start + size:
        n = min(step, start + size - off)
        try:
            c = os.pread(fd, n, off)
            if len(c) < n: c += b'\0' * (n - len(c))
        except OSError: c = b'\0' * n
        out += c; off += n
    return bytes(out)

def maps(pid):
    segs = []
    try: txt = open('/proc/%d/maps' % pid).read()
    except Exception: return segs, ''
    for l in txt.splitlines():
        p = l.split(None, 5)
        if len(p) < 2 or 'r' not in p[1]: continue
        path = p[5].strip() if len(p) > 5 else ''
        a, b = p[0].split('-'); s, e = int(a, 16), int(b, 16)
        if e > s: segs.append((s, e, path))
    return segs, txt

# ---------- 路子 A：dalvik-DEX data 段整段导出 ----------
def dump_dex_segments(pid, segs):
    os.makedirs(os.path.join(OUT, 'dexseg'), exist_ok=True)
    try: fd = os.open('/proc/%d/mem' % pid, os.O_RDONLY)
    except Exception as e:
        log('[A] 打不开 mem: %s' % e); return 0, []
    found = []
    for s, e, path in segs:
        if 'dalvik-DEX data' not in path: continue
        sz = e - s
        if sz < 64 * 1024 or sz > 64 * 1024 * 1024: continue
        b = read_mem(fd, s, min(sz, 16 * 1024 * 1024))
        # 段内找 dex magic，按 header file_size 截断
        p = 0
        while True:
            j = b.find(b'dex\n03', p)
            if j < 0: break
            p = j + 8
            if j + 112 > len(b): continue
            fsz = struct.unpack_from('<I', b, j + 32)[0]
            if not (64 * 1024 < fsz <= 64 * 1024 * 1024): continue
            want = min(fsz, len(b) - j)
            if want < 64 * 1024: continue
            dex = b[j:j + want]
            # 头部合法性
            if struct.unpack_from('<I', dex, 36)[0] != 112: continue
            sig = hashlib.sha1(dex[32:]).hexdigest()[:16]
            key = (sig, want)
            if key in [x[0] for x in found]: continue
            name = 'dex_%s_%d.dex' % (sig, want)
            fp = os.path.join(OUT, 'dexseg', name)
            # 分片写，便于 git 分批推
            for k in range(0, len(dex), PART):
                open(fp + '.part_%03d' % (k // PART), 'wb').write(dex[k:k + PART])
            found.append((key, name, len(dex)))
            log('[A] 命中 dex %s size=%d sha1=%s 分片=%d' %
                (name, len(dex), sig, (len(dex) + PART - 1) // PART))
    try: os.close(fd)
    except Exception: pass
    return len(found), found

# ---------- 路子 B：ArtMethod 自校准 → code_item ----------
def probe(buf):
    lim = min(len(buf), 512 * 1024); res = []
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
    res.sort(key=lambda x: -x[0]); return res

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
            else: prev = None; p += st
    return out

def verify_seg(b, seg_base, off_index, hits):
    n = 0; sz = len(b)
    for off, mis in off_index.items():
        if off + 16 > sz: continue
        regs, ins, outs, tries = u16(b, off), u16(b, off + 2), u16(b, off + 4), u16(b, off + 6)
        insns = u32(b, off + 12)
        if not (1 <= regs <= 255 and ins <= regs and outs <= 64 and tries <= 8
                and 1 <= insns <= (1 << 20)): continue
        end = off + 16 + insns * 2
        if end > sz: continue
        body = b[off + 16:end]
        if not any(body): continue
        for mi in mis:
            if mi not in hits:
                hits[mi] = (off, seg_base + off, body); n += 1
    return n

def main():
    os.makedirs(OUT, exist_ok=True)
    # 前置：装回 360 壳原包（签名与无壳版不同，必须卸后装）
    cands = []
    try:
        for f in os.listdir('/sdcard/Download'):
            if f.endswith('.apk') and '星云' in f and '脱壳' not in f:
                p = '/sdcard/Download/' + f
                cands.append((os.path.getsize(p), p))
    except Exception: pass
    if cands:
        apk = max(cands)[1]
        log('[*] 原包 %s (%d B)' % (apk, os.path.getsize(apk)))
        sh('pm uninstall %s' % PKG, 60)
        r = sh('pm install -r "%s"' % apk, 180).decode('utf8', 'replace')
        log('[*] 装回壳版: %s' % ('成功' if 'Success' in r else r.strip()[:200]))
    else:
        log('[!] Download 下没找到星云教程原包，假定当前已是壳版')
    sh('setenforce 0')
    acts = get_activities()
    log('[*] 可拉起 Activity: %d' % len(acts))

    art, hits, ai, best_info = {}, {}, 0, None
    dex_found = []
    for r in range(1, ROUNDS + 1):
        if acts: sh("am start -n '%s' >/dev/null 2>&1" % acts[ai % len(acts)])
        else: sh('monkey -p %s -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1' % PKG)
        ai += 1
        pid = get_pid()
        if not pid:
            sh('monkey -p %s -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1' % PKG)
            time.sleep(1.5); pid = get_pid()
        if not pid:
            log('[%d/%d] 进程没起来，跳本轮' % (r, ROUNDS)); time.sleep(GAP); continue
        segs, txt = maps(pid)
        if txt: open(os.path.join(OUT, 'maps.txt'), 'w').write(txt)
        # A
        n, got = dump_dex_segments(pid, segs)
        for x in got:
            if x[1] not in [y[1] for y in dex_found]: dex_found.append(x)
        # B
        try: fd = os.open('/proc/%d/mem' % pid, os.O_RDONLY)
        except Exception as e:
            log('[%d/%d] mem 打不开 %s' % (r, ROUNDS, e)); time.sleep(GAP); continue
        best = None
        for s, e, path in segs:
            if e - s > 16 * 1024 * 1024: continue
            if not ('dalvik' in path or '[anon' in path or path == '' or path.startswith('/dev/ashmem')):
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
            for mi, c in rec.items(): art[mi] = c
        try: os.close(fd)
        except Exception: pass
        off_index = {}
        for mi, c in art.items():
            for k, off in c: off_index.setdefault(off, []).append(mi)
        cur = 0
        try:
            fd = os.open('/proc/%d/mem' % pid, os.O_RDONLY)
            for s, e, path in segs:
                sz = e - s
                if sz < 64 * 1024 or sz > MAX_SEG: continue
                b = read_mem(fd, s, sz)
                cur += verify_seg(b, s, off_index, hits)
            os.close(fd)
        except Exception as e:
            log('[%d/%d] 定点读挂了 %s' % (r, ROUNDS, e))
        log('[%d/%d] pid=%d segs=%d ArtMethod=%d 命中=%d dex段=%d | %s' %
            (r, ROUNDS, pid, len(segs), len(rec), len(hits), len(dex_found),
             str(best_info[:3]) if best_info else '未校准'))
        if r < ROUNDS: time.sleep(GAP)

    with open(os.path.join(OUT, 'ins_records.jsonl'), 'w') as f:
        for mi in sorted(hits):
            off, addr, body = hits[mi]
            f.write(json.dumps({'method_idx': mi, 'code_off': off, 'addr': hex(addr),
                                'ins_len': len(body),
                                'ins_sha1': hashlib.sha1(body).hexdigest()[:16],
                                'ins_base64': base64.b64encode(body).decode()}) + '\n')
    with open(os.path.join(OUT, 'artmethods.tsv'), 'w') as f:
        for mi in sorted(art):
            f.write('%d\t%s\n' % (mi, ';'.join('%d:%d' % c for c in art[mi])))
    rep = ['包名: %s' % PKG, '轮数: %d' % ROUNDS,
           'A 路完整 dex 段: %d' % len(dex_found),
           '  ' + '\n  '.join('%s (%d B)' % (x[1], x[2]) for x in dex_found),
           'B 路 ArtMethod 恢复: %d' % len(art),
           'B 路精确归属命中: %d' % len(hits),
           '自校准: %s' % (str(best_info) if best_info else '未命中'),
           '', '产物: dexseg/*.part_* （完整 dex 分片，主路）',
           '      ins_records.jsonl （method_idx + ins_base64，回填用）',
           '      maps.txt / artmethods.tsv']
    open(os.path.join(OUT, 'report.txt'), 'w').write('\n'.join(rep) + '\n')
    log('==== 扫完 / NEBULA DUMP DONE ====')
    log('dex段=%d 命中=%d 报告=%s/report.txt' % (len(dex_found), len(hits), OUT))

if __name__ == '__main__':
    main()
