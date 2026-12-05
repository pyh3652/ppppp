#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# memdex.py v2  root 直读 /proc/<pid>/mem 扫 dex magic
# 不注入 agent、不开端口、不改 maps、不在目标进程加载任何 so
# v2: 严格校验 dex header，滤掉内存里随机 dex\n035 片段导致的假 dex
import os, re, sys, struct, hashlib, zlib, time

MAGIC = b'dex\n035\x00'
SKIP_EXT = re.compile(r'\.(so|oat|art|vdex|odex|apk|jar|ttf|otf|png|jpg|webp|xml|arsc|prof|db|bin|dat|sfs|pak|json)(\s|$)', re.I)
MAX_METHODS = 400000
MAX_CLASSES = 100000


def u32(b, o):
    return struct.unpack_from('<I', b, o)[0]


def get_pid(pkg):
    try:
        v = os.popen('pidof ' + pkg).read().split()
        if v:
            return int(v[0])
    except Exception:
        pass
    for l in os.popen('ps -A').read().splitlines():
        if l.rstrip().endswith(pkg):
            try:
                return int(l.split()[1])
            except Exception:
                pass
    return None


def uleb(b, p):
    r = s = 0
    for _ in range(5):
        if p >= len(b):
            raise ValueError('uleb eof')
        x = b[p]
        p += 1
        r |= (x & 0x7f) << s
        if not (x & 0x80):
            return r, p
        s += 7
    raise ValueError('uleb overflow')


def valid_header(dex):
    """完整 dex header 校验，拒绝内存里碰巧带 magic 的垃圾片段"""
    n = len(dex)
    if n < 0x70 or dex[:8] != MAGIC:
        return False
    fsz, hsz, endian = u32(dex, 32), u32(dex, 36), u32(dex, 40)
    if fsz != n or hsz != 0x70 or endian != 0x12345678:
        return False
    if not (0x1000 <= fsz <= 64 * 1024 * 1024):
        return False
    map_off = u32(dex, 52)
    if map_off and not (0x70 <= map_off <= n - 4):
        return False
    # (size_off, off_off, elem_size)
    for so, oo, es in ((56, 60, 4), (64, 68, 4), (72, 76, 12),
                       (80, 84, 8), (88, 92, 8), (96, 100, 32)):
        sz, off = u32(dex, so), u32(dex, oo)
        if sz > 2000000:
            return False
        if sz == 0:
            continue
        if off < 0x70 or off + sz * es > n:
            return False
    if u32(dex, 56) < 1 or u32(dex, 64) < 1:
        return False
    if u32(dex, 96) > MAX_CLASSES or u32(dex, 88) > MAX_METHODS:
        return False
    dsz, doff = u32(dex, 104), u32(dex, 108)
    if doff and (doff < 0x70 or doff + dsz > n):
        return False
    return True


def count_empty(dex):
    """返回 (方法总数, code_off==0 的空体数)；异常返回 (-1,-1)"""
    try:
        n_cls, off_cls = u32(dex, 96), u32(dex, 100)
        if n_cls > MAX_CLASSES or off_cls + n_cls * 32 > len(dex):
            return -1, -1
        total = empty = 0
        for i in range(n_cls):
            c = off_cls + i * 32
            cd = u32(dex, c + 24)
            if not cd or cd + 4 > len(dex):
                continue
            p = cd
            nsf, p = uleb(dex, p)
            nif, p = uleb(dex, p)
            ndm, p = uleb(dex, p)
            nvm, p = uleb(dex, p)
            if nsf + nif + ndm + nvm > MAX_METHODS:
                return -1, -1
            for _ in range(nsf + nif):
                _, p = uleb(dex, p)
                _, p = uleb(dex, p)
            for _ in range(ndm + nvm):
                _, p = uleb(dex, p)
                _, p = uleb(dex, p)
                co, p = uleb(dex, p)
                total += 1
                if co == 0:
                    empty += 1
            if total > MAX_METHODS:
                return -1, -1
        return total, empty
    except Exception:
        return -1, -1


def read_segs(pid):
    segs = []
    for l in open('/proc/%d/maps' % pid).read().splitlines():
        p = l.split(None, 5)
        if len(p) < 2 or 'r' not in p[1]:
            continue
        path = p[5] if len(p) > 5 else ''
        a, b = p[0].split('-')
        s, e = int(a, 16), int(b, 16)
        if e - s > 96 * 1024 * 1024:
            continue
        if path.startswith('/dev/') or '[stack]' in path or SKIP_EXT.search(path):
            continue
        segs.append([s, e, p[1], path])
    merged = []
    for s, e, perm, path in segs:
        if merged and merged[-1][1] == s and merged[-1][2] == perm and merged[-1][3] == path:
            merged[-1][1] = e
        else:
            merged.append([s, e, perm, path])
    return merged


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
            if len(c) < n:
                c += b'\0' * (n - len(c))
        except OSError:
            c = b'\0' * n
        out += c
        off += n
    return bytes(out)


def fix_head(d):
    d = bytearray(d)
    d[12:32] = hashlib.sha1(bytes(d[32:])).digest()
    d[8:12] = struct.pack('<I', zlib.adler32(bytes(d[12:])) & 0xffffffff)
    return bytes(d)


def extract(buf, base):
    """返回 {绝对地址: 修好头的合法 dex 字节}"""
    out = {}
    pos = 0
    while True:
        k = buf.find(MAGIC, pos)
        if k < 0:
            break
        pos = k + 8
        if k + 0x70 > len(buf):
            continue
        fsz = struct.unpack_from('<I', buf, k + 32)[0]
        if not (0x1000 <= fsz <= 64 * 1024 * 1024) or k + fsz > len(buf):
            continue
        cand = buf[k:k + fsz]
        if not valid_header(cand):
            continue
        out[base + k] = fix_head(cand)
    return out


def main():
    pkg = sys.argv[1] if len(sys.argv) > 1 else 'net.xrcloud'
    out = sys.argv[2] if len(sys.argv) > 2 else '/sdcard/Android/data/net.xrcloud/files/memdump'
    rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 8
    gap = float(sys.argv[4]) if len(sys.argv) > 4 else 6.0
    os.makedirs(out, exist_ok=True)
    best = {}
    for r in range(1, rounds + 1):
        pid = get_pid(pkg)
        if not pid:
            print('[%d/%d] 进程不在，等下一轮' % (r, rounds), flush=True)
            time.sleep(gap)
            continue
        try:
            fd = os.open('/proc/%d/mem' % pid, os.O_RDONLY)
            segs = read_segs(pid)
        except Exception as e:
            print('[%d/%d] 打不开 mem: %s' % (r, rounds, e), flush=True)
            time.sleep(gap)
            continue
        hit = {}
        for s, e, perm, path in segs:
            hit.update(extract(read_mem(fd, s, e - s), s))
        try:
            os.close(fd)
        except Exception:
            pass
        cur_empty = cur_total = legal = 0
        for addr, dex in hit.items():
            total, empty = count_empty(dex)
            if total < 0:
                continue
            legal += 1
            cur_total += total
            cur_empty += empty
            h = hashlib.sha1(dex).hexdigest()[:12]
            old = best.get(addr)
            if old is None or empty < old[0]:
                best[addr] = (empty, total, dex, h)
                open(os.path.join(out, 'dex_%x_%d.dex' % (addr, len(dex))), 'wb').write(dex)
        print('[%d/%d] pid=%d segs=%d 合法dex=%d 方法=%d 空体=%d' %
              (r, rounds, pid, len(segs), legal, cur_total, cur_empty), flush=True)
        if r < rounds:
            time.sleep(gap)
    lines = ['包名: %s' % pkg, '轮数: %d' % rounds, '有效dex: %d' % len(best), '']
    tot = emp = 0
    for addr, (empty, total, dex, h) in sorted(best.items()):
        lines.append('dex_%x_%d.dex  size=%d  sha1=%s  方法=%d  空体=%d' %
                     (addr, len(dex), len(dex), h, total, empty))
        tot += total
        emp += empty
    lines += ['', '方法合计: %d' % tot, '空体合计: %d' % emp,
              '判据: 空体接近 0 = 全量; 仍是 1464 上下 = 壳只在 ArtMethod 层回填']
    open(os.path.join(out, 'report.txt'), 'w').write('\n'.join(lines) + '\n')
    print('==== 扫完 / DUMP DONE ====', flush=True)
    print('有效dex=%d 方法=%d 空体=%d' % (len(best), tot, emp), flush=True)
    print('报告: %s/report.txt' % out, flush=True)


if __name__ == '__main__':
    main()
