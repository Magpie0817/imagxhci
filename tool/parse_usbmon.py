"""解析 usbmon(pcapng, linktype 220)，只保留 DFU 设备(05AC:1227)的控制传输。

用法：python parse_usbmon.py pwn.pcapng a7-ref.txt
"""
import struct, sys, os

HDR = 64


def read_blocks(path):
    size = os.path.getsize(path)
    f = open(path, 'rb')
    off = 0
    while off + 12 <= size:
        f.seek(off)
        h = f.read(8)
        if len(h) < 8:
            break
        btype, blen = struct.unpack('<II', h)
        if blen < 12 or off + blen > size:
            break
        if btype == 6:
            f.seek(off + 8)
            body = f.read(blen - 8)
            iface, tsh, tsl, cap, orig = struct.unpack_from('<IIIII', body, 0)
            yield (tsh << 32) | tsl, body[20:20 + cap]
        off += blen


def main(path, out):
    recs = []
    seen = set()
    for ts, data in read_blocks(path):
        if len(data) < HDR:
            continue
        typ, xt, ep, dev = data[8], data[9], data[10], data[11]
        bus = struct.unpack_from('<H', data, 12)[0]
        status = struct.unpack_from('<i', data, 28)[0]
        length = struct.unpack_from('<I', data, 32)[0]
        su = data[40:48]
        payload = data[HDR:HDR + min(length, 4096)]
        # 自动识别 DFU 设备：GET_DESCRIPTOR(device) 的返回里含 05AC:1227
        if xt == 2 and len(payload) >= 12:
            vid, pid = struct.unpack_from('<HH', payload, 8)
            if vid == 0x05AC and pid == 0x1227:
                seen.add((bus, dev))
        recs.append((ts, typ, xt, ep, bus, dev, status, length, su, payload))

    print("DFU 设备实例（重枚举后 dev 会变）:", sorted(seen))

    rows = []
    t0 = None
    for ts, typ, xt, ep, bus, dev, status, length, su, payload in recs:
        if (bus, dev) not in seen or xt != 2:
            continue
        if typ not in (0x53, 0x43, 0x45):
            continue
        rt, req = su[0], su[1]
        val, idx, wl = struct.unpack_from('<HHH', su, 2)
        if t0 is None:
            t0 = ts
        rows.append((ts - t0, chr(typ), rt, req, val, idx, wl, length, status))

    with open(out, 'w', encoding='utf-8') as w:
        w.write("t_us,type,dir,rt,req,val,idx,wlen,dlen,status\n")
        for t, ty, rt, req, val, idx, wl, ln, st in rows:
            w.write("%d,%s,%s,0x%02X,0x%02X,0x%04X,0x%04X,%d,%d,%d\n" %
                    (t, ty, 'IN' if rt & 0x80 else 'OUT', rt, req, val, idx, wl, ln, st))
    print("DFU 控制传输 %d 条 -> %s" % (len(rows), out))

    import collections
    cnt = collections.Counter((r[2], r[3], r[4], r[6]) for r in rows if r[1] == 'S')
    print("\n提交(S) top15：")
    for (rt, req, val, wl), c in cnt.most_common(15):
        print("  rt=%02X req=%02X val=%04X wlen=%-5d x%d" % (rt, req, val, wl, c))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else 'a7-ref.txt')
