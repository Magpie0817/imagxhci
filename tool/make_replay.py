"""把抓包转成回放表 a7replay.bin。

格式：
  magic 'A7RP' + u32 count
  每条：
    u32 kind      0=请求, 1=拔插
    若 kind==0: u32 delay_us, u8 dir(1=IN,0=OUT), u8 rt, u8 req,
                u16 val, u16 idx, u16 wlen, u32 dlen, data[dlen]
    若 kind==1: u32 0
"""
import struct, sys, os

HDR = 64


def main(pcap, out):
    size = os.path.getsize(pcap)
    f = open(pcap, 'rb')
    off = 0
    seen = set()
    recs = []
    while off + 12 <= size:
        f.seek(off)
        h = f.read(8)
        if len(h) < 8:
            break
        bt, bl = struct.unpack('<II', h)
        if bl < 12 or off + bl > size:
            break
        if bt == 6:
            f.seek(off + 8)
            body = f.read(bl - 8)
            iface, tsh, tsl, cap, orig = struct.unpack_from('<IIIII', body, 0)
            data = body[20:20 + cap]
            if len(data) >= HDR:
                xt, bus, dev = data[9], struct.unpack_from('<H', data, 12)[0], data[11]
                su = data[40:48]
                pl = data[HDR:]
                if xt == 2 and len(pl) >= 12:
                    vid, pid = struct.unpack_from('<HH', pl, 8)
                    if vid == 0x05AC and pid == 0x1227:
                        seen.add((bus, dev))
                recs.append(((tsh << 32) | tsl, xt, bus, dev, data[8], su, pl))
        off += bl

    dfu = [r for r in recs if (r[2], r[3]) in seen and r[1] == 2 and r[3] != 0]
    dfu.sort(key=lambda r: r[0])

    # 先算每段的 DNLOAD 块数，决定哪次切换需要人工拔插：
    # gaster 只在 PATCH 开始时提示一次，对应"第一个大量上传的段"之前
    seg_dn = {}
    for ts, xt, bus, dev, typ, su, pl in dfu:
        if typ == 0x53 and su[0] == 0x21 and su[1] == 1:
            seg_dn[dev] = seg_dn.get(dev, 0) + 1
    upload_dev = None
    for ts, xt, bus, dev, typ, su, pl in dfu:
        if seg_dn.get(dev, 0) >= 10:
            upload_dev = dev
            break

    out_recs = []
    prev_dev = None
    prev_t = None
    for ts, xt, bus, dev, typ, su, pl in dfu:
        if prev_dev is not None and dev != prev_dev:
            # 1 = 设备自己复位，等它回来即可；2 = 需要用户拔插
            out_recs.append(('replug', 2 if dev == upload_dev else 1))
            prev_t = None
        prev_dev = dev
        rt, req = su[0], su[1]
        val, idx, wl = struct.unpack_from('<HHH', su, 2)
        delay = 0 if prev_t is None else max(0, min(ts - prev_t, 50_000_000))
        prev_t = ts
        if typ == 0x53:                       # 只看提交记录
            d = pl[:wl] if (rt & 0x80) == 0 and pl else b''
            out_recs.append(('req', (delay, 1 if rt & 0x80 else 0, rt, req, val, idx, wl, d)))

    with open(out, 'wb') as w:
        w.write(b'A7RP')
        w.write(struct.pack('<I', len(out_recs)))
        for kind, payload in out_recs:
            if kind == 'replug':
                w.write(struct.pack('<II', 1 if payload == 1 else 2, 0))
            else:
                delay, dirn, rt, req, val, idx, wl, d = payload
                w.write(struct.pack('<IIBBBHHHI', 0, delay, dirn, rt, req, val, idx, wl, len(d)))
                if d:
                    w.write(d)
    print("回放表 %d 条（自动等 %d 次、人工拔插 %d 次）-> %s" %
          (len(out_recs), sum(1 for k,v in out_recs if k=='replug' and v==1), sum(1 for k,v in out_recs if k=='replug' and v==2), out))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else 'a7replay.bin')
