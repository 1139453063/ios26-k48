#!/usr/bin/env python3
"""0203: fix RNDIS packet-message offsets: RNDIS DataOffset is relative to
offset 8 (MessageLength), not the start of the 44-byte header;
DataOffset=36 means frame at header+8+36 = header+44.  TX must write 36,
RX must read frame at pkt+8+DataOffset.  (Old k77 wrote 36 and worked;
0201 wrote 44 and read pkt+DataOffset, so Windows dropped every TX packet
as malformed and host ARP/DHCP/data frames were parsed 8 bytes early.)"""
from pathlib import Path

p = Path("bsd/dev/sweet_usb.c")
s = p.read_text()
if "0203 RNDIS" in s:
    print("0203: already applied")
    raise SystemExit(0)

old = """\t\tuint32_t off = rd32(pkt + 8), dlen = rd32(pkt + 12);
\t\tif (off >= 24 && off + dlen <= total && dlen <= ETHER_MAX_LEN) {
\t\t\tframe = pkt + off;
\t\t\tlen = dlen;
\t\t}
"""
new = """\t\tuint32_t off = rd32(pkt + 8), dlen = rd32(pkt + 12);
\t\t/* 0203 RNDIS: DataOffset is relative to offset 8 (MessageLength) */
\t\tif (off >= 24 && 8 + off + dlen <= total && dlen <= ETHER_MAX_LEN) {
\t\t\tframe = pkt + 8 + off;
\t\t\tlen = dlen;
\t\t}
"""
assert s.count(old) == 1
s = s.replace(old, new, 1)

old = """\t\twr32(hdr + 4, (uint32_t)len + UD_RNDIS_HDR);
\t\twr32(hdr + 8, UD_RNDIS_HDR);
\t\twr32(hdr + 12, (uint32_t)len);
"""
new = """\t\twr32(hdr + 4, (uint32_t)len + UD_RNDIS_HDR);
\t\twr32(hdr + 8, UD_RNDIS_HDR - 8); /* 0203 RNDIS: offset 36 from +8 */
\t\twr32(hdr + 12, (uint32_t)len);
"""
assert s.count(old) == 1
s = s.replace(old, new, 1)

p.write_text(s)
print("0203: RNDIS offset fixed")
