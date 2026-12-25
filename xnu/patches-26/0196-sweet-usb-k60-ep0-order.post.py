#!/usr/bin/env python3
"""0196: restore the k60 DWC3 endpoint-0 setup order in sweet_usb.c.

The 18pm APFS branch's sweet_usb.c has the old DEPSTARTCFG ->
SETEPCONFIG -> SETTRANSFRESOURCE sequence with the XferComplete bit
(1<<8) in param1, which times out on NEX3:
    SWEET USB: ep0 cmd 0x1 timeout
    SWEET USB: endpoint 0 setup failed
so RNDIS never enumerates and there is no USB log.

Port the working k60 binary-patch sequence into source: arm both
endpoint resources first, drop bit 8 from the SETEPCONFIG param1,
and configure ep0/ep1 with FIFO 0/maxpacket 512 before re-arming ep1.
"""
from pathlib import Path

p = Path("bsd/dev/sweet_usb.c")
s = p.read_text()
if "0196 k60/DWC3" in s:
    print("0196: sweet_usb.c already applied")
else:
    old = """\t/* Endpoint 0 OUT/IN: start config, control type, max packet 512 until connect done. */
\tif (ud_epcmd(0, DEPCMD_DEPSTARTCFG, 0, 0, 0) ||
\t    ud_epcmd(0, DEPCMD_SETEPCONFIG, (0u << 1) | (512u << 3), (1u << 8) | (1u << 10) | (0u << 25), 0) ||
\t    ud_epcmd(0, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0) ||
\t    ud_epcmd(1, DEPCMD_SETEPCONFIG, (0u << 1) | (512u << 3), (1u << 8) | (1u << 10) | (1u << 25), 0) ||
\t    ud_epcmd(1, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0)) {
"""
    new = """\t/* 0196 k60/DWC3: start config, arm resources first, then SETEPCONFIG
\t * without XferComplete (bit 8), finally re-arm ep1; Linux model order. */
\tif (ud_epcmd(0, DEPCMD_DEPSTARTCFG, 0, 0, 0) ||
\t    ud_epcmd(0, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0) ||
\t    ud_epcmd(1, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0) ||
\t    ud_epcmd(0, DEPCMD_SETEPCONFIG, (0u << 1) | (512u << 3), (1u << 10) | (0u << 25), 0) ||
\t    ud_epcmd(1, DEPCMD_SETEPCONFIG, (0u << 1) | (512u << 3), (1u << 10) | (1u << 25), 0) ||
\t    ud_epcmd(1, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0)) {
"""
    if s.count(old) != 1:
        print("0196: endpoint-0 setup anchor count=", s.count(old))
        raise SystemExit(1)
    s = s.replace(old, new, 1)
    p.write_text(s)
    print("0196: sweet_usb.c patched")
