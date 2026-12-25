#!/usr/bin/env python3
"""0198: route APFS readdir64 to the extended implementation + restore the
working k77 USB bring-up (GDSC/clocks/resets, QSCRATCH UTMI pipe clock,
HS PHY init before controller reset, k77 endpoint order, longer CMDACT
wait).

APFS: vnode_readdir64() only calls the FS's VNOP_READDIR with
VNODE_READDIR_EXTENDED when the vfstable entry has
VFC_VFSREADDIR_EXTENDED.  Without the flag XNU falls back to legacy
dirent conversion; stage0 gets an empty /private/var.  Set the flag so
0197's extended direntry path is actually used.

USB: k77 proved the DWC3 endpoints only accept SETEPCONFIG after the
USB30_PRIM/QUSB2PHY resets, UTMI pipe-clock select, HS PHY init and
GCTL/GUSB2PHYCFG/GUSB3PIPECTL setup, with SETEPCONFIG (param1 0x500)
before SETTRANSFRESOURCE, a 50us post-command delay and a 5000-iteration
CMDACT wait.  The APFS branch's sweet_usb.c still had the old order,
1000-iteration wait and no pre-reset setup.
"""
from pathlib import Path

# ---------- 1) APFS vfstable: advertise extended readdir ----------
p = Path("bsd/vfs/vfs_conf.c")
s = p.read_text()
if "0198 apfs VFC_VFSREADDIR_EXTENDED" in s:
    print("0198: vfs_conf.c already applied")
else:
    start = s.index('.vfc_name = "apfs"')
    seg_end = s.index('},', start)
    seg = s[start:seg_end]
    old_line = "\t\t.vfc_vfsflags = VFC_VFSGENERICARGS | VFC_VFS64BITREADY | VFC_VFSNATIVEXATTR,\n"
    if old_line not in seg:
        raise SystemExit("0198: apfs vfc_vfsflags anchor not found")
    new_seg = seg.replace(old_line,
        "\t\t.vfc_vfsflags = VFC_VFSGENERICARGS | VFC_VFS64BITREADY |\n"
        "\t\t    VFC_VFSNATIVEXATTR | VFC_VFSREADDIR_EXTENDED, /* 0198 apfs VFC_VFSREADDIR_EXTENDED */\n", 1)
    s = s[:start] + new_seg + s[seg_end:]
    p.write_text(s)
    print("0198: vfs_conf.c apfs VFC_VFSREADDIR_EXTENDED set")

# ---------- 2) sweet_usb.c: k77 bring-up ----------
p = Path("bsd/dev/sweet_usb.c")
s = p.read_text()
if "0198 k77 USB bring-up" in s:
    print("0198: sweet_usb.c already applied")
else:
    # forward declaration for ud_hsphy_init (defined below sweet_usb_gadget_start)
    old_decl = "static void sweet_usb_gadget_start(vm_offset_t dwc);\n"
    assert s.count(old_decl) == 1
    s = s.replace(old_decl, old_decl + "static void ud_hsphy_init(void);\n", 1)

    # 2a) ud_epcmd: 50us before first CMDACT poll, 5000 iterations (k77)
    old_epcmd = """\tdwc_wr(DEPCMD(ep), cmd | DEPCMD_CMDACT);
\tfor (int i = 0; i < 1000; i++) {
"""
    new_epcmd = """\tdwc_wr(DEPCMD(ep), cmd | DEPCMD_CMDACT);
\t/* 0198 k77 USB bring-up: give the controller time to start the command
\t * and wait as long as the working k77 kernel did (5000 * delay(1)). */
\tdelay(50);
\tfor (int i = 0; i < 5000; i++) {
"""
    assert s.count(old_epcmd) == 1, s.count(old_epcmd)
    s = s.replace(old_epcmd, new_epcmd, 1)

    # 2b) pre-controller setup at the top of sweet_usb_gadget_start
    old_start = """\tud.dwc = dwc;
\t/*
\t * flame: DMA buffers at a fixed physical address below 4 GB (RAM XNU
"""
    new_start = """\tud.dwc = dwc;

\t/* 0198 k77 USB bring-up: GDSC power-up, clock sources/branch clocks,
\t * USB30_PRIM + QUSB2PHY resets, QSCRATCH UTMI pipe-clock select and
\t * HS PHY init MUST happen before the DWC3 soft reset.  Without this
\t * every endpoint command after DEPSTARTCFG times out (k74/k75/k76
\t * history; k77 succeeded with exactly this sequence). */
\t{
\t\tvm_offset_t gcc = ml_io_map(GCC_PA, GCC_SIZE);
\t\tif (gcc != 0) {
\t\t\tuint32_t v;
\t\t\t/* GDSC power-up (Linux gdsc_init): clear collapse/hw/sw, waits=0x282 */
\t\t\tv = usb_rd(gcc, 0x0f004);
\t\t\tv &= ~7u;
\t\t\tv = (v & ~0x00fff000u) | 0x00282000u;
\t\t\t*(volatile uint32_t *)(gcc + 0x0f004) = v;
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(2000);
\t\t\t/* master_clk_src 200MHz, mock_utmi 60MHz, phy_aux 19.2MHz */
\t\t\t*(volatile uint32_t *)(gcc + 0x0f020) = 0x105;
\t\t\t*(volatile uint32_t *)(gcc + 0x0f01c) = 3;
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(100);
\t\t\t*(volatile uint32_t *)(gcc + 0x0f038) = 0x609;
\t\t\t*(volatile uint32_t *)(gcc + 0x0f034) = 3;
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(100);
\t\t\t*(volatile uint32_t *)(gcc + 0x0f064) = 0x001;
\t\t\t*(volatile uint32_t *)(gcc + 0x0f060) = 3;
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(100);
\t\t\t/* branch clocks incl. phy com_aux 0xf054 and pipe 0xf058 */
\t\t\tstatic const uint32_t clk_off[] = {
\t\t\t\t0x0f010, 0x0f014, 0x0f018, 0x0f078, 0x0f07c,
\t\t\t\t0x0f050, 0x0f054, 0x0f058, 0x8c008
\t\t\t};
\t\t\tfor (unsigned i = 0; i < sizeof(clk_off) / sizeof(clk_off[0]); i++) {
\t\t\t\tv = usb_rd(gcc, clk_off[i]) | 1u;
\t\t\t\t*(volatile uint32_t *)(gcc + clk_off[i]) = v;
\t\t\t}
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(200);
\t\t\t/* assert/deassert USB30_PRIM_BCR (0xf000) and QUSB2PHY_PRIM_BCR (0x12000) */
\t\t\tv = usb_rd(gcc, 0x0f000) | 1u;
\t\t\t*(volatile uint32_t *)(gcc + 0x0f000) = v;
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(100);
\t\t\tv = usb_rd(gcc, 0x0f000) & ~1u;
\t\t\t*(volatile uint32_t *)(gcc + 0x0f000) = v;
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(1000);
\t\t\tv = usb_rd(gcc, 0x12000) | 1u;
\t\t\t*(volatile uint32_t *)(gcc + 0x12000) = v;
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(100);
\t\t\tv = usb_rd(gcc, 0x12000) & ~1u;
\t\t\t*(volatile uint32_t *)(gcc + 0x12000) = v;
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(1000);
\t\t}
\t\t/* QSCRATCH GENERAL_CFG: select UTMI clock as PIPE clock (k76/k77) */
\t\tvm_offset_t qs = ml_io_map(QSCRATCH_PA, 0x100);
\t\tif (qs != 0) {
\t\t\tuint32_t v = usb_rd(qs, 0x08);
\t\t\tprintf("SWEET USB: 0198 QSCRATCH gen 0x%08x hs 0x%08x ss 0x%08x\\n",
\t\t\t    v, usb_rd(qs, QSCRATCH_HS_PHY_CTRL), usb_rd(qs, QSCRATCH_SS_PHY_CTRL));
\t\t\t*(volatile uint32_t *)(qs + 0x08) = v | 0x100u;
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(1000);
\t\t\tv = usb_rd(qs, 0x08) | 0x9u;
\t\t\t*(volatile uint32_t *)(qs + 0x08) = v;
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(1000);
\t\t\tv = usb_rd(qs, 0x08) & ~0x100u;
\t\t\t*(volatile uint32_t *)(qs + 0x08) = v;
\t\t\t__asm__ volatile ("dsb sy" ::: "memory");
\t\t\tdelay(1000);
\t\t\tprintf("SWEET USB: 0198 QSCRATCH gen 0x%08x hs 0x%08x ss 0x%08x\\n",
\t\t\t    usb_rd(qs, 0x08), usb_rd(qs, QSCRATCH_HS_PHY_CTRL), usb_rd(qs, QSCRATCH_SS_PHY_CTRL));
\t\t}
\t\t/* HS PHY init before controller soft reset (k77) */
\t\tud_hsphy_init();
\t}

\t/*
\t * flame: DMA buffers at a fixed physical address below 4 GB (RAM XNU
"""
    assert s.count(old_start) == 1, s.count(old_start)
    s = s.replace(old_start, new_start, 1)

    # 2c) dcfg/ep0 block: k77 interface registers + order + params + DEVTEN after success
    old_block = """\t/* Events: disconnect, USB reset, connect done */
\tdwc_wr(DEVTEN, 0x7);

\tprintf("SWEET USB: step ep0 commands\\n");
\t/* 0196 k60/DWC3: start config, arm resources first, then SETEPCONFIG
\t * without XferComplete (bit 8), finally re-arm ep1; Linux model order. */
\tif (ud_epcmd(0, DEPCMD_DEPSTARTCFG, 0, 0, 0) ||
\t    ud_epcmd(0, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0) ||
\t    ud_epcmd(1, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0) ||
\t    ud_epcmd(0, DEPCMD_SETEPCONFIG, (0u << 1) | (512u << 3), (1u << 10) | (0u << 25), 0) ||
\t    ud_epcmd(1, DEPCMD_SETEPCONFIG, (0u << 1) | (512u << 3), (1u << 10) | (1u << 25), 0) ||
\t    ud_epcmd(1, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0)) {
\t\tprintf("SWEET USB: endpoint 0 setup failed\\n");
\t\treturn;
\t}
\tdwc_wr(DALEPENA, 0x3);
"""
    new_block = """\t/* Events: disconnect, USB reset, connect done.  k77 enables these only
\t * after the endpoint setup succeeds. */
\tdwc_wr(DEVTEN, 0);

\t/* 0198 k77 USB bring-up: wait 50ms after CSFRST, program device-mode
\t * interface registers, then the k77 endpoint sequence. */
\tdelay(50000);
\tdwc_wr(GCTL, (dwc_rd(GCTL) & ~0x3000u) | 0x2000u);        /* PRTCAPDIR=device */
\tdwc_wr(0xc2c0, dwc_rd(0xc2c0) & ~((1u << 27) | (1u << 17))); /* GUSB3PIPECTL */
\tdwc_wr(GUSB2PHYCFG, (dwc_rd(GUSB2PHYCFG) & ~0x3d58u) | 0x2400u);

\tprintf("SWEET USB: step ep0 commands\\n");
\tif (ud_epcmd(0, DEPCMD_DEPSTARTCFG, 0, 0, 0) ||
\t    ud_epcmd(0, DEPCMD_SETEPCONFIG, (512u << 3), 0x500u, 0) ||
\t    ud_epcmd(0, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0) ||
\t    ud_epcmd(1, DEPCMD_SETEPCONFIG, (512u << 3), 0x500u | (1u << 25), 0) ||
\t    ud_epcmd(1, DEPCMD_SETTRANSFRESOURCE, 1, 0, 0)) {
\t\tprintf("SWEET USB: endpoint 0 setup failed\\n");
\t\treturn;
\t}
\tdwc_wr(DALEPENA, 0x3);
\tdwc_wr(DEVTEN, 0x7);
"""
    if old_block not in s:
        print("0198: ep0 block anchor not found")
        raise SystemExit(1)
    s = s.replace(old_block, new_block, 1)

    # GUSB2PHYCFG macro (current file only has GUSB2PHYCFG? check define)
    if "#define GUSB2PHYCFG" not in s:
        old_m = "#define GCTL            0xc110\n"
        assert s.count(old_m) == 1
        s = s.replace(old_m, old_m + "#define GUSB2PHYCFG     0xc200\n", 1)

    # 2d) remove the now-duplicate ud_hsphy_init call after start setup
    old_dup = """\tprintf("SWEET USB: step qscratch\\n");
\tud_hsphy_init();

\tvm_offset_t qs = ml_io_map(QSCRATCH_PA, 0x100);
"""
    new_dup = """\tprintf("SWEET USB: step qscratch\\n");

\tvm_offset_t qs = ml_io_map(QSCRATCH_PA, 0x100);
"""
    assert s.count(old_dup) == 1, s.count(old_dup)
    s = s.replace(old_dup, new_dup, 1)

    p.write_text(s)
    print("0198: sweet_usb.c k77 bring-up patched")

# ---------- 3) APFS readdir debug marker (one line per call) ----------
p = Path("bsd/miscfs/apfs/apfs_vnops.c")
s = p.read_text()
if "0198 APFS RD dbg" in s:
    print("0198: apfs_vnops.c debug already applied")
else:
    old_tail = """\tif (ap->a_numdirent != NULL) {
\t\t*ap->a_numdirent = rc.rd_count;
\t}
"""
    new_tail = """\tif (ap->a_numdirent != NULL) {
\t\t*ap->a_numdirent = rc.rd_count;
\t}
\tprintf("SWEET APFS RD dbg: dir=%llu flags=0x%x ext=%d count=%d pos=%lld err=%d full=%d\\n",
\t    (unsigned long long)an->an_id, ap->a_flags, rc.rd_extended, rc.rd_count,
\t    (long long)rc.rd_pos, error, rc.rd_full ? 1 : 0); /* 0198 APFS RD dbg */
"""
    if old_tail not in s:
        print("0198: apfs readdir debug anchor not found")
        raise SystemExit(1)
    s = s.replace(old_tail, new_tail, 1)
    p.write_text(s)
    print("0198: apfs_vnops.c debug print patched")
