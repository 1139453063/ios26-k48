#!/usr/bin/env python3
"""0205: put HotMetal2.bundle into the ramfs too, point Metal's
MetalPluginName at it, and add a "poweroff" command on the USB command
port (UDP 5141) that issues PSCI SYSTEM_OFF after syncing.

The 18pm APFS root is read-only and has no /System/Library/Extensions/
HotMetal2.bundle, while SweetAccelerator publishes MetalPluginName
"HotMetal2".  Extract the four bundle files from /chosen/sweet-overlay
into /private/var/local/HotMetal2.bundle after stage0 mounts ramfs, and
publish MetalPluginName "../../../private/var/local/HotMetal2" (Metal
composes "/System/Library/Extensions/<name>.bundle"; three ".." land on
/private/var/local/HotMetal2.bundle).

Also add "poweroff" to sweet_usb_run_cmd: sync, then PSCI SYSTEM_OFF
(0x84000008) so the device can really be powered off over RNDIS UDP 5141
(for a cold-boot test), unlike "reboot" which resets into fastboot.
"""
from pathlib import Path

# ---- vfs_syscalls.c: HotMetal2 ramfs extractor ----
p = Path("bsd/vfs/vfs_syscalls.c")
s = p.read_text()
if "0205 hotmetal ramfs overlay" in s:
    print("0205: vfs_syscalls.c already applied")
else:
    anchor = """\treturn found_err;
}
#endif /* ARM64_BOARD_CONFIG_SWEET */
"""
    func = r"""	return found_err;
}

/* 0205 hotmetal ramfs overlay: extract every regular file under
 * System/Library/Extensions/HotMetal2.bundle/ from /chosen/sweet-overlay
 * into /private/var/local/HotMetal2.bundle/ in the writable ramfs.
 * Returns 0 once the bundle is written, an errno otherwise (retry later). */
int
sweet_apply_overlay_hotmetal(void)
{
	DTEntry chosen;
	void const *blob = NULL;
	unsigned size = 0;
	if (SecureDTLookupEntry(NULL, "/chosen", &chosen) != kSuccess ||
	    SecureDTGetProperty(chosen, "sweet-overlay", &blob, &size) != kSuccess ||
	    blob == NULL || size < 512) {
		return ENOENT;
	}
	static const char prefix[] = "System/Library/Extensions/HotMetal2.bundle/";
	const uint8_t *bytes = (const uint8_t *)blob;
	char rel[300];
	uint64_t pos = 0;
	int extracted = 0, last_err = ENOENT;
	while (pos + 512 <= (uint64_t)size) {
		const uint8_t *hdr = bytes + pos;
		bool all_zero = true;
		for (unsigned i = 0; i < 512; i++) {
			if (hdr[i] != 0) { all_zero = false; break; }
		}
		if (all_zero) break;
		uint64_t fsize = sweet_ov_octal(hdr + 124, 12);
		char typeflag = (char)hdr[156];
		size_t plen = 0, nlen = 0;
		while (plen < 155 && hdr[345 + plen] != 0) plen++;
		while (nlen < 100 && hdr[nlen] != 0) nlen++;
		if (plen > 0) {
			snprintf(rel, sizeof(rel), "%.*s/%.*s", (int)plen, (const char *)(hdr + 345),
			    (int)nlen, (const char *)hdr);
		} else {
			snprintf(rel, sizeof(rel), "%.*s", (int)nlen, (const char *)hdr);
		}
		pos += 512;
		uint64_t data_pos = pos;
		uint64_t padded = (fsize + 511ULL) & ~511ULL;
		if (data_pos + padded > (uint64_t)size) break;
		pos += padded;
		if (typeflag == 'x' || typeflag == 'g') continue;
		if (!(typeflag == '0' || typeflag == 0) || fsize == 0) continue;
		char *rp = rel;
		while (rp[0] == '.' && rp[1] == '/') rp += 2;
		while (*rp == '/') rp++;
		size_t rlen = strlen(rp);
		while (rlen > 0 && rp[rlen - 1] == '/') rp[--rlen] = 0;
		if (strncmp(rp, prefix, sizeof(prefix) - 1) != 0) continue;
		const char *sub = rp + (sizeof(prefix) - 1);
		if (*sub == 0) continue;
		char path[420];
		snprintf(path, sizeof(path), "/private/var/local/HotMetal2.bundle/%s", sub);
		sweet_ov_mkdirs_parent(path);
		int mode = strncmp(sub, "Info.plist", 10) == 0 ? 0644 : 0755;
		int err = sweet_ov_write_file(path, bytes + data_pos, fsize, mode, 0, 0);
		if (err == 0) {
			extracted++;
		} else {
			last_err = err;
		}
	}
	if (extracted > 0) {
		printf("SWEET OVERLAY: HotMetal2 ramfs %d files\n", extracted);
		return 0;
	}
	return last_err;
}
#endif /* ARM64_BOARD_CONFIG_SWEET */
"""
    assert s.count(anchor) == 1, s.count(anchor)
    s = s.replace(anchor, func, 1)
    p.write_text(s)
    print("0205: vfs_syscalls.c patched")

# ---- kern_exec.c: also extract HotMetal2 bundle before userland asks Metal ----
p = Path("bsd/kern/kern_exec.c")
s = p.read_text()
if "0205 hotmetal lazy prepare" in s:
    print("0205: kern_exec.c already applied")
else:
    anchor = """\tif (*p == '\\0' || imgp->ip_ndp == NULL) {
"""
    new = """\t/* 0205 hotmetal lazy prepare: bundle lives in ramfs on the APFS route. */
\textern int sweet_apply_overlay_hotmetal(void);
\tstatic int hotmetal_ready;
\tif (!hotmetal_ready) {
\t\tif (sweet_apply_overlay_hotmetal() == 0) {
\t\t\thotmetal_ready = 1;
\t\t}
\t}

\tif (*p == '\\0' || imgp->ip_ndp == NULL) {
"""
    assert s.count(anchor) == 1, s.count(anchor)
    s = s.replace(anchor, new, 1)
    p.write_text(s)
    print("0205: kern_exec.c patched")

# ---- sweet_usb.c: poweroff command on UDP 5141 ----
p = Path("bsd/dev/sweet_usb.c")
s = p.read_text()
if "0205 poweroff command" in s:
    print("0205: sweet_usb.c already applied")
else:
    old = '\tif (strncmp(cmd, "sync", 4) == 0 || (allow_reset && strncmp(cmd, "reboot", 6) == 0)) {\n'
    new = ('\t/* 0205 poweroff command: sync too, then PSCI SYSTEM_OFF. */\n'
           '\tif (strncmp(cmd, "sync", 4) == 0 ||\n'
           '\t    (allow_reset && (strncmp(cmd, "reboot", 6) == 0 ||\n'
           '\t                      strncmp(cmd, "poweroff", 8) == 0))) {\n')
    assert s.count(old) == 1, s.count(old)
    s = s.replace(old, new, 1)
    old2 = '\tif (allow_reset && strncmp(cmd, "reboot", 6) == 0) {\n'
    new2 = ('\tif (allow_reset && strncmp(cmd, "poweroff", 8) == 0) {\n'
            '\t\tud_cmd_sleep_ms(500);\n'
            '\t\tprintf("SWEET CMD: poweroff (PSCI SYSTEM_OFF)\\n");\n'
            '\t\tud_cmd_sleep_ms(300);\n'
            '\t\tregister uint64_t px0 __asm__("x0") = 0x84000008ULL;\n'
            '\t\t__asm__ volatile ("smc #0" : "+r"(px0) : : "x1", "x2", "x3", "memory");\n'
            '\t\tprintf("SWEET CMD: poweroff returned %llx\\n", (unsigned long long)px0);\n'
            '\t\tlck_mtx_unlock(&ud_cmd_mtx);\n'
            '\t\treturn;\n'
            '\t}\n'
            '\tif (allow_reset && strncmp(cmd, "reboot", 6) == 0) {\n')
    assert s.count(old2) == 1, s.count(old2)
    s = s.replace(old2, new2, 1)
    p.write_text(s)
    print("0205: sweet_usb.c patched")

# ---- SweetAccelerator.cpp: point MetalPluginName at ramfs bundle ----
p = Path("iokit/Kernel/arm/SweetAccelerator.cpp")
s = p.read_text()
if "0205 MetalPluginName ramfs" in s:
    print("0205: SweetAccelerator.cpp already applied")
else:
    old = ('\tconst char *plugin = which == 2 ? "HotMetal2" : "SweetMetal";\n'
           '\tsetProperty("MetalPluginName", plugin);\n')
    new = ('\tconst char *plugin = which == 2 ? "HotMetal2" : "SweetMetal";\n'
           '\t/* 0205 MetalPluginName ramfs: APFS root lacks\n'
           '\t * /System/Library/Extensions/HotMetal2.bundle; 0205 extracts it to\n'
           '\t * /private/var/local/HotMetal2.bundle.  Metal appends\n'
           '\t * "<name>.bundle" to "/System/Library/Extensions/". */\n'
           '\tconst char *metal_plugin = which == 2 ?\n'
           '\t    "../../../private/var/local/HotMetal2" : plugin;\n'
           '\tsetProperty("MetalPluginName", metal_plugin);\n')
    assert s.count(old) == 1, s.count(old)
    s = s.replace(old, new, 1)
    old2 = '\tIOLog("SWEET MTL: IOAcceleratorES published (MetalPluginName %s)\\n", plugin);\n'
    new2 = '\tIOLog("SWEET MTL: IOAcceleratorES published (MetalPluginName %s)\\n", metal_plugin);\n'
    assert s.count(old2) == 1, s.count(old2)
    s = s.replace(old2, new2, 1)
    p.write_text(s)
    print("0205: SweetAccelerator.cpp patched")