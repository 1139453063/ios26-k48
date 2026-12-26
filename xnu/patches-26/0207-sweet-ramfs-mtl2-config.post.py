#!/usr/bin/env python3
"""0207: also extract /private/var/local/mtl2-clients and mtl2-env from
/chosen/sweet-overlay into ramfs.

The old HFSX root overlay wrote these; the read-only APFS root lacks them.
HotMetal2/ArcturusEngine checks /var/local/mtl2-clients for every process
except backboardd ("*" allows SpringBoard etc.); without it SpringBoard gets
no Metal device.  mtl2-env carries the HotMetal2/Turnip debug environment.
"""
from pathlib import Path

# ---- vfs_syscalls.c: extractor for the two small config files ----
p = Path("bsd/vfs/vfs_syscalls.c")
s = p.read_text()
if "0207 mtl2 config ramfs overlay" in s:
    print("0207: vfs_syscalls.c already applied")
else:
    anchor = """\t\tprintf("SWEET OVERLAY: HotMetal2 ramfs %d files\\n", extracted);
\t\treturn 0;
\t}
\treturn last_err;
}
#endif /* ARM64_BOARD_CONFIG_SWEET */
"""
    func = r"""		printf("SWEET OVERLAY: HotMetal2 ramfs %d files\n", extracted);
		return 0;
	}
	return last_err;
}

/* 0207 mtl2 config ramfs overlay: copy private/var/local/mtl2-clients and
 * mtl2-env from /chosen/sweet-overlay into /private/var/local/ in ramfs. */
int
sweet_apply_overlay_mtl2_cfg(void)
{
	DTEntry chosen;
	void const *blob = NULL;
	unsigned size = 0;
	if (SecureDTLookupEntry(NULL, "/chosen", &chosen) != kSuccess ||
	    SecureDTGetProperty(chosen, "sweet-overlay", &blob, &size) != kSuccess ||
	    blob == NULL || size < 512) {
		return ENOENT;
	}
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
		if (strcmp(rp, "private/var/local/mtl2-clients") != 0 &&
		    strcmp(rp, "private/var/local/mtl2-env") != 0) continue;
		char path[128];
		snprintf(path, sizeof(path), "/private/var/local/%s",
		    strcmp(rp, "private/var/local/mtl2-clients") == 0 ? "mtl2-clients" : "mtl2-env");
		sweet_ov_mkdirs_parent(path);
		int err = sweet_ov_write_file(path, bytes + data_pos, fsize, 0644, 0, 0);
		if (err == 0) {
			extracted++;
		} else {
			last_err = err;
		}
	}
	if (extracted >= 2) {
		printf("SWEET OVERLAY: mtl2 config ramfs %d files\n", extracted);
		return 0;
	}
	return extracted > 0 ? ENOENT : last_err;
}
#endif /* ARM64_BOARD_CONFIG_SWEET */
"""
    assert s.count(anchor) == 1, s.count(anchor)
    s = s.replace(anchor, func, 1)
    p.write_text(s)
    print("0207: vfs_syscalls.c patched")

# ---- kern_exec.c: lazy extract mtl2 config after hotmetal ----
p = Path("bsd/kern/kern_exec.c")
s = p.read_text()
if "0207 mtl2 config lazy prepare" in s:
    print("0207: kern_exec.c already applied")
else:
    anchor = """\t/* 0205 hotmetal lazy prepare: bundle lives in ramfs on the APFS route. */
\textern int sweet_apply_overlay_hotmetal(void);
\tstatic int hotmetal_ready;
\tif (!hotmetal_ready) {
\t\tif (sweet_apply_overlay_hotmetal() == 0) {
\t\t\thotmetal_ready = 1;
\t\t}
\t}

"""
    new = """\t/* 0205 hotmetal lazy prepare: bundle lives in ramfs on the APFS route. */
\textern int sweet_apply_overlay_hotmetal(void);
\tstatic int hotmetal_ready;
\tif (!hotmetal_ready) {
\t\tif (sweet_apply_overlay_hotmetal() == 0) {
\t\t\thotmetal_ready = 1;
\t\t}
\t}

\t/* 0207 mtl2 config lazy prepare: mtl2-clients + mtl2-env in ramfs. */
\textern int sweet_apply_overlay_mtl2_cfg(void);
\tstatic int mtl2_cfg_ready;
\tif (!mtl2_cfg_ready) {
\t\tif (sweet_apply_overlay_mtl2_cfg() == 0) {
\t\t\tmtl2_cfg_ready = 1;
\t\t}
\t}

"""
    assert s.count(anchor) == 1, s.count(anchor)
    s = s.replace(anchor, new, 1)
    p.write_text(s)
    print("0207: kern_exec.c patched")