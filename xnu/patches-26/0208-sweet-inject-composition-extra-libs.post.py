#!/usr/bin/env python3
"""0208: match the original ADT inject.conf composition and pull the two
extra injection libraries (liblogdhid, librootfix9) into the ramfs.

0204 wrote a custom inject.conf that also injected libhot_sysfix into
containermanagerd / containermanagerd_system.  The original ADT overlay only
injected:
    liblogdhid.dylib  logd
    libhot_sysfix.dylib backboardd SpringBoard akd cdpd
    librootfix9.dylib df, com.apple.migrationpluginwrapper
Injecting the 81KB sysfix into containermanagerd made it abort every ~10s
(MCM exception, sig 6) on the APFS route; drop those two lines.  Extract
liblogdhid.dylib (logd IOHID fake, avoids logd waiting on the HID server)
and librootfix9.dylib into /private/var/local/lib/ so both entries load.
"""
from pathlib import Path

# ---- vfs_syscalls.c: conf + extra libs extractor ----
p = Path("bsd/vfs/vfs_syscalls.c")
s = p.read_text()
if "0208 inject composition" in s:
    print("0208: vfs_syscalls.c already applied")
else:
    old = """\tstatic const char conf[] =
\t    "/private/var/local/lib/libhot_sysfix.dylib containermanagerd\\n"
\t    "/private/var/local/lib/libhot_sysfix.dylib containermanagerd_system\\n"
\t    "/private/var/local/lib/libhot_sysfix.dylib backboardd\\n"
\t    "/private/var/local/lib/libhot_sysfix.dylib SpringBoard\\n"
\t    "/private/var/local/lib/libhot_sysfix.dylib akd\\n"
\t    "/private/var/local/lib/libhot_sysfix.dylib cdpd\\n";
"""
    new = """\t/* 0208 inject composition: match the original ADT inject.conf
\t * (libhot_sysfix is NOT injected into containermanagerd*, which
\t * aborted with an MCM exception on the APFS route). */
\tstatic const char conf[] =
\t    "/private/var/local/lib/liblogdhid.dylib logd\\n"
\t    "/private/var/local/lib/libhot_sysfix.dylib backboardd\\n"
\t    "/private/var/local/lib/libhot_sysfix.dylib SpringBoard\\n"
\t    "/private/var/local/lib/libhot_sysfix.dylib akd\\n"
\t    "/private/var/local/lib/libhot_sysfix.dylib cdpd\\n"
\t    "/private/var/local/lib/librootfix9.dylib df\\n"
\t    "/private/var/local/lib/librootfix9.dylib com.apple.migrationpluginwrapper\\n";
"""
    assert s.count(old) == 1, s.count(old)
    s = s.replace(old, new, 1)

    anchor = """\tif (extracted >= 2) {
\t\tprintf("SWEET OVERLAY: mtl2 config ramfs %d files\\n", extracted);
\t\treturn 0;
\t}
\treturn extracted > 0 ? ENOENT : last_err;
}
#endif /* ARM64_BOARD_CONFIG_SWEET */
"""
    func = r"""	if (extracted >= 2) {
		printf("SWEET OVERLAY: mtl2 config ramfs %d files\n", extracted);
		return 0;
	}
	return extracted > 0 ? ENOENT : last_err;
}

/* 0208 extra inject libs: extract liblogdhid.dylib and librootfix9.dylib
 * from /chosen/sweet-overlay into /private/var/local/lib/ in ramfs. */
int
sweet_apply_overlay_extra_libs(void)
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
		const char *base = NULL;
		if (strcmp(rp, "usr/local/lib/liblogdhid.dylib") == 0) {
			base = "liblogdhid.dylib";
		} else if (strcmp(rp, "usr/local/lib/librootfix9.dylib") == 0) {
			base = "librootfix9.dylib";
		} else {
			continue;
		}
		char path[128];
		snprintf(path, sizeof(path), "/private/var/local/lib/%s", base);
		sweet_ov_mkdirs_parent(path);
		int err = sweet_ov_write_file(path, bytes + data_pos, fsize, 0755, 0, 0);
		if (err == 0) {
			extracted++;
		} else {
			last_err = err;
		}
	}
	if (extracted >= 2) {
		printf("SWEET OVERLAY: extra libs ramfs %d files\n", extracted);
		return 0;
	}
	return extracted > 0 ? ENOENT : last_err;
}
#endif /* ARM64_BOARD_CONFIG_SWEET */
"""
    assert s.count(anchor) == 1, s.count(anchor)
    s = s.replace(anchor, func, 1)
    p.write_text(s)
    print("0208: vfs_syscalls.c patched")

# ---- kern_exec.c: lazy extract extra libs ----
p = Path("bsd/kern/kern_exec.c")
s = p.read_text()
if "0208 extra libs lazy prepare" in s:
    print("0208: kern_exec.c already applied")
else:
    anchor = """\t/* 0207 mtl2 config lazy prepare: mtl2-clients + mtl2-env in ramfs. */
\textern int sweet_apply_overlay_mtl2_cfg(void);
\tstatic int mtl2_cfg_ready;
\tif (!mtl2_cfg_ready) {
\t\tif (sweet_apply_overlay_mtl2_cfg() == 0) {
\t\t\tmtl2_cfg_ready = 1;
\t\t}
\t}

"""
    new = anchor + """\t/* 0208 extra libs lazy prepare: liblogdhid + librootfix9 in ramfs. */
\textern int sweet_apply_overlay_extra_libs(void);
\tstatic int extra_libs_ready;
\tif (!extra_libs_ready) {
\t\tif (sweet_apply_overlay_extra_libs() == 0) {
\t\t\textra_libs_ready = 1;
\t\t}
\t}

"""
    assert s.count(anchor) == 1, s.count(anchor)
    s = s.replace(anchor, new, 1)
    p.write_text(s)
    print("0208: kern_exec.c patched")