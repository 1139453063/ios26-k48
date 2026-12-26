#!/usr/bin/env python3
"""0204: apply the sysfix library from /chosen/sweet-overlay into ramfs
(/private/var/local) after stage0 mounts it, and re-run the exec-inject
config reader lazily at the first user exec.

The 18pm APFS root is mounted read-only, so sweet_apply_overlay() (which
writes /usr/local/lib/libhot_sysfix.dylib and /private/var/local/inject.conf
into the root) is skipped and sweet_exec_inject_init() runs before stage0
mounts ramfs, leaving exec_inject_conf empty.  Result: SpringBoard and
backboardd exec-loop without libhot_sysfix injection.  Extract just
libhot_sysfix.dylib from the DT overlay into the writable ramfs and write an
inject.conf pointing there; retry on each exec until the ramfs is mounted.
"""
from pathlib import Path

# ---- vfs_syscalls.c: ramfs sysfix extractor ----
p = Path("bsd/vfs/vfs_syscalls.c")
s = p.read_text()
if "0204 sysfix ramfs overlay" in s:
    print("0204: vfs_syscalls.c already applied")
else:
    anchor = """\tprintf("SWEET OVERLAY: applied %016llx (%u files, %u dirs, %u symlinks, %u unlinked, %u errs)\\n",
\t    (unsigned long long)h, files, dirs, links, removed, errs);
}
#endif /* ARM64_BOARD_CONFIG_SWEET */
"""
    func = r"""	printf("SWEET OVERLAY: applied %016llx (%u files, %u dirs, %u symlinks, %u unlinked, %u errs)\n",
	    (unsigned long long)h, files, dirs, links, removed, errs);
}

/* 0204 sysfix ramfs overlay: pull usr/local/lib/libhot_sysfix.dylib from
 * /chosen/sweet-overlay and write it + inject.conf into /private/var/local
 * (ramfs after stage0), because the APFS root is read-only.  Returns 0 on
 * success, an errno otherwise (caller retries on later execs). */
int
sweet_apply_overlay_sysfix(void)
{
	static const char conf[] =
	    "/private/var/local/lib/libhot_sysfix.dylib containermanagerd\n"
	    "/private/var/local/lib/libhot_sysfix.dylib containermanagerd_system\n"
	    "/private/var/local/lib/libhot_sysfix.dylib backboardd\n"
	    "/private/var/local/lib/libhot_sysfix.dylib SpringBoard\n"
	    "/private/var/local/lib/libhot_sysfix.dylib akd\n"
	    "/private/var/local/lib/libhot_sysfix.dylib cdpd\n";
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
	int found_err = ENOENT;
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
		char *rp = rel;
		while (rp[0] == '.' && rp[1] == '/') rp += 2;
		while (*rp == '/') rp++;
		size_t rlen = strlen(rp);
		while (rlen > 0 && rp[rlen - 1] == '/') rp[--rlen] = 0;
		if (strcmp(rp, "usr/local/lib/libhot_sysfix.dylib") != 0) continue;
		if (!(typeflag == '0' || typeflag == 0) || fsize == 0) continue;
		char path[64];
		snprintf(path, sizeof(path), "/private/var/local/lib/libhot_sysfix.dylib");
		sweet_ov_mkdirs_parent(path);
		found_err = sweet_ov_write_file(path, bytes + data_pos, fsize, 0755, 0, 0);
		if (found_err == 0) {
			sweet_ov_mkdirs_parent("/private/var/local/inject.conf");
			found_err = sweet_ov_write_file("/private/var/local/inject.conf",
			    (const uint8_t *)conf, sizeof(conf) - 1, 0644, 0, 0);
			if (found_err == 0) {
				printf("SWEET OVERLAY: sysfix ramfs %llu bytes + inject.conf\n",
				    (unsigned long long)fsize);
			}
		}
		return found_err;
	}
	return found_err;
}
#endif /* ARM64_BOARD_CONFIG_SWEET */
"""
    assert s.count(anchor) == 1
    s = s.replace(anchor, func, 1)
    p.write_text(s)
    print("0204: vfs_syscalls.c patched")

# ---- kern_exec.c: lazy prepare before exec_inject_env reads conf ----
p = Path("bsd/kern/kern_exec.c")
s = p.read_text()
if "0204 sysfix lazy prepare" in s:
    print("0204: kern_exec.c already applied")
else:
    anchor = """\tconst char *name, *p = exec_inject_conf;
\tsize_t namelen, used;
\tint is_userapp = -1;
\tbool any = false;

\tif (*p == '\\0' || imgp->ip_ndp == NULL) {
"""
    new = """\tconst char *name, *p = exec_inject_conf;
\tsize_t namelen, used;
\tint is_userapp = -1;
\tbool any = false;

\t/* 0204 sysfix lazy prepare: /private/var ramfs is ready only after
\t * stage0 runs; extract libhot_sysfix + inject.conf then retry init. */
\textern int sweet_apply_overlay_sysfix(void);
\textern void sweet_exec_inject_init(void);
\tstatic int sysfix_ready;
\tif (!sysfix_ready) {
\t\tif (exec_inject_conf[0] != '\\0') {
\t\t\tsysfix_ready = 1;
\t\t} else if (sweet_apply_overlay_sysfix() == 0) {
\t\t\tsweet_exec_inject_init();
\t\t\tsysfix_ready = 1;
\t\t}
\t}

\tif (*p == '\\0' || imgp->ip_ndp == NULL) {
"""
    assert s.count(anchor) == 1
    s = s.replace(anchor, new, 1)
    p.write_text(s)
    print("0204: kern_exec.c patched")
