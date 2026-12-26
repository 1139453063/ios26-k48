#!/usr/bin/env python3
"""0209: on the read-only APFS route launchd reads the stock
/System/Library/xpc/launchd.plist, missing the cleaned overlay plist
(backboardd's CA_DISABLE_FRAMEBUFFER_COMPRESSION=1, unsupported jobs
removed, sweet-rootfix/sweet-migrator, idlexpc).  Extract the overlay
launchd.plist into /private/var/local/launchd.plist and redirect PID 1's
open of the stock path to the ramfs copy.
"""
from pathlib import Path

# ---- vfs_syscalls.c: redirect pid 1's open of launchd.plist ----
p = Path("bsd/vfs/vfs_syscalls.c")
s = p.read_text()
if "0209 launchd plist redirect" in s:
    print("0209: vfs_syscalls.c already applied")
else:
    anchor = """static int
openat_internal(vfs_context_t ctx, user_addr_t path, int flags, int mode,
    int fd, enum uio_seg segflg, int *retval, uint64_t *objidp, fsid_t *fsidp)
{
	struct filedesc *fdp = &vfs_context_proc(ctx)->p_fd;
"""
    new = """static int
openat_internal(vfs_context_t ctx, user_addr_t path, int flags, int mode,
    int fd, enum uio_seg segflg, int *retval, uint64_t *objidp, fsid_t *fsidp)
{
	struct filedesc *fdp = &vfs_context_proc(ctx)->p_fd;
	/* 0209 launchd plist redirect: read-only APFS root lacks the cleaned
	 * overlay launchd.plist; launchd (pid 1) opens the ramfs copy instead. */
	if (segflg == UIO_USERSPACE && path != 0 &&
	    vfs_context_proc(ctx)->p_pid == 1) {
		char sweet_plist[64];
		size_t sweet_plist_len = 0;
		if (copyinstr(path, sweet_plist, sizeof(sweet_plist), &sweet_plist_len) == 0 &&
		    strcmp(sweet_plist, "/System/Library/xpc/launchd.plist") == 0) {
			static const char sweet_ramfs_plist[] = "/private/var/local/launchd.plist";
			path = (user_addr_t)(uintptr_t)sweet_ramfs_plist;
			segflg = UIO_SYSSPACE;
			printf("[sweet] launchd.plist redirected to ramfs\\n");
		}
	}
"""
    assert s.count(anchor) == 1, s.count(anchor)
    s = s.replace(anchor, new, 1)

    func = r"""
/* 0209 launchd plist redirect: extract the cleaned overlay
 * System/Library/xpc/launchd.plist into /private/var/local/launchd.plist. */
int
sweet_apply_overlay_launchd_plist(void)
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
	int last_err = ENOENT;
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
		if (strcmp(rp, "System/Library/xpc/launchd.plist") != 0) continue;
		int err = sweet_ov_write_file("/private/var/local/launchd.plist",
		    bytes + data_pos, fsize, 0644, 0, 0);
		if (err == 0) {
			printf("SWEET OVERLAY: launchd.plist ramfs %llu bytes\n",
			    (unsigned long long)fsize);
			return 0;
		}
		last_err = err;
	}
	return last_err;
}
"""
    mark = "#endif /* ARM64_BOARD_CONFIG_SWEET */"
    idx = s.rfind(mark)
    assert idx != -1
    s = s[:idx] + func + s[idx:]
    p.write_text(s)
    print("0209: vfs_syscalls.c patched")

# ---- kern_exec.c: extract launchd.plist with the other overlay files ----
p = Path("bsd/kern/kern_exec.c")
s = p.read_text()
if "0209 launchd plist lazy prepare" in s:
    print("0209: kern_exec.c already applied")
else:
    anchor = """\t/* 0208 extra libs lazy prepare: liblogdhid + librootfix9 in ramfs. */
\textern int sweet_apply_overlay_extra_libs(void);
\tstatic int extra_libs_ready;
\tif (!extra_libs_ready) {
\t\tif (sweet_apply_overlay_extra_libs() == 0) {
\t\t\textra_libs_ready = 1;
\t\t}
\t}

"""
    new = anchor + """\t/* 0209 launchd plist lazy prepare: cleaned overlay plist in ramfs. */
\textern int sweet_apply_overlay_launchd_plist(void);
\tstatic int launchd_plist_ready;
\tif (!launchd_plist_ready) {
\t\tif (sweet_apply_overlay_launchd_plist() == 0) {
\t\t\tlaunchd_plist_ready = 1;
\t\t}
\t}

"""
    assert s.count(anchor) == 1, s.count(anchor)
    s = s.replace(anchor, new, 1)
    p.write_text(s)
    print("0209: kern_exec.c patched")