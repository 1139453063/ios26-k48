#!/usr/bin/env python3
"""0197: make APFS directory reads work for getdirentries64().

bsd/miscfs/apfs/apfs_vnop_readdir() rejects VNODE_READDIR_EXTENDED with
EINVAL, but getdirentries64()/libSystem getdirentries() on 64-bit inodes
always calls the VNOP with VNODE_READDIR_EXTENDED.  The first userspace
directory read (stage0 copying /System/var-skel -> /private/var) fails
with EINVAL; stage0 ignores the error and /private/var is left empty,
so tzinit cannot find /private/var/db/timezone and exits 2, panicking
launchd.

Implement the extended direntry layout (d_ino/d_seekoff/d_reclen/
d_namlen/d_type/d_name) and a byte-offset d_seekoff cookie; keep the
legacy dirent path for callers that ask for flags == 0.
"""
from pathlib import Path

p = Path("bsd/miscfs/apfs/apfs_vnops.c")
s = p.read_text()
if "0197 extended direntry" in s:
    print("0197: apfs_vnops.c already applied")
    raise SystemExit(0)

old_macro = """#define APFS_DIRSIZ(namlen) \\
\t((sizeof(struct dirent) - (MAXNAMLEN + 1)) + (((namlen) + 1 + 3) & ~3))
"""
new_macro = """#define APFS_DIRSIZ(namlen) \\
\t((sizeof(struct dirent) - (MAXNAMLEN + 1)) + (((namlen) + 1 + 3) & ~3))
/* 0197 extended direntry: struct direntry with 64-bit d_seekoff, 8-byte aligned */
#define APFS_EXT_DIRSIZ(namlen) \\
\t((sizeof(struct direntry) + (namlen) - (MAXPATHLEN - 1) + 7) & ~7)
"""
assert s.count(old_macro) == 1, s.count(old_macro)
s = s.replace(old_macro, new_macro, 1)

old_ctx = """\tbool        rd_full;
\tint         rd_error;
};
"""
new_ctx = """\tbool        rd_full;
\tint         rd_error;
\tbool        rd_extended;        /* 0197: VNODE_READDIR_EXTENDED (direntry) */
};
"""
assert s.count(old_ctx) == 1, s.count(old_ctx)
s = s.replace(old_ctx, new_ctx, 1)

old_fn = """static int
apfs_vnop_readdir_one(struct apfs_rd_ctx *rc, const char *name, size_t name_len,
    uint64_t file_id, uint8_t d_type)
{
\tstruct dirent de;

\tif (name_len > MAXNAMLEN) {
\t\treturn 0;               /* cannot be named through this interface; skip it */
\t}
\tbzero(&de, sizeof(de));
\tde.d_fileno = (ino_t)file_id;
\tde.d_type = d_type;
\tde.d_namlen = (uint8_t)name_len;
\tde.d_reclen = (uint16_t)APFS_DIRSIZ(name_len);

\tif (rc->rd_pos >= rc->rd_start) {
\t\tif (uio_resid(rc->rd_uio) < (user_ssize_t)de.d_reclen) {
\t\t\trc->rd_full = true;
\t\t\treturn EEXIST;      /* stop the walk: no room for this one */
\t\t}
\t\tmemcpy(de.d_name, name, name_len);
\t\trc->rd_error = uiomove((caddr_t)&de, de.d_reclen, rc->rd_uio);
\t\tif (rc->rd_error) {
\t\t\treturn EEXIST;
\t\t}
\t\trc->rd_count++;
\t}
\trc->rd_pos += de.d_reclen;
\treturn 0;
}
"""
new_fn = """static int
apfs_vnop_readdir_one(struct apfs_rd_ctx *rc, const char *name, size_t name_len,
    uint64_t file_id, uint8_t d_type)
{
\tstruct dirent de;
\tstruct direntry ede;            /* 0197 extended direntry */
\tuint16_t reclen;
\tuint64_t next_cookie;

\tif (name_len > MAXNAMLEN) {
\t\treturn 0;               /* cannot be named through this interface; skip it */
\t}
\tif (rc->rd_extended) {
\t\treclen = (uint16_t)APFS_EXT_DIRSIZ(name_len);
\t} else {
\t\treclen = (uint16_t)APFS_DIRSIZ(name_len);
\t}
\tnext_cookie = (uint64_t)(rc->rd_pos + reclen);

\tif (rc->rd_pos >= rc->rd_start) {
\t\tif (uio_resid(rc->rd_uio) < (user_ssize_t)reclen) {
\t\t\trc->rd_full = true;
\t\t\treturn EEXIST;      /* stop the walk: no room for this one */
\t\t}
\t\tif (rc->rd_extended) {
\t\t\tbzero(&ede, sizeof(ede));
\t\t\tede.d_ino = (ino_t)file_id;
\t\t\tede.d_seekoff = next_cookie;    /* byte offset of the next record */
\t\t\tede.d_type = d_type;
\t\t\tede.d_namlen = (uint8_t)name_len;
\t\t\tede.d_reclen = reclen;
\t\t\tmemcpy(ede.d_name, name, name_len);
\t\t\trc->rd_error = uiomove((caddr_t)&ede, reclen, rc->rd_uio);
\t\t} else {
\t\t\tbzero(&de, sizeof(de));
\t\t\tde.d_fileno = (ino_t)file_id;
\t\t\tde.d_type = d_type;
\t\t\tde.d_namlen = (uint8_t)name_len;
\t\t\tde.d_reclen = reclen;
\t\t\tmemcpy(de.d_name, name, name_len);
\t\t\trc->rd_error = uiomove((caddr_t)&de, reclen, rc->rd_uio);
\t\t}
\t\tif (rc->rd_error) {
\t\t\treturn EEXIST;
\t\t}
\t\trc->rd_count++;
\t}
\trc->rd_pos += reclen;
\treturn 0;
}
"""
assert s.count(old_fn) == 1, s.count(old_fn)
s = s.replace(old_fn, new_fn, 1)

old_hdr = """\tif (ap->a_flags & (VNODE_READDIR_EXTENDED | VNODE_READDIR_REQSEEKOFF)) {
\t\treturn EINVAL;
\t}
\tif (!vnode_isdir(vp)) {
\t\treturn ENOTDIR;
\t}
\tbzero(&rc, sizeof(rc));
\trc.rd_uio = ap->a_uio;
\trc.rd_start = uio_offset(ap->a_uio);
"""
new_hdr = """\t/* 0197 extended direntry: getdirentries64 always asks for EXTENDED. */
\tif ((ap->a_flags & VNODE_READDIR_REQSEEKOFF) &&
\t    !(ap->a_flags & VNODE_READDIR_EXTENDED)) {
\t\treturn EINVAL;           /* seek cookies are carried in d_seekoff */
\t}
\tif (!vnode_isdir(vp)) {
\t\treturn ENOTDIR;
\t}
\tbzero(&rc, sizeof(rc));
\trc.rd_extended = (ap->a_flags & VNODE_READDIR_EXTENDED) != 0;
\trc.rd_uio = ap->a_uio;
\trc.rd_start = uio_offset(ap->a_uio);
"""
assert s.count(old_hdr) == 1, s.count(old_hdr)
s = s.replace(old_hdr, new_hdr, 1)

p.write_text(s)
print("0197: apfs_vnops.c patched")
