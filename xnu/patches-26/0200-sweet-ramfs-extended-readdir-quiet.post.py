#!/usr/bin/env python3
"""0200: ramfs extended dirents for 64-bit userland (stage0's chown_tree
called getdirentries on ramfs with flags=0, parsed a legacy dirent as
struct direntry, saw d_reclen=0 and never chowned /private/var/mobile's
children; SpringBoard then got EACCES creating Library/Caches/... and
crashed in a loop).  Also remove the noisy 0198/0199 APFS RD debug print.
"""
from pathlib import Path

# ---------- 1) ramfs readdir: emit direntry for userland / EXTENDED ----------
p = Path("bsd/miscfs/ramfs/ramfs.c")
s = p.read_text()
if "0200 ramfs extended readdir" in s:
    print("0200: ramfs.c already applied")
else:
    old_decl = """/* Classic 32-bit-inode directory entries; the offset is a byte count of the entries before it. */
static int
ramfs_readdir(struct vnop_readdir_args *ap)
{
#define RAMFS_DIRSIZ(namlen)    ((sizeof(struct dirent) - (MAXNAMLEN + 1)) + (((namlen) + 1 + 3) & ~3))
"""
    new_decl = """/* 0200 ramfs extended readdir: 64-bit userland expects struct direntry. */
static int
ramfs_readdir(struct vnop_readdir_args *ap)
{
#define RAMFS_DIRSIZ(namlen)    ((sizeof(struct dirent) - (MAXNAMLEN + 1)) + (((namlen) + 1 + 3) & ~3))
#define RAMFS_EXT_DIRSIZ(namlen) \\
\t((sizeof(struct direntry) + (namlen) - (MAXPATHLEN - 1) + 7) & ~7)
"""
    assert s.count(old_decl) == 1, s.count(old_decl)
    s = s.replace(old_decl, new_decl, 1)

    old_guard = """\tint count = 0, error;
\tchar *buf;

\tif (ap->a_flags & (VNODE_READDIR_EXTENDED | VNODE_READDIR_REQSEEKOFF)) {
\t\treturn EINVAL;
\t}
"""
    new_guard = """\tint count = 0, error;
\tbool extended;
\tchar *buf;

\t/* 0200 ramfs extended readdir: emit direntry when EXTENDED or when
\t * the destination is a userspace buffer (stage0/64-bit libc parse
\t * d_reclen at 0x10 and d_name at 0x15).  Kernel fallback buffers
\t * still get the legacy 32-bit-inode dirents. */
\textended = (ap->a_flags & VNODE_READDIR_EXTENDED) != 0 || uio_isuserspace(uio);
\tif ((ap->a_flags & VNODE_READDIR_REQSEEKOFF) && !extended) {
\t\treturn EINVAL;
\t}
"""
    assert s.count(old_guard) == 1, s.count(old_guard)
    s = s.replace(old_guard, new_guard, 1)

    old_loop = """\tde = TAILQ_FIRST(&dir->rn_entries);
\tfor (;; entry++) {
\t\tstruct dirent d;
\t\tconst char *name;

\t\tbzero(&d, sizeof(d));
\t\tif (entry == 0) {
\t\t\td.d_fileno = (ino_t)dir->rn_ino;
\t\t\td.d_type = DT_DIR;
\t\t\td.d_namlen = 1;
\t\t\tname = ".";
\t\t} else if (entry == 1) {
\t\t\td.d_fileno = (ino_t)(dir->rn_parent ? dir->rn_parent->rn_ino : dir->rn_ino);
\t\t\td.d_type = DT_DIR;
\t\t\td.d_namlen = 2;
\t\t\tname = "..";
\t\t} else {
\t\t\tif (de == NULL) {
\t\t\t\teof = true;
\t\t\t\tbreak;
\t\t\t}
\t\t\td.d_fileno = (ino_t)de->rd_node->rn_ino;
\t\t\td.d_type = (uint8_t)IFTODT(VTTOIF(de->rd_node->rn_type));
\t\t\td.d_namlen = (uint8_t)de->rd_namelen;
\t\t\tname = de->rd_name;
\t\t}
\t\tpos = entry < 2 ? (off_t)entry : (off_t)de->rd_cookie;
\t\tif (entry >= 2) {
\t\t\tde = TAILQ_NEXT(de, rd_link);
\t\t}
\t\td.d_reclen = (uint16_t)RAMFS_DIRSIZ(d.d_namlen);
\t\tif (pos >= start) {
\t\t\tif (used + d.d_reclen > room) {
\t\t\t\tbreak;                  /* (the next read begins with this one: pos) */
\t\t\t}
\t\t\tmemcpy(d.d_name, name, d.d_namlen);
\t\t\tmemcpy(buf + used, &d, d.d_reclen);
\t\t\tused += d.d_reclen;
\t\t\tcount++;
\t\t}
\t}
"""
    new_loop = """\tde = TAILQ_FIRST(&dir->rn_entries);
\tfor (;; entry++) {
\t\tstruct dirent d;
\t\tstruct direntry e;
\t\tconst char *name;
\t\tino_t ino;
\t\tuint8_t dtype, namlen;
\t\tuint16_t reclen;
\t\toff_t nextpos;

\t\tbzero(&d, sizeof(d));
\t\tbzero(&e, sizeof(e));
\t\tif (entry == 0) {
\t\t\tino = (ino_t)dir->rn_ino;
\t\t\tdtype = DT_DIR;
\t\t\tnamlen = 1;
\t\t\tname = ".";
\t\t} else if (entry == 1) {
\t\t\tino = (ino_t)(dir->rn_parent ? dir->rn_parent->rn_ino : dir->rn_ino);
\t\t\tdtype = DT_DIR;
\t\t\tnamlen = 2;
\t\t\tname = "..";
\t\t} else {
\t\t\tif (de == NULL) {
\t\t\t\teof = true;
\t\t\t\tbreak;
\t\t\t}
\t\t\tino = (ino_t)de->rd_node->rn_ino;
\t\t\tdtype = (uint8_t)IFTODT(VTTOIF(de->rd_node->rn_type));
\t\t\tnamlen = (uint8_t)de->rd_namelen;
\t\t\tname = de->rd_name;
\t\t}
\t\tpos = entry < 2 ? (off_t)entry : (off_t)de->rd_cookie;
\t\tif (entry >= 2) {
\t\t\tde = TAILQ_NEXT(de, rd_link);
\t\t}
\t\t/* cookie of the following record (d_seekoff) */
\t\tif (entry == 0) {
\t\t\tnextpos = 1;
\t\t} else {
\t\t\tnextpos = de ? (off_t)de->rd_cookie : (off_t)(2 + dir->rn_cookies);
\t\t}
\t\treclen = extended ? (uint16_t)RAMFS_EXT_DIRSIZ(namlen)
\t\t    : (uint16_t)RAMFS_DIRSIZ(namlen);
\t\tif (pos >= start) {
\t\t\tif (used + reclen > room) {
\t\t\t\tbreak;                  /* (the next read begins with this one: pos) */
\t\t\t}
\t\t\tif (extended) {
\t\t\t\te.d_ino = ino;
\t\t\t\te.d_seekoff = (uint64_t)nextpos;
\t\t\t\te.d_reclen = reclen;
\t\t\t\te.d_namlen = namlen;
\t\t\t\te.d_type = dtype;
\t\t\t\tmemcpy(e.d_name, name, namlen);
\t\t\t\tmemcpy(buf + used, &e, reclen);
\t\t\t} else {
\t\t\t\td.d_fileno = ino;
\t\t\t\td.d_type = dtype;
\t\t\t\td.d_namlen = namlen;
\t\t\t\td.d_reclen = reclen;
\t\t\t\tmemcpy(d.d_name, name, namlen);
\t\t\t\tmemcpy(buf + used, &d, reclen);
\t\t\t}
\t\t\tused += reclen;
\t\t\tcount++;
\t\t}
\t}
"""
    assert s.count(old_loop) == 1, s.count(old_loop)
    s = s.replace(old_loop, new_loop, 1)
    old_undef = "#undef RAMFS_DIRSIZ\n}\n"
    assert s.count(old_undef) == 1
    s = s.replace(old_undef, "#undef RAMFS_DIRSIZ\n#undef RAMFS_EXT_DIRSIZ\n}\n", 1)
    p.write_text(s)
    print("0200: ramfs.c patched")

# ---------- 2) vfs_conf: advertise extended readdir for ramfs too ----------
p = Path("bsd/vfs/vfs_conf.c")
s = p.read_text()
if "0200 ramfs VFC_VFSREADDIR_EXTENDED" in s:
    print("0200: vfs_conf.c already applied")
else:
    start = s.index('.vfc_name = "ramfs"')
    seg_end = s.index('},', start)
    seg = s[start:seg_end]
    old_line = "\t\t.vfc_vfsflags = VFC_VFSGENERICARGS | VFC_VFS64BITREADY | VFC_VFSNATIVEXATTR,\n"
    assert old_line in seg, "ramfs vfc_vfsflags anchor not found"
    seg = seg.replace(old_line,
        "\t\t.vfc_vfsflags = VFC_VFSGENERICARGS | VFC_VFS64BITREADY |\n"
        "\t\t    VFC_VFSNATIVEXATTR | VFC_VFSREADDIR_EXTENDED, /* 0200 ramfs VFC_VFSREADDIR_EXTENDED */\n", 1)
    s = s[:start] + seg + s[seg_end:]
    p.write_text(s)
    print("0200: vfs_conf.c ramfs flag set")

# ---------- 3) APFS: drop noisy per-call debug print ----------
p = Path("bsd/miscfs/apfs/apfs_vnops.c")
s = p.read_text()
if "0200 quiet" in s:
    print("0200: apfs_vnops.c already quiet")
else:
    old_dbg = """\tprintf("SWEET APFS RD dbg: dir=%llu flags=0x%x ext=%d count=%d pos=%lld err=%d full=%d vfc=0x%x kern=0x%x user=%d\\n",
\t    (unsigned long long)an->an_id, ap->a_flags, rc.rd_extended, rc.rd_count,
\t    (long long)rc.rd_pos, error, rc.rd_full ? 1 : 0,
\t    vp->v_mount->mnt_vtable->vfc_vfsflags, vp->v_mount->mnt_kern_flag,
\t    uio_isuserspace(ap->a_uio) ? 1 : 0); /* 0198 APFS RD dbg 0199 ctx */
"""
    if old_dbg in s:
        s = s.replace(old_dbg, "\t/* 0200 quiet: APFS readdir debug removed */\n", 1)
        p.write_text(s)
        print("0200: apfs_vnops.c debug removed")
    else:
        print("0200: apfs debug anchor not found (check manually)")
