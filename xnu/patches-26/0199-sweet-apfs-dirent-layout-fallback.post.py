#!/usr/bin/env python3
"""0199: make APFS readdir hand 64-bit userland extended dirents even when
the syscall arrives with a_flags == 0; clear MNTK_DENY_READDIREXT on APFS
mounts; log vfc/kern/user for diagnosis."""
from pathlib import Path

# ---------- 1) apfs_vnop_readdir: extended for userspace + ctx debug ----------
p = Path("bsd/miscfs/apfs/apfs_vnops.c")
s = p.read_text()
if "0199 extended-for-user" not in s:
    old = """\trc.rd_extended = (ap->a_flags & VNODE_READDIR_EXTENDED) != 0;
\trc.rd_uio = ap->a_uio;
"""
    new = """\trc.rd_extended = (ap->a_flags & VNODE_READDIR_EXTENDED) != 0;
\t/* 0199 extended-for-user: stage0's readdir reached APFS with flags=0 but
\t * parses the 64-bit struct direntry (d_reclen at 0x10, d_name at 0x15).
\t * Any caller handing us a userspace buffer expects the extended layout. */
\tif (ap->a_flags == 0 && uio_isuserspace(ap->a_uio)) {
\t\trc.rd_extended = true;
\t}
\trc.rd_uio = ap->a_uio;
"""
    assert s.count(old) == 1, s.count(old)
    s = s.replace(old, new, 1)
    p.write_text(s)
    print("0199: apfs_vnops.c extended-for-user patched")
else:
    print("0199: apfs_vnops.c extended-for-user already applied")

s = p.read_text()
if "0199 ctx" not in s:
    old_dbg = """\tprintf("SWEET APFS RD dbg: dir=%llu flags=0x%x ext=%d count=%d pos=%lld err=%d full=%d\\n",
\t    (unsigned long long)an->an_id, ap->a_flags, rc.rd_extended, rc.rd_count,
\t    (long long)rc.rd_pos, error, rc.rd_full ? 1 : 0); /* 0198 APFS RD dbg */
"""
    new_dbg = """\tprintf("SWEET APFS RD dbg: dir=%llu flags=0x%x ext=%d count=%d pos=%lld err=%d full=%d vfc=0x%x kern=0x%x user=%d\\n",
\t    (unsigned long long)an->an_id, ap->a_flags, rc.rd_extended, rc.rd_count,
\t    (long long)rc.rd_pos, error, rc.rd_full ? 1 : 0,
\t    vp->v_mount->mnt_vtable->vfc_vfsflags, vp->v_mount->mnt_kern_flag,
\t    uio_isuserspace(ap->a_uio) ? 1 : 0); /* 0198 APFS RD dbg 0199 ctx */
"""
    assert s.count(old_dbg) == 1, s.count(old_dbg)
    s = s.replace(old_dbg, new_dbg, 1)
    p.write_text(s)
    print("0199: apfs_vnops.c ctx debug patched")
else:
    print("0199: apfs_vnops.c ctx debug already applied")

# ---------- 2) apfs_vfsops.c: clear MNTK_DENY_READDIREXT ----------
p = Path("bsd/miscfs/apfs/apfs_vfsops.c")
s = p.read_text()
if "0199 clear DENY_READDIREXT" in s:
    print("0199: apfs_vfsops.c already applied")
else:
    old = """\t    (unsigned long long)am->am_vol.alloc_count, am->am_nx.block_size);
\treturn 0;
}"""
    new = """\t    (unsigned long long)am->am_vol.alloc_count, am->am_nx.block_size);
\t/* 0199 clear DENY_READDIREXT: APFS supports extended dirents; do not let
\t * root mount setup force vnode_readdir64() through the legacy converter. */
\tmp->mnt_kern_flag &= ~MNTK_DENY_READDIREXT;
\treturn 0;
}"""
    assert s.count(old) == 1, s.count(old)
    s = s.replace(old, new, 1)
    p.write_text(s)
    print("0199: apfs_vfsops.c patched")
