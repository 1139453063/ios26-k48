#!/usr/bin/env python3
"""0206: fix the 0204 string-literal write bug that panicked launchd exec.

sweet_ov_mkdirs_parent() temporarily writes '\0' over every '/' while it
walks the path.  0204 called it with a string literal:
    sweet_ov_mkdirs_parent("/private/var/local/inject.conf");
which points into the read-only kernel static region; the strb faults:
    panic(cpu 4 caller ...): Unexpected fault in kernel static region at pc
    _sweet_ov_mkdirs_parent+0x60  (lr +0x3c)
right after "sweet-stage0: exec /sbin/launchd.darwin".
Give it a writable stack copy instead.
"""
from pathlib import Path

p = Path("bsd/vfs/vfs_syscalls.c")
s = p.read_text()
if "0206 sysfix mkdir writable path" in s:
    print("0206: vfs_syscalls.c already applied")
else:
    old = '\t\t\tsweet_ov_mkdirs_parent("/private/var/local/inject.conf");\n'
    new = ('\t\t\t/* 0206 sysfix mkdir writable path: sweet_ov_mkdirs_parent\n'
           '\t\t\t * writes NULs into its argument, so never pass a literal. */\n'
           '\t\t\t{\n'
           '\t\t\t\tchar cpath[64];\n'
           '\t\t\t\tsnprintf(cpath, sizeof(cpath), "/private/var/local/inject.conf");\n'
           '\t\t\t\tsweet_ov_mkdirs_parent(cpath);\n'
           '\t\t\t}\n')
    assert s.count(old) == 1, s.count(old)
    s = s.replace(old, new, 1)
    p.write_text(s)
    print("0206: vfs_syscalls.c patched")