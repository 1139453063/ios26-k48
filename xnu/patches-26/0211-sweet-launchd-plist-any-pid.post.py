#!/usr/bin/env python3
"""0211: extend the launchd.plist redirect to launchd_cache_loader.

stage439 shows `/usr/libexec/launchd_cache_loader` being exec'd right before
the `Code: /System/Library/xpc/launchd.plist Sig: ...` messages, so the
process that actually reads launchd.plist on this iOS27 userland is not PID 1.
0209 only redirected PID 1, leaving the stale (uncleaned) stock plist in use.
Redirect for PID 1 and any process whose comm starts with "launchd_cache".
"""
from pathlib import Path

p = Path("bsd/vfs/vfs_syscalls.c")
s = p.read_text()
if "0211 launchd plist any-pid redirect" in s:
    print("0211: already applied")
else:
    old = """\t/* 0209 launchd plist redirect: read-only APFS root lacks the cleaned
\t * overlay launchd.plist; launchd (pid 1) opens the ramfs copy instead. */
\tif (segflg == UIO_USERSPACE && path != 0 &&
\t    vfs_context_proc(ctx)->p_pid == 1) {
"""
    new = """\t/* 0211 launchd plist any-pid redirect: launchd_cache_loader (not only
\t * PID 1) is the process that reads /System/Library/xpc/launchd.plist. */
\tif (segflg == UIO_USERSPACE && path != 0 &&
\t    (vfs_context_proc(ctx)->p_pid == 1 ||
\t    strncmp(vfs_context_proc(ctx)->p_comm, "launchd_cache", 13) == 0)) {
"""
    if s.count(old) != 1:
        raise SystemExit("0211: 0209 redirect anchor count=%d" % s.count(old))
    s = s.replace(old, new, 1)
    old_printf = '\t\t\tprintf("[sweet] launchd.plist redirected to ramfs\\n");\n'
    new_printf = ('\t\t\tprintf("[sweet] launchd.plist redirected to ramfs (pid %d %s)\\n",\n'
                  '\t\t\t    vfs_context_proc(ctx)->p_pid, vfs_context_proc(ctx)->p_comm);\n')
    if s.count(old_printf) != 1:
        raise SystemExit("0211: redirect printf anchor count=%d" % s.count(old_printf))
    s = s.replace(old_printf, new_printf, 1)
    p.write_text(s)
    print("0211: vfs_syscalls.c patched")
print("0211: done")