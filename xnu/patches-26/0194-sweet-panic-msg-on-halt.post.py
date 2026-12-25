#!/usr/bin/env python3
"""0194: echo the formatted panic message from PEHaltRestartInternal.

stage423 panics very early (SweetPlatformExpert::start -> IOConfigThread ->
kernel_thread_start -> recount_thread_init -> zalloc_flags), long before
sweet_ufs_init() is reachable, so the 0172 UFS ring flush cannot run and the
panic string at the top of the rolling glass console is scrolled away.

The 0184 SWEETSHUT line is printed by PEHaltRestartInternal right before the
panic path calls halt_all_cpus(), and it is visible on screen (and follows the
paniclog dump).  Print debugger_message there as `panicmsg=[...]` so a single
photo of the panic screen carries the exact panic(cpu ...) string.
"""
from pathlib import Path

p = Path("iokit/Kernel/IOPlatformExpert.cpp")
s = p.read_text()

decl = 'extern "C" { extern const char *debugger_message; }\n\n'
anchor_fn = "int\nPEHaltRestartInternal(unsigned int type, uint32_t details)\n"
if decl not in s:
    n = s.count(anchor_fn)
    if n != 1:
        raise SystemExit(f"0194: PEHaltRestartInternal anchor count={n}")
    s = s.replace(anchor_fn, decl + anchor_fn, 1)

old = '\t\tprintf("SWEETSHUT: haltrestart type=%u caller=%p\\n", type, __builtin_return_address(0));\n'
new = ('\t\tprintf("SWEETSHUT: haltrestart type=%u caller=%p panicmsg=[%s]\\n",\n'
       '\t\t    type, __builtin_return_address(0),\n'
       '\t\t    debugger_message ? debugger_message : "(null)");\n')
if old in s:
    s = s.replace(old, new, 1)
    print("0194: SWEETSHUT line now carries panicmsg")
elif new in s:
    print("0194: already applied")
else:
    raise SystemExit("0194: SWEETSHUT anchor not found")

p.write_text(s)
print("0194: done")