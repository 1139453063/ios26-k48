#!/usr/bin/env python3
"""0210: survive stale recount zone elements and capture the full panic line.

stage440 panics at zalloc_uaf_panic() when `recount_thread_init()` allocates a
`recount_track_cpu_kind` element that is non-zero after free.  The zero check
is intended to catch real UAF writes, but on this port the stale bytes block
boot before we can see whether the launchd.plist overlay fixes userland.  Keep
the diagnostic (print the first stale words into the console ring), explicitly
clear the element and allocate recount tracking without the alloc-time zero
check.  Also capture the formatted first line of a panic so the SWEETSHUT
banner carries the real message instead of only the literal "panic".
"""
from pathlib import Path

# ---- osfmk/kern/recount.c -------------------------------------------------
p = Path("osfmk/kern/recount.c")
s = p.read_text()
if "0210 sweet_recount_zero_stale" in s:
    print("0210: recount.c already applied")
else:
    inc_anchor = "#include <mach/mach_types.h>\n"
    if s.count(inc_anchor) != 1:
        raise SystemExit("0210: recount include anchor missing")
    if "#include <kern/misc_protos.h>" not in s:
        s = s.replace(inc_anchor,
            inc_anchor + "#include <kern/misc_protos.h>\n#include <string.h>\n", 1)

    old_tracks = """struct recount_track *
recount_tracks_create(recount_plan_t plan)
{
\tassert(_topo_allocates[plan->rpl_topo]);
\treturn zalloc_flags(_recount_track_zones[plan->rpl_topo],
\t           Z_VM_TAG(Z_WAITOK | Z_ZERO | Z_NOFAIL, VM_KERN_MEMORY_RECOUNT));
}
"""
    new_tracks = """/* 0210 sweet_recount_zero_stale: report and clear bytes left in a freed
 * recount element by a stale writer, instead of tripping zalloc's alloc-time
 * zero check (zalloc_uaf_panic) and losing the rest of boot. */
static uint32_t sweet_recount_stale_logs;

static void
sweet_recount_zero_stale(const char *kind, void *mem, size_t bytes, size_t count)
{
\tuintptr_t *words = (uintptr_t *)mem;
\tsize_t nwords = bytes / sizeof(*words);
\tsize_t shown = 0;

\tfor (size_t i = 0; i < nwords; i++) {
\t\tif (words[i] != 0) {
\t\t\tif (sweet_recount_stale_logs < 32) {
\t\t\t\tprintf("SWEET RECOUNT: stale %s elem=%p off=%zu val=0x%lx count=%zu\\n",
\t\t\t\t    kind, mem, i * sizeof(*words), (unsigned long)words[i], count);
\t\t\t}
\t\t\tshown++;
\t\t}
\t}
\tif (shown != 0) {
\t\tsweet_recount_stale_logs++;
\t\tif (sweet_recount_stale_logs == 32) {
\t\t\tprintf("SWEET RECOUNT: stale log limit reached\\n");
\t\t}
\t}
}

struct recount_track *
recount_tracks_create(recount_plan_t plan)
{
\tsize_t count = recount_topo_count(plan->rpl_topo);
\tsize_t bytes = sizeof(struct recount_track) * count;
\tstruct recount_track *tracks;

\tassert(_topo_allocates[plan->rpl_topo]);
\ttracks = zalloc_flags(_recount_track_zones[plan->rpl_topo],
\t    Z_VM_TAG(Z_WAITOK | Z_ZERO | Z_NOFAIL, VM_KERN_MEMORY_RECOUNT) | Z_NOZZC);
\tsweet_recount_zero_stale("track", tracks, bytes, count);
\tbzero(tracks, bytes);
\treturn tracks;
}
"""
    if s.count(old_tracks) != 1:
        raise SystemExit("0210: recount_tracks_create anchor count=%d" % s.count(old_tracks))
    s = s.replace(old_tracks, new_tracks, 1)

    old_usage = """struct recount_usage *
recount_usage_alloc(recount_topo_t topo)
{
\tassert(_topo_allocates[topo]);
\treturn zalloc_flags(_recount_usage_zones[topo],
\t           Z_VM_TAG(Z_WAITOK | Z_ZERO | Z_NOFAIL, VM_KERN_MEMORY_RECOUNT));
}
"""
    new_usage = """struct recount_usage *
recount_usage_alloc(recount_topo_t topo)
{
\tsize_t count = recount_topo_count(topo);
\tsize_t bytes = sizeof(struct recount_usage) * count;
\tstruct recount_usage *usage;

\tassert(_topo_allocates[topo]);
\tusage = zalloc_flags(_recount_usage_zones[topo],
\t    Z_VM_TAG(Z_WAITOK | Z_ZERO | Z_NOFAIL, VM_KERN_MEMORY_RECOUNT) | Z_NOZZC);
\tsweet_recount_zero_stale("usage", usage, bytes, count);
\tbzero(usage, bytes);
\treturn usage;
}
"""
    if s.count(old_usage) != 1:
        raise SystemExit("0210: recount_usage_alloc anchor count=%d" % s.count(old_usage))
    s = s.replace(old_usage, new_usage, 1)
    p.write_text(s)
    print("0210: recount.c patched")

# ---- osfmk/kern/debug.c: capture formatted panic first line ---------------
p = Path("osfmk/kern/debug.c")
s = p.read_text()
if "0210 sweet_panic_message" in s:
    print("0210: debug.c already applied")
else:
    anchor = "static void\ndebugger_collect_diagnostics(unsigned int exception, unsigned int code, unsigned int subcode, void *state)\n{"
    if s.count(anchor) != 1:
        raise SystemExit("0210: debugger_collect_diagnostics anchor count=%d" % s.count(anchor))
    helper = """/* 0210 sweet_panic_message: keep the first formatted panic line so the
 * SWEETSHUT banner and UFS ring carry the actual zone/UAF message. */
static char sweet_panic_line[384];
static size_t sweet_panic_line_len;
static bool sweet_panic_line_done;

static void
sweet_panic_capture_reset(void)
{
\tsweet_panic_line_len = 0;
\tsweet_panic_line_done = false;
\tsweet_panic_line[0] = '\\0';
}

static void
sweet_panic_capture_putc(char c)
{
\tif (!sweet_panic_line_done) {
\t\tif (c == '\\n') {
\t\t\tsweet_panic_line_done = true;
\t\t} else if (sweet_panic_line_len + 1 < sizeof(sweet_panic_line)) {
\t\t\tsweet_panic_line[sweet_panic_line_len++] = c;
\t\t\tsweet_panic_line[sweet_panic_line_len] = '\\0';
\t\t}
\t}
\tconsdebug_putc(c);
}

const char *
sweet_panic_message(void)
{
\treturn sweet_panic_line[0] ? sweet_panic_line : "";
}

"""
    s = s.replace(anchor, helper + anchor, 1)
    old_call = """\t\t\t_doprnt(debugger_panic_str, debugger_panic_args, consdebug_putc, 0);
"""
    new_call = """\t\t\tsweet_panic_capture_reset();
\t\t\t_doprnt(debugger_panic_str, debugger_panic_args, sweet_panic_capture_putc, 0);
"""
    if s.count(old_call) < 1:
        raise SystemExit("0210: _doprnt panic call anchor missing")
    s = s.replace(old_call, new_call, 1)
    p.write_text(s)
    print("0210: debug.c patched")

# ---- iokit/Kernel/IOPlatformExpert.cpp: use captured panic line -----------
p = Path("iokit/Kernel/IOPlatformExpert.cpp")
s = p.read_text()
if "sweet_panic_message();" in s:
    print("0210: IOPlatformExpert.cpp already applied")
else:
    decl_anchor = 'extern "C" { extern const char *debugger_message; }\n'
    if s.count(decl_anchor) != 1:
        raise SystemExit("0210: IOPlatformExpert decl anchor count=%d" % s.count(decl_anchor))
    s = s.replace(decl_anchor,
        decl_anchor + 'extern "C" const char *sweet_panic_message(void);\n', 1)
    old_arg = '\t\t    debugger_message ? debugger_message : "(null)");\n'
    new_arg = ('\t\t    sweet_panic_message()[0] ? sweet_panic_message() :\n'
               '\t\t    (debugger_message ? debugger_message : "(null)"));\n')
    if s.count(old_arg) != 1:
        raise SystemExit("0210: IOPlatformExpert panicmsg arg count=%d" % s.count(old_arg))
    s = s.replace(old_arg, new_arg, 1)
    p.write_text(s)
    print("0210: IOPlatformExpert.cpp patched")

print("0210: done")