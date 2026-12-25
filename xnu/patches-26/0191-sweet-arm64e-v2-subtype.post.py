#!/usr/bin/env python3
"""0191: accept iOS 27.3.1 arm64e ABI-v2 CPU subtype (0x0c) on sweet.

27.3.1 userland Mach-O headers use cpusubtype 0x8000000c (low subtype 12)
instead of the old 0x80000002 (CPU_SUBTYPE_ARM64E = 2).  XNU's sweet
arm64e patches only teach ml_grade_binary / match_subtype about subtype 2,
so every 27.3.1 binary (including /sbin/launchd and dyld) fails exec with
LOAD_BADARCH -> exec exit reason BAD_MACHO and panics initproc.

Treat subtype 12 the same as CPU_SUBTYPE_ARM64E in the sweet-specific paths.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path.cwd()
SUBTYPE_V2 = "0x0c"


def patch(path, fn):
    p = ROOT / path
    s = p.read_text()
    ns = fn(s)
    if ns == s:
        print(f"0191: {path} unchanged (already patched or anchor not hit)")
        return
    p.write_text(ns)
    print(f"0191: patched {path}")


def machdep_fn(s):
    pat = re.compile(r"(case CPU_SUBTYPE_ARM64E:\n)(\s*)(return grade_arm64e_binary\(execfeatures\);)")
    if f"case {SUBTYPE_V2}:" in s:
        return s
    return pat.sub(lambda m: m.group(1) + m.group(2) + f"case {SUBTYPE_V2}: /* iOS 27.3.1 arm64e ABI v2 */\n" + m.group(2) + m.group(3), s)


def shared_region_fn(s):
    old_exist = "(exist == CPU_SUBTYPE_ARM64_ALL || exist == CPU_SUBTYPE_ARM64_V8 || exist == CPU_SUBTYPE_ARM64E)"
    new_exist = "(exist == CPU_SUBTYPE_ARM64_ALL || exist == CPU_SUBTYPE_ARM64_V8 || exist == CPU_SUBTYPE_ARM64E || exist == 0x0c)"
    old_new = "(new == CPU_SUBTYPE_ARM64_ALL || new == CPU_SUBTYPE_ARM64_V8 || new == CPU_SUBTYPE_ARM64E)"
    new_new = "(new == CPU_SUBTYPE_ARM64_ALL || new == CPU_SUBTYPE_ARM64_V8 || new == CPU_SUBTYPE_ARM64E || new == 0x0c)"
    if new_exist in s:
        return s
    return s.replace(old_exist, new_exist, 1).replace(old_new, new_new, 1)


patch("bsd/dev/arm/kern_machdep.c", machdep_fn)
patch("osfmk/vm/vm_shared_region.c", shared_region_fn)