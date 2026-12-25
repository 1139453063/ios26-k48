#!/usr/bin/env python3
"""0193: keep the sweet crash-log mirror out of the XNU VM free lists.

0089 maps the persistent uncached console mirror at physical
0x1fe000000 (4 MiB ring + header) with ml_io_map_wcomb().  With the
previous XNU range this PA sat above managed DRAM; after the 8 GiB
sweet memory map exposes the full range, the VM hands the same pages
out as ordinary user pages.  When shared_region_pager_data_request()
later frees one of them, pmap_assert_free() sees the kernel mirror PTE:

  panic(cpu 4 caller ...): pmap_assert_free: Found at least one mapping
  to 0x1fe058000. First PTEP (...) is a Kernel CPU mapping @pmap.c:2945

Reserve [0x1fe000000, 0x1fe401000) at vm_page_bootstrap: leave those
vm_page frames initialized but never put them on the free lists.  They
stay accounted as wired pages and the mirror mapping remains valid.
"""
import pathlib
import sys

p = pathlib.Path("osfmk/vm/vm_resident.c")
if not p.exists():
    print("0193: missing", p)
    sys.exit(1)
s = p.read_text()
if "sweet_is_log_mirror_page" in s:
    print("0193: already patched")
    sys.exit(0)

helper = r'''
/* 0193: 0089's uncached crash-log mirror at 0x1fe000000..0x1fe401000 must stay out of the VM. */
#define SWEET_LOG_MIRROR_PA_START  0x1fe000000ULL
#define SWEET_LOG_MIRROR_PA_END    (SWEET_LOG_MIRROR_PA_START + 0x401000ULL)
static bool
sweet_is_log_mirror_page(ppnum_t pn)
{
	uint64_t pa = (uint64_t)pn << PAGE_SHIFT;
	return pa >= SWEET_LOG_MIRROR_PA_START && pa < SWEET_LOG_MIRROR_PA_END;
}

'''
fn_anchor = "pmap_startup(\n\tvm_offset_t     *startp,\n\tvm_offset_t     *endp)\n{"
if s.count(fn_anchor) != 1:
    print("0193: pmap_startup anchor not unique:", s.count(fn_anchor))
    sys.exit(1)
# insert helper before the vm_page_bootstrap comment block (outside any attribute)
boot_anchor = "/*\n *\tvm_page_bootstrap:"
if s.count(boot_anchor) != 1:
    print("0193: vm_page_bootstrap comment anchor not unique:", s.count(boot_anchor))
    sys.exit(1)
bi = s.index(boot_anchor)
s = s[:bi] + helper + s[bi:]

old1 = '''\t\tif (vm_himemory_mode) {
\t\t\tvm_page_release_startup(vm_page_get(i));
\t\t}'''
new1 = '''\t\tif (vm_himemory_mode && !sweet_is_log_mirror_page(phys_page)) {
\t\t\t/* 0193: keep the crash-log mirror pages wired and off the free lists */
\t\t\tvm_page_release_startup(vm_page_get(i));
\t\t}'''
if s.count(old1) != 1:
    print("0193: release loop 1 anchor not unique:", s.count(old1))
    sys.exit(1)
s = s.replace(old1, new1, 1)

old2 = '''\t\t\tif (!VMP_ERROR_GET(vm_page_get(i))) {
\t\t\t\tvm_page_release_startup(vm_page_get(i));
\t\t\t}'''
new2 = '''\t\t\tif (!VMP_ERROR_GET(vm_page_get(i)) &&
\t\t\t    !sweet_is_log_mirror_page(VM_PAGE_GET_PHYS_PAGE(vm_page_get(i)))) {
\t\t\t\t/* 0193: keep the crash-log mirror pages wired and off the free lists */
\t\t\t\tvm_page_release_startup(vm_page_get(i));
\t\t\t}'''
if s.count(old2) != 1:
    print("0193: release loop 2 anchor not unique:", s.count(old2))
    sys.exit(1)
s = s.replace(old2, new2, 1)
p.write_text(s)
print("0193: patched", p)
