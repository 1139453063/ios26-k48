#!/usr/bin/env python3
"""0195: make early-boot panics persist to UFS sweetlog.

stage423/425 panic inside IOPlatformExpert -> configure -> processTopLevel
-> createNubs -> pingConfig -> configThread -> kernel_thread_start ->
thread_create -> recount_thread_init -> zalloc_flags, long before BSD
init calls sweet_ufs_rootdev()/sweet_ufs_init().  su.ready therefore stays
false, so 0172's sweet_log_flush_panic() is a no-op and the panic string
never reaches UFS.

Three small hooks:
 1. bsd/dev/sweet_ufs.c: new sweet_ufs_log_boot_init() does the hardware-only
    UFS bring-up (DT reg, ml_io_map, DMA/stage buffers, host takeover, TUR,
    ufs_find_partition), sets su.writable/su.ready and flushes the ring once.
    It leaves bdev/cdev/devfs registration and sweet_log_start() to the real
    sweet_ufs_init() (which now skips hardware setup when su.ready is set).
 2. iokit/Kernel/IOPlatformExpert.cpp: call sweet_ufs_log_boot_init() at the
    top of IODTPlatformExpert::configure(), before processTopLevel() starts
    creating nubs / kernel threads.
 3. osfmk/kern/printf.c: consdebug_putc()/consdebug_putc_unbuffered() feed
    their characters into sweet_log_append(); panic() prints its
    "panic(cpu ...)" string through consdebug_putc and does not go through
    _cnputs(), so without this the ring would miss the panic text and 0172's
    flush right after paniclog_append_noflush("\\n") would not save it.
"""
from pathlib import Path
import sys

# ---- 1. sweet_ufs.c -------------------------------------------------------
p = Path("bsd/dev/sweet_ufs.c")
s = p.read_text()
if "0195 sweet_ufs_log_boot_init" in s:
    print("0195: sweet_ufs.c already applied")
else:
    a = "\tbool ready;\n"
    if s.count(a) != 1:
        print("0195: su.ready anchor count=", s.count(a))
        sys.exit(1)
    s = s.replace(a, "\tbool ready;\n\tbool log_boot;\t\t\t\t\t/* 0195 early log-only init ran */\n", 1)

    a = "static int\nsweet_ufs_init(void)\n{\n"
    if s.count(a) != 1:
        print("0195: sweet_ufs_init anchor count=", s.count(a))
        sys.exit(1)
    early = r'''/* 0195 sweet_ufs_log_boot_init: hardware-only early bring-up so early panics persist. */
static int sweet_log_flush(bool may_sleep);
bool
sweet_ufs_log_boot_init(void)
{
	DTEntry node;
	uintptr_t const *reg = NULL;
	unsigned int size = 0;
	char want[64] = "userdata";
	uint32_t rw = 0, cache = 1, wait = 1;
	ppnum_t pn;
	int error;

	if (su.ready) {
		return true;
	}
	if (su.regs != 0) {
		return false;
	}
	if (SecureDTLookupEntry(NULL, "/sweet-ufs", &node) != kSuccess ||
	    SecureDTGetProperty(node, "reg", (void const **)&reg, &size) != kSuccess ||
	    size < 2 * sizeof(uintptr_t)) {
		printf("SWEET UFS: early log: no /sweet-ufs node\n");
		return false;
	}
	PE_parse_boot_argn("ufsroot", want, sizeof(want));
	PE_parse_boot_argn("ufsrw", &rw, sizeof(rw));
	PE_parse_boot_argn("ufscache", &cache, sizeof(cache));
	PE_parse_boot_argn("ufswait", &wait, sizeof(wait));
	su.cache = (cache == 1);
	su.wait = (wait == 1);
	printf("SWEET UFS: early log-only init enter (reg 0x%lx/0x%lx)\n",
	    (unsigned long)reg[0], (unsigned long)reg[1]);
	su.regs = ml_io_map(reg[0], reg[1]);
	if (kmem_alloc_contig(kernel_map, &su.dma, DMA_SIZE, PAGE_MASK, 0, 0,
	    KMA_DATA | KMA_ZERO | KMA_PERMANENT, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		printf("SWEET UFS: early log: no contiguous DMA memory\n");
		return false;
	}
	pn = pmap_find_phys(kernel_pmap, (addr64_t)su.dma);
	if (!pn) {
		printf("SWEET UFS: early log: no DMA PA\n");
		return false;
	}
	su.dma_pa = ptoa_64(pn);
	if (kmem_alloc(kernel_map, &su.stage, BOUNCE_SIZE,
	    KMA_DATA | KMA_PERMANENT, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		printf("SWEET UFS: early log: no staging buffer\n");
		return false;
	}
	su.lun = 0;
	su.secsize = DEV_BSIZE;
	lck_mtx_lock(&sweet_ufs_lock);
	su.inio = true;
	error = ufs_take_over_host();
	if (!error) {
		static const uint8_t tur[6] = { 0x00 };
		for (int i = 0; i < 3 && (error = ufs_scsi(tur, sizeof(tur), 0, false)); i++) {
		}
	}
	if (!error) {
		error = ufs_find_partition(want);
	}
	su.inio = false;
	lck_mtx_unlock(&sweet_ufs_lock);
	if (error) {
		printf("SWEET UFS: early log: UFS hardware init failed err=%d\n", error);
		return false;
	}
	su.writable = (rw != 0);
	su.ready = true;
	su.log_boot = true;
	printf("SWEET UFS: early log-only init ok: lun %u first 0x%llx blocks %llu writable %d\n",
	    su.lun, su.first_block, su.nblocks, su.writable);
	/* Flush everything the console produced so far into the persistent ring. */
	(void)sweet_log_flush(false);
	return true;
}

'''
    s = s.replace(a, early + a, 1)

    # Move rw parsing before the hardware block and wrap the hardware block
    # in if (!su.ready) so the later rootdev init only registers bdev/devfs.
    old = '''	PE_parse_boot_argn("ufsroot", want, sizeof(want));
	uint32_t rw = 0;
	PE_parse_boot_argn("ufsrw", &rw, sizeof(rw));
	uint32_t cache = 1, wait = 1;
	PE_parse_boot_argn("ufscache", &cache, sizeof(cache));
	PE_parse_boot_argn("ufswait", &wait, sizeof(wait));
	su.cache = (cache == 1);
	su.wait = (wait == 1);

	sweet_trace("SWEET UFS: init enter (reg 0x%lx/0x%lx)\\n",
'''
    new = '''	PE_parse_boot_argn("ufsroot", want, sizeof(want));
	uint32_t rw = 0;
	PE_parse_boot_argn("ufsrw", &rw, sizeof(rw));
	uint32_t cache = 1, wait = 1;
	PE_parse_boot_argn("ufscache", &cache, sizeof(cache));
	PE_parse_boot_argn("ufswait", &wait, sizeof(wait));
	su.cache = (cache == 1);
	su.wait = (wait == 1);

	if (!su.ready) {	/* 0195: early log-only init may already own the hardware */
	sweet_trace("SWEET UFS: init enter (reg 0x%lx/0x%lx)\\n",
'''
    if s.count(old) != 1:
        print("0195: init head anchor count=", s.count(old))
        sys.exit(1)
    s = s.replace(old, new, 1)

    old = '''	if (error) {
		return error;
	}

	su.bmajor = bdevsw_add(-1, &sweet_ufs_bdevsw);
'''
    new = '''	if (error) {
		return error;
	}
	}	/* 0195: !su.ready hardware init */

	su.bmajor = bdevsw_add(-1, &sweet_ufs_bdevsw);
'''
    if s.count(old) != 1:
        print("0195: init tail anchor count=", s.count(old))
        sys.exit(1)
    s = s.replace(old, new, 1)

    old = """	/* Only now, with the partition bounds known, can writes be allowed. */
	sweet_capture_prev_log();
	su.writable = (rw != 0);
	su.ready = true;
"""
    new = """	/* Only now, with the partition bounds known, can writes be allowed. */
	sweet_capture_prev_log();
	su.writable = (rw != 0);
	su.ready = true;
	su.log_boot = false;	/* 0195: normal bdev/devfs registration is done */
"""
    if s.count(old) != 1:
        print("0195: writable/ready anchor count=", s.count(old))
        sys.exit(1)
    s = s.replace(old, new, 1)

    old = """	printf("SWEET UFS: rootdev enter\\n");
	if (!su.ready) {
"""
    new = """	printf("SWEET UFS: rootdev enter\\n");
	if (!su.ready || su.log_boot) {	/* 0195: early log-only init still needs bdev/devfs */
"""
    if s.count(old) != 1:
        print("0195: rootdev anchor count=", s.count(old))
        sys.exit(1)
    s = s.replace(old, new, 1)

    p.write_text(s)
    print("0195: sweet_ufs.c patched")

# ---- 2. IOPlatformExpert.cpp ---------------------------------------------
p = Path("iokit/Kernel/IOPlatformExpert.cpp")
s = p.read_text()
if "0195 sweet_ufs_log_boot_init" in s:
    print("0195: IOPlatformExpert.cpp already applied")
else:
    a = '''bool
IODTPlatformExpert::configure( IOService * provider )
{
'''
    if s.count(a) != 1:
        print("0195: IODTPlatformExpert::configure anchor count=", s.count(a))
        sys.exit(1)
    repl = '''#if defined(ARM64_BOARD_CONFIG_SWEET)
extern "C" void sweet_ufs_log_boot_init(void);	/* 0195: bsd/dev/sweet_ufs.c */
#endif

bool
IODTPlatformExpert::configure( IOService * provider )
{
#if defined(ARM64_BOARD_CONFIG_SWEET)
	/* 0195 sweet_ufs_log_boot_init: bring UFS up for persistent logs before
	 * processTopLevel() publishes nubs and starts early kernel threads. */
	sweet_ufs_log_boot_init();
#endif
'''
    s = s.replace(a, repl, 1)
    p.write_text(s)
    print("0195: IOPlatformExpert.cpp patched")

# ---- 3. printf.c consdebug_putc hooks ------------------------------------
p = Path("osfmk/kern/printf.c")
s = p.read_text()
if "0195 sweet_log_append" in s:
    print("0195: printf.c already applied")
else:
    a = '''void
consdebug_putc(char c)
{
	console_write_char(c);
'''
    if s.count(a) != 1:
        print("0195: consdebug_putc anchor count=", s.count(a))
        sys.exit(1)
    repl = '''void
consdebug_putc(char c)
{
#if defined(ARM64_BOARD_CONFIG_SWEET)
	/* 0195 sweet_log_append: panic() prints its string via consdebug_putc,
	 * bypassing _cnputs(); capture it in the persistent sweetlog ring. */
	{ extern void sweet_log_append(const char *, int); sweet_log_append(&c, 1); }
#endif
	console_write_char(c);
'''
    s = s.replace(a, repl, 1)

    a = '''void
consdebug_putc_unbuffered(char c)
{
	console_write_unbuffered(c);
'''
    if s.count(a) != 1:
        print("0195: consdebug_putc_unbuffered anchor count=", s.count(a))
        sys.exit(1)
    repl = '''void
consdebug_putc_unbuffered(char c)
{
#if defined(ARM64_BOARD_CONFIG_SWEET)
	/* 0195 sweet_log_append: keep early/panic debug output in the ring too. */
	{ extern void sweet_log_append(const char *, int); sweet_log_append(&c, 1); }
#endif
	console_write_unbuffered(c);
'''
    s = s.replace(a, repl, 1)
    p.write_text(s)
    print("0195: printf.c patched")
