/* sweet glue for ios-hyper's APFS/ramfs sources (0190). */
#include <sys/types.h>
#include <sys/errno.h>
#include <stdbool.h>
#include <mach/mach_types.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <kern/recount.h>
#include <machine/machine_routines.h>

void
thread_runnable_and_run_self(uint64_t *runnable, uint64_t *run)
{
	thread_t thread = current_thread();
	boolean_t istate = ml_set_interrupts_enabled(FALSE);
	uint64_t now = mach_absolute_time();

	*runnable = thread->runnable_timer.all_bits + (now - thread->runnable_timer.tstamp);
	*run = recount_current_thread_time_mach();
	ml_set_interrupts_enabled(istate);
}

/* ramfs flash persistence (ios-hyper board storage) is unused on sweet: /private/var is RAM-only. */
int
hakios_vblk_rw(uint64_t offset, void *data, size_t len, bool write)
{
	(void)offset; (void)data; (void)len; (void)write;
	return EIO;
}

uint64_t
hakios_vblk_bytes(void)
{
	return 0;
}

int
hakios_vblk_flush(void)
{
	return 0;
}

int
hakios_disk0_publish(uint64_t bytes)
{
	(void)bytes;
	return EIO;
}

uint64_t
hakios_ufs_store_first(void)
{
	return 0;
}

uint64_t
hakios_ufs_store_bytes(void)
{
	return 0;
}

int
hakios_ufs_store_rw(uint64_t offset, void *data, size_t len, bool write)
{
	(void)offset; (void)data; (void)len; (void)write;
	return EIO;
}
