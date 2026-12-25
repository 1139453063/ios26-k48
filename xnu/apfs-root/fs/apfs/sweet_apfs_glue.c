/* sweet glue for ios-hyper's APFS/ramfs sources (0190). */
#include <sys/types.h>
#include <sys/errno.h>
#include <stdbool.h>
#include <mach/mach_types.h>
#include <stdint.h>

/* Lock-wait diagnostics only (apfs_vnops lock_take); no struct thread definitions
 * are visible to this BSD file in the sweet kernel build, so report zero. */
void
thread_runnable_and_run_self(uint64_t *runnable, uint64_t *run)
{
	if (runnable) *runnable = 0;
	if (run) *run = 0;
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
