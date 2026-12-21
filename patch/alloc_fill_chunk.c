/*
 * Sparse parser FILL chunk allocation fix.
 *
 * Defect: the memalign size computation (blk_sz + 0x3f) & ~0x3f can wrap
 * in 32-bit arithmetic when blk_sz > 0xFFFFFFC0. The FILL write loop uses
 * the original blk_sz, so a wrapped allocation (small) receives a large fill.
 *
 * Fix: reject blk_sz values that would overflow the rounding operation,
 * before calling memalign. Also validate zero-size explicitly.
 *
 * This is the reference implementation of the patched allocation path.
 * The actual LK binary is prebuilt; this file shows the fix in C form.
 */

#include <stdint.h>
#include <stdlib.h>

/* Allocator interface (LK memalign) */
extern void *memalign(size_t alignment, size_t size);
extern void free(void *ptr);

/*
 * Patched FILL chunk allocation.
 *
 * Before (defective):
 *   size_t alloc_sz = (blk_sz + 0x3f) & ~0x3f;  // can wrap
 *   void *buf = memalign(0x40, alloc_sz);
 *
 * After (patched):
 *   Reject blk_sz > 0xFFFFFFC0 before the rounding.
 *   Reject blk_sz == 0 (zero-size fill needs explicit validation).
 */
void *alloc_fill_chunk(uint32_t blk_sz)
{
    /* Reject wrap: blk_sz + 0x3f must not overflow u32 */
    if (blk_sz > 0xFFFFFFC0u)
        return NULL;

    /* Reject zero: a zero block size is not a valid FILL chunk */
    if (blk_sz == 0)
        return NULL;

    /* Round up to 64-byte alignment */
    size_t alloc_sz = (blk_sz + 0x3f) & ~(size_t)0x3f;

    /* Allocate with 64-byte alignment */
    void *buf = memalign(0x40, alloc_sz);
    if (!buf)
        return NULL;

    /* Sanity: allocation must be >= blk_sz (should always hold now) */
    /* The caller will write (blk_sz & ~3) bytes */
    return buf;
}

/*
 * FILL chunk write loop (unchanged — the defect is in the allocation,
 * not the write loop).
 *
 * Writes (blk_sz & ~3) bytes of fill_value V to the allocated buffer.
 */
void fill_chunk_write(void *buf, uint32_t blk_sz, uint32_t V)
{
    uint32_t *p = (uint32_t *)buf;
    uint32_t count = (blk_sz & ~3u) / 4;  /* number of words */

    for (uint32_t i = 0; i < count; i++)
        p[i] = V;
}