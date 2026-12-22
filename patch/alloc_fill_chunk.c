/*
 * Sparse parser FILL chunk allocation fix.
 *
 * Defect: the memalign size computation (blk_sz + 0x3f) & ~0x3f can wrap
 * in 32-bit arithmetic when blk_sz > 0xFFFFFFC0. The FILL write loop uses
 * the original blk_sz, so a wrapped allocation (small) receives a large fill.
 *
 * Additionally, the allocator adds 12 bytes of metadata header and rounds
 * for alignment. A large blk_sz can cause those additions to overflow even
 * when the rounding guard passes.
 *
 * Fix:
 *   1. Reject blk_sz == 0 (explicit validation against parser behavior).
 *   2. Reject blk_sz % 4 != 0 (word-aligned block accounting).
 *   3. Reject blk_sz > MAX_FILL_BLOCK (supported resource limit).
 *   4. Reject blk_sz > 0xFFFFFFC0 (rounding overflow guard).
 *   5. Return NULL on allocation failure (stops processing before fill).
 *
 * The MAX_FILL_BLOCK limit ensures the allocator's internal overhead
 * (+12 bytes metadata, alignment rounding) cannot wrap.
 */

#include <stdint.h>
#include <stddef.h>

/*
 * Maximum supported FILL block size.
 *
 * The allocator adds 12 bytes of metadata header and rounds to alignment.
 * With 64-byte alignment requirement, the total overhead is at most
 * 12 + 64 = 76 bytes. Setting the limit at 0x40000000 (1 GiB) leaves
 * ample headroom for allocator overhead without wrap, while covering
 * any realistic FILL chunk in the sparse parser.
 *
 * Actual FILL chunks in the LIDAR sparse images use blk_sz <= 0x15BF8.
 */
#define MAX_FILL_BLOCK  0x40000000u

/* Allocator interface (LK memalign, 64-byte aligned) */
extern void *memalign(size_t alignment, size_t size);
extern void  free(void *ptr);

/*
 * Patched FILL chunk allocation.
 *
 * Returns:
 *   - Valid pointer to buffer of at least blk_sz bytes (uninitialized).
 *   - NULL if blk_sz is invalid or allocation fails.
 *
 * The caller must check for NULL before writing. A NULL return means
 * the parser should reject the chunk and stop processing (no fill,
 * no storage write).
 */
void *alloc_fill_chunk(uint32_t blk_sz)
{
    /* Reject zero: zero block size is not a valid FILL chunk.
     * The allocator can succeed for zero-size, but the FILL loop
     * would write 0 bytes — pointless. Explicit rejection is cleaner
     * and matches the parser's error handling. */
    if (blk_sz == 0)
        return NULL;

    /* Reject unaligned: block size must be divisible by four.
     * The FILL handler writes words; a non-multiple-of-4 size would
     * silently truncate and violate sparse-image block accounting. */
    if (blk_sz % 4 != 0)
        return NULL;

    /* Reject wrap: blk_sz + 0x3f must not overflow u32.
     * This guards the rounding operation itself. */
    if (blk_sz > 0xFFFFFFC0u)
        return NULL;

    /* Reject oversized: allocator adds 12 bytes metadata + alignment.
     * A huge blk_sz can cause those additions to wrap.
     * MAX_FILL_BLOCK ensures the total allocation fits in u32. */
    if (blk_sz > MAX_FILL_BLOCK)
        return NULL;

    /* Round up to 64-byte alignment (safe: blk_sz <= 0xFFFFFFC0) */
    size_t alloc_sz = ((size_t)blk_sz + 0x3f) & ~(size_t)0x3f;

    /* Allocate with 64-byte alignment */
    void *buf = memalign(0x40, alloc_sz);
    if (!buf)
        return NULL;

    /* The caller will write blk_sz bytes (blk_sz % 4 == 0 enforced above).
     * alloc_sz >= blk_sz is guaranteed by the rounding.
     * The allocator adds its own metadata internally. */
    return buf;
}

/*
 * FILL chunk write loop.
 *
 * Requires blk_sz != 0 and blk_sz % 4 == 0 (enforced by alloc_fill_chunk).
 * Writes blk_sz bytes of fill_value V to the allocated buffer.
 *
 * Returns the number of bytes written (exactly blk_sz on success).
 * The caller must verify the return value equals blk_sz before issuing
 * the corresponding storage write.
 */
size_t fill_chunk_write(void *buf, uint32_t blk_sz, uint32_t V)
{
    uint32_t *p = (uint32_t *)buf;
    uint32_t count = blk_sz / 4;  /* number of 32-bit words */

    for (uint32_t i = 0; i < count; i++)
        p[i] = V;

    return blk_sz;
}