/*
 * Instrumented test for alloc_fill_chunk.
 *
 * Compiles alloc_fill_chunk.c with a mock allocator that:
 *   - Records allocation sizes.
 *   - Can simulate allocation failure.
 *   - Verifies the fill write is bounded.
 *
 * Run: gcc -Wall -Wextra -o test_alloc_fill_chunk \
 *        alloc_fill_chunk.c test_alloc_fill_chunk.c && ./test_alloc_fill_chunk
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* --- Mock allocator --- */

static size_t last_alloc_size = 0;
static int fail_next = 0;
static int alloc_count = 0;

/* Simple bump allocator for testing */
#define HEAP_SIZE (64 * 1024 * 1024)
static char heap[HEAP_SIZE];
static size_t heap_used = 0;

void *memalign(size_t alignment, size_t size)
{
    last_alloc_size = size;
    alloc_count++;

    if (fail_next) {
        fail_next = 0;
        return NULL;
    }

    /* Align the bump pointer */
    size_t aligned = (heap_used + alignment - 1) & ~(alignment - 1);

    /* Check for overflow */
    if (aligned + size < aligned) {
        /* wrapped */
        return NULL;
    }

    if (aligned + size > HEAP_SIZE) {
        return NULL;  /* out of memory */
    }

    heap_used = aligned + size;

    /* Zero the buffer (like calloc) */
    memset(&heap[aligned], 0, size);

    return &heap[aligned];
}

void free(void *ptr)
{
    (void)ptr;  /* bump allocator doesn't free */
}

/* --- Include the implementation under test --- */

#include "alloc_fill_chunk.c"

/* --- Test harness --- */

static int tests_run = 0;
static int tests_passed = 0;

#define ASSERT(cond, msg) do { \
    tests_run++; \
    if (!(cond)) { \
        printf("  FAIL: %s\n", msg); \
    } else { \
        printf("  PASS: %s\n", msg); \
        tests_passed++; \
    } \
} while(0)

static void reset(void)
{
    heap_used = 0;
    last_alloc_size = 0;
    fail_next = 0;
    alloc_count = 0;
}

static void test_normal_small(void)
{
    reset();
    void *p = alloc_fill_chunk(0x40);
    ASSERT(p != NULL, "blk_sz=0x40: allocation succeeds");
    ASSERT(last_alloc_size == 0x40, "blk_sz=0x40: alloc size is 0x40");
    if (p) free(p);
}

static void test_normal_large(void)
{
    reset();
    void *p = alloc_fill_chunk(0x1000);
    ASSERT(p != NULL, "blk_sz=0x1000: allocation succeeds");
    ASSERT(last_alloc_size == 0x1000, "blk_sz=0x1000: alloc size is 0x1000");
    if (p) free(p);
}

static void test_large_valid(void)
{
    reset();
    /* 0x15BF8 is large but doesn't wrap — should succeed */
    void *p = alloc_fill_chunk(0x15BF8);
    ASSERT(p != NULL, "blk_sz=0x15BF8: allocation succeeds");
    ASSERT(last_alloc_size >= 0x15BF8, "blk_sz=0x15BF8: alloc >= blk_sz");
    if (p) free(p);
}

static void test_reject_zero(void)
{
    reset();
    void *p = alloc_fill_chunk(0);
    ASSERT(p == NULL, "blk_sz=0: rejected");
    ASSERT(alloc_count == 0, "blk_sz=0: no allocation attempted");
}

static void test_reject_unaligned(void)
{
    reset();
    /* blk_sz not divisible by 4 — must be rejected before allocation */
    void *p = alloc_fill_chunk(0xFF);
    ASSERT(p == NULL, "blk_sz=0xFF: rejected (not divisible by 4)");
    ASSERT(alloc_count == 0, "blk_sz=0xFF: no allocation attempted");

    reset();
    p = alloc_fill_chunk(7);
    ASSERT(p == NULL, "blk_sz=7: rejected (not divisible by 4)");
    ASSERT(alloc_count == 0, "blk_sz=7: no allocation attempted");
}

static void test_reject_wrap(void)
{
    reset();
    /* Aligned values that exceed the rounding-wrap guard.
     * 0xFFFFFFC0 is the last value where blk_sz + 0x3f fits in u32.
     * 0xFFFFFFC4 and 0xFFFFFFFC are aligned (>0) but still > 0xFFFFFFC0,
     * so they exercise the wrap guard (not the alignment guard). */
    void *p = alloc_fill_chunk(0xFFFFFFC4);
    ASSERT(p == NULL, "blk_sz=0xFFFFFFC4: rejected (would wrap, aligned)");
    ASSERT(alloc_count == 0, "blk_sz=0xFFFFFFC4: no allocation attempted");

    reset();
    p = alloc_fill_chunk(0xFFFFFFFC);
    ASSERT(p == NULL, "blk_sz=0xFFFFFFFC: rejected (would wrap, aligned)");
    ASSERT(alloc_count == 0, "blk_sz=0xFFFFFFFC: no allocation attempted");

    /* Also keep the original unaligned wrap cases for completeness */
    reset();
    p = alloc_fill_chunk(0xFFFFFFC1);
    ASSERT(p == NULL, "blk_sz=0xFFFFFFC1: rejected (would wrap)");
    ASSERT(alloc_count == 0, "blk_sz=0xFFFFFFC1: no allocation attempted");
}

static void test_reject_max(void)
{
    reset();
    /* Aligned max-u32 case: 0xFFFFFFFC is divisible by 4.
     * Exercises the wrap guard with a valid-alignment input. */
    void *p = alloc_fill_chunk(0xFFFFFFFC);
    ASSERT(p == NULL, "blk_sz=0xFFFFFFFC: rejected (max aligned, still wraps)");
    ASSERT(alloc_count == 0, "blk_sz=0xFFFFFFFC: no allocation attempted");

    /* Original unaligned case */
    reset();
    p = alloc_fill_chunk(0xFFFFFFFF);
    ASSERT(p == NULL, "blk_sz=0xFFFFFFFF: rejected");
    ASSERT(alloc_count == 0, "blk_sz=0xFFFFFFFF: no allocation attempted");
}

static void test_reject_oversized(void)
{
    reset();
    /* Aligned value just above MAX_FILL_BLOCK.
     * 0x40000004 is divisible by 4, so it passes the alignment guard
     * and exercises the resource-limit guard directly. */
    void *p = alloc_fill_chunk(MAX_FILL_BLOCK + 4);
    ASSERT(p == NULL, "blk_sz=MAX+4: rejected (over resource limit, aligned)");
    ASSERT(alloc_count == 0, "blk_sz=MAX+4: no allocation attempted");

    /* Original unaligned case */
    reset();
    p = alloc_fill_chunk(MAX_FILL_BLOCK + 1);
    ASSERT(p == NULL, "blk_sz=MAX+1: rejected (over resource limit)");
    ASSERT(alloc_count == 0, "blk_sz=MAX+1: no allocation attempted");
}

static void test_alloc_failure(void)
{
    reset();
    fail_next = 1;  /* next memalign returns NULL */
    void *p = alloc_fill_chunk(0x1000);
    ASSERT(p == NULL, "allocation failure: returns NULL");
}

static void test_fill_bounded(void)
{
    reset();
    void *p = alloc_fill_chunk(0x100);
    ASSERT(p != NULL, "fill test: allocation succeeds");
    if (!p) return;

    /* Fill with a known pattern */
    size_t written = fill_chunk_write(p, 0x100, 0xDEADBEEF);
    ASSERT(written == 0x100, "fill_chunk_write: returns exactly blk_sz");

    /* Verify the buffer was actually written */
    uint32_t *words = (uint32_t *)p;
    int all_correct = 1;
    for (int i = 0; i < 0x100 / 4; i++) {
        if (words[i] != 0xDEADBEEF) {
            all_correct = 0;
            break;
        }
    }
    ASSERT(all_correct, "fill_chunk_write: all words filled correctly");

    /* Verify nothing beyond blk_sz was written */
    /* (heap is zeroed, so check a word past the fill) */
    uint32_t *beyond = (uint32_t *)((char *)p + 0x100);
    ASSERT(*beyond == 0, "fill_chunk_write: no overflow past blk_sz");

    free(p);
}

static void test_fill_alignment(void)
{
    reset();
    /* blk_sz must be divisible by 4 (enforced by alloc_fill_chunk).
     * Verify fill_chunk_write writes exactly blk_sz bytes for a valid size. */
    void *p = alloc_fill_chunk(0x100);
    ASSERT(p != NULL, "blk_sz=0x100: allocation succeeds");
    if (!p) return;

    size_t written = fill_chunk_write(p, 0x100, 0x42);
    ASSERT(written == 0x100, "blk_sz=0x100: writes exactly 0x100 bytes");

    /* Verify the buffer was filled correctly */
    uint32_t *words = (uint32_t *)p;
    ASSERT(words[0] == 0x42 && words[0x100/4 - 1] == 0x42,
           "blk_sz=0x100: all words filled with 0x42");

    free(p);
}

int main(void)
{
    printf("=== alloc_fill_chunk test suite ===\n\n");

    test_normal_small();
    test_normal_large();
    test_large_valid();
    test_reject_zero();
    test_reject_unaligned();
    test_reject_wrap();
    test_reject_max();
    test_reject_oversized();
    test_alloc_failure();
    test_fill_bounded();
    test_fill_alignment();

    printf("\n%d tests run, %d passed\n", tests_run, tests_passed);

    if (tests_passed == tests_run) {
        printf("C REGRESSION TEST PASSED\n");
        return 0;
    } else {
        printf("C REGRESSION TEST FAILED\n");
        return 1;
    }
}