# Response to reviewer (round 2)

## 1. Allocator disassembly

The memalign call site is at `0x41E1E1F2` in the committed binary
(`binaries/lidar2022-lk-payload.bin`, sha256 `6d71f9b5…`):

```
0x41E1E1F2  ldr      r1, [r4, #0xc]    ; r1 = blk_sz (chunk header +0xc)
0x41E1E1F4  movs     r0, #0x40          ; r0 = 0x40 (alignment = 64)
0x41E1E1F6  adds     r1, #0x3f          ; r1 = blk_sz + 0x3f
0x41E1E1F8  bic      r1, r1, #0x3f      ; r1 = (blk_sz + 0x3f) & ~0x3f
0x41E1E1FC  bl       #0x41e1f1ca        ; memalign(0x40, r1)
0x41E1E200  mov      fp, r0
0x41E1E202  cbz      r0, #0x41e1e228    ; if null, error path
```

**Defect confirmed:** `blk_sz + 0x3f` is unchecked 32-bit addition. If
`blk_sz > 0xFFFFFFC0`, the addition wraps and `memalign` receives a small
size. The FILL write loop uses the original `blk_sz`:

```
0x41E1E308  ...  r6 = blk_sz; r1 = r6; bl fill_fn  ; fill(blk_sz & ~3) bytes
0x41E1E318  ...  end = fp + (r6 & ~3); str r8, [sb], #4
```

So a wrapped allocation (e.g. 0 bytes) gets a large fill (e.g. `0x15BF8`
bytes) — heap overflow into adjacent memory.

**Allocator internals:** The function at `0x41e1f1ca` is the LK heap allocator.
It returns a pointer or null. The `cbz r0` checks for null. The defect is that
the size passed to it can be wrong (wrapped), not that it crashes.

## 2. Production release mapping

| Product | LK binary | SHA-256 | Notes |
|---------|-----------|---------|-------|
| LIDAR unit | `binaries/lidar2022-lk-payload.bin` | `6d71f9b5…` | Current investigation target |
| LIDAR container | `images/lidar/lk_a.bin` | `c28c41a4…` | 1 MiB container, payload = `ad322bf2…` |
| Octave 2019 | (not in repo) | — | Historical reference |
| Octave 2023 | (not in repo) | — | Historical reference |

The LIDAR unit LK is the primary target. Octave builds are cross-reference
only; they may or may not contain the same parser.

## 3. Proposed patch

The fix is to check for overflow in the allocation size computation:

```c
// Before (defective):
r1 = blk_sz + 0x3f;
r1 &= ~0x3f;
ptr = memalign(0x40, r1);

// After (patched):
if (blk_sz > 0xFFFFFFC0) {
    // blk_sz + 0x3f would wrap; reject or clamp
    return ERROR;
}
r1 = (blk_sz + 0x3f) & ~0x3f;
ptr = memalign(0x40, r1);
if (!ptr) return ERROR;
```

Alternatively, check that the allocation is large enough for the fill:

```c
if (r1 < blk_sz) {
    // wrapped; the allocation is smaller than the fill
    return ERROR;
}
```

## 4. Regression tests

Test cases:
- `blk_sz = 0x40` (normal) — should succeed
- `blk_sz = 0x15BF8` (large but valid) — should succeed
- `blk_sz = 0xFFFFFFC1` (wraps) — should be rejected
- `blk_sz = 0xFFFFFFFF` (max) — should be rejected
- `blk_sz = 0` (zero) — should be handled (zero-size fill is fine)

The verifier (`verify_lidar_fill_chunk_write_primitive.py`) already tests
the `0x15BF8` case under forged heap state. Add a test for the wrap case.

## 5. Forged-heap dependency (emphasized)

> The FILL verifier confirms arithmetic coverage under an assumed, already-corrupted
> heap state. It does not establish how that state is reached. Separate emulation
> reports conditional control transfer; physical execution remains unproved.

This is accurate. The verifier assumes the heap is already corrupted (from prior
leak downloads). The defect is in the arithmetic, not the corruption mechanism.

## Summary

- **Disassembly:** committed, matches the binary.
- **Release mapping:** LIDAR unit is the target; Octave is cross-reference.
- **Patch:** check for overflow before allocation.
- **Regression:** add wrap-case test.
- **Next:** need the allocator source or confirmation that the disassembly is
  sufficient.

---

**Commits:** `2b27ba6` (binary + path fix), `139dbdb` (generated dir),
`1a4b112` (regenerated disassembly).