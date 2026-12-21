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
0x41E1E308  ldr      r6, [r4, #0xc]    ; r6 = blk_sz
0x41E1E312  mov      r1, r6             ; r1 = blk_sz (count)
0x41E1E314  bl       #0x41e21b54        ; setup
0x41E1E318  bic      r1, r6, #3         ; r1 = blk_sz & ~3
0x41E1E31C  add.w    r3, fp, r1         ; end = fp + (blk_sz & ~3)
0x41E1E320  cmp      sb, r3              ; loop: while sb != end
0x41E1E324  str      r8, [sb], #4       ; store fill value
0x41E1E328  b        #0x41e1e320
```

So a wrapped allocation (e.g. 0 bytes) gets a large fill (e.g. `0x15BF8`
bytes) — heap overflow into adjacent memory.

**Allocator body:** The memalign thunk at `0x41E1F1CA` swaps arguments and
tail-calls the real allocator at `0x41E1E9AC`. The allocator is a DLmalloc-style
free-list allocator. Zero-size allocation returns a valid pointer to a ~28-byte
allocation (header + minimum). Non-power-of-2 alignment returns null.

The defect is that the size passed to the allocator can be wrong (wrapped),
not that the allocator crashes. A wrapped allocation returns a valid small
buffer, but the FILL loop writes the original (large) `blk_sz`.

## 2. Two mechanisms (separated)

**Mechanism A — arithmetic wrap:** `blk_sz + 0x3f` overflows u32 when
`blk_sz > 0xFFFFFFC0`. The allocation is small; the fill is large.
This is the defect.

**Mechanism B — corrupted heap state:** The FILL verifier assumes an
already-corrupted heap (from prior leak downloads). The fill writes into
a region that overlaps the live stack frame. This is the consequence.

These are separate. Mechanism A is the arithmetic defect. Mechanism B is
the forged-state example. The `0x15BF8` block size does NOT overflow the
rounding operation — it's a valid size that happens to be large. The wrap
only occurs for `blk_sz > 0xFFFFFFC0`.

## 3. Implemented patch

See `patch/alloc_fill_chunk.c`. The fix rejects `blk_sz > 0xFFFFFFC0` before
the rounding, and rejects `blk_sz == 0` explicitly.

## 4. Regression test

See `patch/test_alloc_fill_chunk.py`. Tests:
- `blk_sz = 0x40` (normal) — accepted
- `blk_sz = 0x15BF8` (large but valid) — accepted
- `blk_sz = 0xFFFFFFC1` (wraps) — rejected
- `blk_sz = 0xFFFFFFFF` (max) — rejected
- `blk_sz = 0` (zero) — rejected

Result: `REGRESSION TEST PASSED`.

## 5. Forged-heap dependency (emphasized)

> The FILL verifier confirms arithmetic coverage under an assumed, already-corrupted
> heap state. It does not establish how that state is reached. Separate emulation
> reports conditional control transfer; physical execution remains unproved.

## 6. Patch guidance corrections

- **Removed "or clamp":** reject invalid sizes before allocation.
- **Removed "zero-size fill is fine":** zero block size is rejected explicitly
  (the allocator returns a valid pointer for zero-size, but the FILL loop would
  write 0 bytes — which is useless but not harmful. Still, explicit rejection is
  cleaner and matches the parser's error handling).

## Summary

- **Disassembly:** committed, includes FILL loop and allocator body.
- **Release mapping:** LIDAR unit is the target; Octave is cross-reference.
- **Patch:** `patch/alloc_fill_chunk.c` — reject wrap before allocation.
- **Regression:** `patch/test_alloc_fill_chunk.py` — passes.
- **Next:** need allocator source or confirmation that the disassembly is
  sufficient.

---

**Commits:** `2b27ba6` (binary + path fix), `139dbdb` (generated dir),
`1a4b112` (regenerated disassembly), `9bc7aad` (review response R2).