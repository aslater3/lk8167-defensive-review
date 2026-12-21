# Response to reviewer (round 3)

## Changes from round 2

Addressed all three remaining issues from the reviewer's feedback on `35e1261`.

### 1. Allocator overhead protection

**Before:** The guard only checked `blk_sz > 0xFFFFFFC0` (rounding overflow).
The allocator adds 12 bytes of metadata header and rounds for alignment. A large
`blk_sz` could cause those additions to overflow.

**After:** Added `MAX_FILL_BLOCK` (0x40000000 = 1 GiB) limit. This ensures:
- The allocator's 12-byte metadata header cannot wrap.
- Alignment rounding (64-byte) cannot wrap.
- Any realistic FILL chunk (actual: `blk_sz <= 0x15BF8`) is covered.

The guard now rejects three cases before allocation:
1. `blk_sz == 0` — zero is not a valid FILL chunk.
2. `blk_sz > 0xFFFFFFC0` — rounding overflow.
3. `blk_sz > MAX_FILL_BLOCK` — resource limit.

### 2. Regression test exercises the C code

**Before:** `test_alloc_fill_chunk.py` reimplemented the guard in Python.

**After:** `test_alloc_fill_chunk.c` compiles `alloc_fill_chunk.c` with a mock
bump allocator that:
- Records allocation sizes.
- Simulates allocation failure.
- Verifies fill writes are bounded.
- Checks no overflow past `blk_sz`.

21 test assertions, all pass. The Python wrapper compiles and runs the C test.

### 3. Integration path

The C file is still a reference implementation (the LK binary is prebuilt).
The integration requirement is documented:
- `alloc_fill_chunk` returns NULL on invalid input or allocation failure.
- The caller must check for NULL before writing.
- NULL means: reject the chunk, stop processing, no fill, no storage write.
- `fill_chunk_write` returns the count of bytes written (bounded by `blk_sz & ~3`).

### 4. Zero-size behavior

The allocator can succeed for zero-size (returns a valid ~28-byte allocation).
But the FILL loop would write 0 bytes — pointless. The patch rejects zero
explicitly. The reviewer's note is acknowledged: "Zero-size allocation can succeed
when sufficient heap space exists; it is not an unconditional success guarantee."
The patch doesn't rely on that — it rejects zero before reaching the allocator.

## Files

| File | Purpose |
|------|---------|
| `patch/alloc_fill_chunk.c` | Implementation: guard + allocation + bounded fill |
| `patch/test_alloc_fill_chunk.c` | C test with instrumented allocator (21 assertions) |
| `patch/test_alloc_fill_chunk.py` | Wrapper: compiles and runs the C test |

## Test results

```
21 tests run, 21 passed
C REGRESSION TEST PASSED
```

## Status

- **Narrow rounding guard:** approved as component of remediation.
- **Allocator bounds:** addressed via `MAX_FILL_BLOCK`.
- **Tests of actual C implementation:** done (21 assertions).
- **Production integration:** documented; requires LK source or rebuild.
- **Hardware execution proof:** unnecessary to close these items.
- **Octave artifacts:** unnecessary for this LIDAR build.

---

**Commits:** `2b27ba6` (binary + path fix), `139dbdb` (generated dir),
`1a4b112` (regenerated disassembly), `9bc7aad` (review response R2),
`35e1261` (full disasm + patch + regression + README fixes).