#!/usr/bin/env python3
"""
Regression test for the FILL chunk allocation defect.

Tests that the patched allocation path:
1. Accepts normal block sizes (0x40, 0x1000, 0x15BF8).
2. Rejects wrap-inducing sizes (> 0xFFFFFFC0).
3. Rejects zero block size.
4. Rejects the DONT_CARE case (0xFFFFFFFF).

Run: python3 patch/test_alloc_fill_chunk.py
"""

import ctypes
import struct
import sys

# Simulate the 32-bit allocation logic from the disassembly.
# The actual fix is in C; this test models the arithmetic.

def alloc_fill_chunk_unpatched(blk_sz: int) -> tuple[bool, int]:
    """Unpatched: returns (success, alloc_size)."""
    # u32 arithmetic: blk_sz + 0x3f can wrap
    alloc_sz = (blk_sz + 0x3f) & 0xFFFFFFFF
    alloc_sz = alloc_sz & ~0x3f & 0xFFFFFFFF
    # If it wrapped, alloc_sz < blk_sz
    success = alloc_sz >= blk_sz
    return success, alloc_sz


def alloc_fill_chunk_patched(blk_sz: int) -> tuple[bool, int]:
    """Patched: reject wrap before allocation."""
    if blk_sz > 0xFFFFFFC0:
        return False, 0
    if blk_sz == 0:
        return False, 0
    alloc_sz = (blk_sz + 0x3f) & 0xFFFFFFFF
    alloc_sz = alloc_sz & ~0x3f & 0xFFFFFFFF
    return True, alloc_sz


def test_cases():
    """Test the allocation arithmetic for various block sizes."""
    cases = [
        # (blk_sz, expected_patched_success, description)
        (0x40, True, "normal small block"),
        (0x1000, True, "normal 4K block"),
        (0x15BF8, True, "large but valid (no wrap)"),
        (0xFFFFFFC0, True, "maximum non-wrapping"),
        (0xFFFFFFC1, False, "first wrapping value"),
        (0xFFFFFFFF, False, "max u32 (DONT_CARE case)"),
        (0x0, False, "zero block size"),
        (0x80000000, True, "high bit set but no wrap"),
    ]

    print("=== Unpatched (defective) ===")
    for blk_sz, _, desc in cases:
        success, alloc_sz = alloc_fill_chunk_unpatched(blk_sz)
        status = "OK" if success else "WRAP"
        print(f"  blk_sz=0x{blk_sz:08X}: {status} (alloc=0x{alloc_sz:X}) — {desc}")

    print("\n=== Patched (fixed) ===")
    all_pass = True
    for blk_sz, expected, desc in cases:
        success, alloc_sz = alloc_fill_chunk_patched(blk_sz)
        status = "PASS" if success == expected else "FAIL"
        if status == "FAIL":
            all_pass = False
        print(f"  blk_sz=0x{blk_sz:08X}: {status} (alloc=0x{alloc_sz:X}) — {desc}")

    print()
    if all_pass:
        print("REGRESSION TEST PASSED")
        return 0
    else:
        print("REGRESSION TEST FAILED")
        return 1


if __name__ == "__main__":
    sys.exit(test_cases())