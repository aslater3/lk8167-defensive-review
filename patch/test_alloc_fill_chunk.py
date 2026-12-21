#!/usr/bin/env python3
"""
Regression test for the FILL chunk allocation defect.

Compiles and runs the actual C implementation with an instrumented allocator.
Checks:
1. Normal block sizes are accepted.
2. Zero block size is rejected.
3. Wrap-inducing sizes are rejected before allocation.
4. Oversized blocks are rejected.
5. Allocation failure returns NULL.
6. Fill writes are bounded (no overflow).

Run: python3 patch/test_alloc_fill_chunk.py
"""

import os
import subprocess
import sys

PATCH_DIR = os.path.dirname(os.path.abspath(__file__))
C_SOURCE = os.path.join(PATCH_DIR, "test_alloc_fill_chunk.c")
BINARY = os.path.join(PATCH_DIR, "test_alloc_fill_chunk")


def compile_and_run():
    """Compile the C test with the actual implementation and run it."""
    # Compile
    r = subprocess.run(
        ["gcc", "-Wall", "-Wextra", "-O2", "-o", BINARY, C_SOURCE],
        capture_output=True, text=True
    )
    if r.returncode != 0:
        print("=== Compile failed ===")
        print(r.stderr)
        return 1

    # Run
    r = subprocess.run([BINARY], capture_output=True, text=True, timeout=30)
    print(r.stdout)
    if r.stderr:
        print(r.stderr)

    return r.returncode


if __name__ == "__main__":
    sys.exit(compile_and_run())