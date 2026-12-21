#!/usr/bin/env python3
"""Prove sparse scratch is freed only after sparse processing returns."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OUT = Path(__file__).with_name("generated") / "lidar-sparse-scratch-free-exclusion.json"
EXPECTED_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def decode(blob: bytes, start: int) -> list[dict[str, str]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    return [
        {"address": hex(i.address), "bytes": i.bytes.hex(), "instruction": f"{i.mnemonic} {i.op_str}"}
        for i in md.disasm(blob, start)
    ]


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_SHA256

    allocation = cut(blob, 0x41E1E1F2, 0x41E1E204)
    dispatch = cut(blob, 0x41E1E654, 0x41E1E664)
    release = cut(blob, 0x41E1E3AE, 0x41E1E3C2)
    assert allocation.hex() == "e16840203f3121f03f0100f0e5ff834688b1"
    assert dispatch.hex() == "9a42039a02d0fff725fc01e0fff74efd"
    assert release.hex() == "21487844fef7cffd584611b0bde8f04f00f024bf"

    alloc_insns = decode(allocation, 0x41E1E1F2)
    dispatch_insns = decode(dispatch, 0x41E1E654)
    release_insns = decode(release, 0x41E1E3AE)

    assert alloc_insns == [
        {"address": "0x41e1e1f2", "bytes": "e168", "instruction": "ldr r1, [r4, #0xc]"},
        {"address": "0x41e1e1f4", "bytes": "4020", "instruction": "movs r0, #0x40"},
        {"address": "0x41e1e1f6", "bytes": "3f31", "instruction": "adds r1, #0x3f"},
        {"address": "0x41e1e1f8", "bytes": "21f03f01", "instruction": "bic r1, r1, #0x3f"},
        {"address": "0x41e1e1fc", "bytes": "00f0e5ff", "instruction": "bl #0x41e1f1ca"},
        {"address": "0x41e1e200", "bytes": "8346", "instruction": "mov fp, r0"},
        {"address": "0x41e1e202", "bytes": "88b1", "instruction": "cbz r0, #0x41e1e228"},
    ]
    assert dispatch_insns[-3:] == [
        {"address": "0x41e1e65a", "bytes": "fff725fc", "instruction": "bl #0x41e1dea8"},
        {"address": "0x41e1e65e", "bytes": "01e0", "instruction": "b #0x41e1e664"},
        {"address": "0x41e1e660", "bytes": "fff74efd", "instruction": "bl #0x41e1e100"},
    ]
    assert release_insns[-4:] == [
        {"address": "0x41e1e3b6", "bytes": "5846", "instruction": "mov r0, fp"},
        {"address": "0x41e1e3b8", "bytes": "11b0", "instruction": "add sp, #0x44"},
        {"address": "0x41e1e3ba", "bytes": "bde8f04f", "instruction": "pop.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}"},
        {"address": "0x41e1e3be", "bytes": "00f024bf", "instruction": "b.w #0x41e1f20a"},
    ]

    report = {
        "lk_sha256": EXPECTED_SHA256,
        "sparse_processor": "0x41e1e100",
        "sparse_dispatch_call": "0x41e1e660",
        "scratch_allocator_call": "0x41e1e1fc",
        "scratch_pointer_register": "r11/fp",
        "scratch_free_site": "0x41e1e3be",
        "allocation_bytes": allocation.hex(),
        "dispatch_bytes": dispatch.hex(),
        "release_bytes": release.hex(),
        "classification": "post_sparse_release_not_pre_sparse_hole",
        "bounded_conclusion": (
            "The scratch pointer returned by memalign at 0x41e1e1fc is retained in r11. "
            "The dispatcher calls the sparse processor at 0x41e1e660. Only after that "
            "processor reaches its common epilogue does 0x41e1e3b6 move r11 into r0 and "
            "0x41e1e3be tail-call free. Therefore this free cannot provide the hole used "
            "by the same sparse allocation or influence the FILL corruption geometry."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_SPARSE_SCRATCH_FREE_EXCLUSION_VERIFY_PASS")


if __name__ == "__main__":
    main()
