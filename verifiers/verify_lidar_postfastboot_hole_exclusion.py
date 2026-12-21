#!/usr/bin/env python3
"""Exclude a >=0x4c free-block source from the live fastboot path."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
BASE = 0x41E00000
OUT = Path(__file__).with_name("generated") / "lidar-postfastboot-hole-exclusion.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def block_size(request: int) -> int:
    return (max(request + 0xC, 0xC) + 3) & ~3


def require_call(blob: bytes, site: int, target: int) -> dict[str, str]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    raw = cut(blob, site, site + 4)
    decoded = list(md.disasm(raw, site, count=1))
    assert len(decoded) == 1
    insn = decoded[0]
    assert insn.size == 4 and insn.mnemonic in ("bl", "blx", "b.w")
    assert len(insn.operands) == 1 and insn.operands[0].type == ARM_OP_IMM
    assert (insn.operands[0].imm & ~1) == target
    return {"site": hex(site), "target": hex(target), "bytes": raw.hex()}


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_LK_SHA256

    # In the fastboot branch, initialization precedes scheduler servicing and the
    # subsequent main-flow dispatcher. This establishes ordering, not execution
    # of every conditional descendant.
    post_fastboot_path = [
        require_call(blob, 0x41E1C7B8, 0x41E1D018),
        require_call(blob, 0x41E1C908, 0x41E132D8),
        require_call(blob, 0x41E1C90C, 0x41E00274),
        require_call(blob, 0x41E1C910, 0x41E1C128),
    ]

    # FUN_41e1c128 conditionally enters the image-launch path only when
    # FUN_41e18664 returns nonzero. Two terminal branch arms call FUN_41e1c094,
    # which invokes FUN_41e1ae6c immediately before transferring to an OS image.
    # A unit still servicing fastboot has not taken either terminal branch.
    conditional_path = [
        require_call(blob, 0x41E1C3D2, 0x41E18664),
        require_call(blob, 0x41E1C552, 0x41E1C094),
        require_call(blob, 0x41E1C56C, 0x41E1C094),
        require_call(blob, 0x41E1C09A, 0x41E1AE6C),
    ]
    assert cut(blob, 0x41E1C094, 0x41E1C0A0).hex() == "13b5049c0094fef7e7fefee7"
    assert cut(blob, 0x41E1C3C8, 0x41E1C3E4).hex() == (
        "38487844fef764fc4046fcf747f9804620b93548784402f0fbf9fee7"
    )

    # FUN_41e1ae6c resolves a two-record table via the literal at 0x41e1b4e0
    # and add-pc at 0x41e1b260. The add's Thumb PC operand is 0x41e1b264.
    literal = struct.unpack_from("<I", blob, 0x41E1B4E0 - BASE)[0]
    assert literal == 0x17A3C
    table = 0x41E1B264 + literal
    assert table == 0x41E32CA0
    table_bytes = cut(blob, table, table + 0x28)
    assert table_bytes.hex() == (
        "6c65645f64745f70726f70000000000000010000"
        "616363656c5f63616c0000000000000040000000"
    )
    records = []
    for offset in (0, 0x14):
        raw = table_bytes[offset : offset + 0x14]
        name = raw[:0x10].split(b"\0", 1)[0].decode("ascii")
        request = struct.unpack_from("<I", raw, 0x10)[0]
        records.append({
            "name": name,
            "request": request,
            "allocator_block_size": block_size(request),
        })
    assert records == [
        {"name": "led_dt_prop", "request": 0x100, "allocator_block_size": 0x10C},
        {"name": "accel_cal", "request": 0x40, "allocator_block_size": 0x4C},
    ]

    # The loop advances one 0x14-byte record, frees the prior buffer, then
    # mallocs the next record's +0x10 request. The second iteration frees 0x4c.
    assert cut(blob, 0x41E1B2E4, 0x41E1B2FA).hex() == (
        "1436484603f08fff059b9e4200f08280306903f065ff"
    )
    free_call = require_call(blob, 0x41E1B2E8, 0x41E1F20A)
    malloc_call = require_call(blob, 0x41E1B2F6, 0x41E1F1C4)

    report = {
        "lk_sha256": EXPECTED_LK_SHA256,
        "post_fastboot_order": post_fastboot_path,
        "conditional_launch_path": conditional_path,
        "condition": "FUN_41e18664 return must be nonzero",
        "table": hex(table),
        "records": records,
        "loop_free_call": free_call,
        "loop_malloc_call": malloc_call,
        "wrapped_sparse_minimum_block": 0x4C,
        "classification": "excluded_from_live_fastboot_heap",
        "resolved_direct_callers_of_loop": ["0x41e1c094"],
        "terminal_wrapper_bytes": "13b5049c0094fef7e7fefee7",
        "exclusion_basis": (
            "FUN_41e1ae6c is reached only through terminal FUN_41e1c094 image-launch "
            "branches at 0x41e1c552/0x41e1c56c. Those branches do not return and cannot "
            "have executed while the device remains available to flash:unlock."
        ),
        "bounded_conclusion": (
            "The image-launch-only allocate/free loop can free 0x10c and exactly 0x4c "
            "allocator blocks, but neither is a live-fastboot sparse-scratch candidate. "
            "The earlier post-fastboot ordering observation was insufficient: sequential "
            "placement after fastboot_init does not establish execution before a fastboot "
            "command. Both sites are now excluded from the relevant free-list inventory."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_POSTFASTBOOT_HOLE_EXCLUSION_VERIFY_PASS")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
