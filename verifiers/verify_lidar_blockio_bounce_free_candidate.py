#!/usr/bin/env python3
"""Classify block-I/O bounce-buffer free sites and their trigger."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OUT = Path(__file__).with_name("generated") / "lidar-blockio-bounce-free-candidate.json"
EXPECTED_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def s32(blob: bytes, address: int) -> int:
    return struct.unpack_from("<i", blob, address - BASE)[0]


def pic(blob: bytes, pool: int, add_pc: int) -> int:
    return (s32(blob, pool) + add_pc) & 0xFFFFFFFF


def decode(blob: bytes, start: int) -> list[dict[str, str]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    return [
        {"address": hex(i.address), "bytes": i.bytes.hex(), "instruction": f"{i.mnemonic} {i.op_str}"}
        for i in md.disasm(blob, start)
    ]


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_SHA256

    # eMMC setup pins 512-byte sectors before installing the block-I/O layer.
    assert cut(blob, 0x41E17D10, 0x41E17D14).hex() == "4ff40073"
    # Init installs write/read callbacks and allocates a retained 2-sector fallback.
    init = cut(blob, 0x41E18E00, 0x41E18E3C)
    assert init.hex() == (
        "216911b9184a7a442261636913b9174878446061a16911b9154a7a44a261"
        "a3680420dff850c05969fc44ccf80040490006f0cbf9104a7a44106030b9"
    )
    assert pic(blob, 0x41E18E68, 0x41E18E0A) == 0x41E18BA9
    assert pic(blob, 0x41E18E6C, 0x41E18E14) == 0x41E18905
    assert pic(blob, 0x41E18E74, 0x41E18E2C) == 0x41E3B170
    assert pic(blob, 0x41E18E78, 0x41E18E3A) == 0x41E3B16C

    helper = cut(blob, 0x41E188B4, 0x41E188D4)
    helper_insns = decode(helper, 0x41E188B4)
    assert {i["address"]: i["instruction"] for i in helper_insns} == {
        "0x41e188b4": "push {r4, r5, r6, lr}",
        "0x41e188b6": "mov r5, r0",
        "0x41e188b8": "mov r4, r1",
        "0x41e188ba": "mov r6, r2",
        "0x41e188bc": "movs r3, #0",
        "0x41e188be": "str r3, [r0]",
        "0x41e188c0": "cbz r4, #0x41e188d4",
        "0x41e188c2": "movs r0, #4",
        "0x41e188c4": "mul r1, r6, r4",
        "0x41e188c8": "bl #0x41e1f1ca",
        "0x41e188cc": "str r0, [r5]",
        "0x41e188ce": "cbnz r0, #0x41e188d4",
        "0x41e188d0": "lsrs r4, r4, #1",
        "0x41e188d2": "b #0x41e188c0",
    }

    free_sites = {
        "write_error": (0x41E18AE4, "06f091fb"),
        "write_success": (0x41E18AF2, "06f08afb"),
        "read_error": (0x41E18D3C, "06f065fa"),
        "read_success": (0x41E18D58, "06f057fa"),
    }
    for site, encoded in free_sites.values():
        assert cut(blob, site, site + 4).hex() == encoded

    report = {
        "lk_sha256": EXPECTED_SHA256,
        "initializer": "0x41e18dec",
        "block_size": 0x200,
        "read_callback": "0x41e18ba9",
        "write_callback": "0x41e18905",
        "retained_fallback_pointer_cell": "0x41e3b16c",
        "retained_fallback_request": 0x400,
        "dynamic_helper": "0x41e188b4",
        "dynamic_alignment": 4,
        "dynamic_request_expression": "block_size * transfer_count",
        "minimum_nonzero_dynamic_request": 0x200,
        "wrapped_sparse_minimum_block": 0x4C,
        "free_sites": {
            name: {"site": hex(site), "bytes": encoded}
            for name, (site, encoded) in free_sites.items()
        },
        "trigger": "caller_buffer_mod_4_nonzero",
        "classification": "conditional_pre_sparse_candidate_requires_unaligned_block_io",
        "bounded_conclusion": (
            "The block layer retains a 0x400-byte fallback allocated during initialization. "
            "Its read/write callbacks bypass dynamic allocation when the caller buffer is "
            "4-byte aligned. For an unaligned buffer, 0x41e188b4 requests aligned storage "
            "for block_size * transfer_count, halving the count only on allocation failure; "
            "with the pinned 0x200-byte sector size, every successful dynamic request is at "
            "least 0x200 and therefore large enough to host sparse's 0x4c minimum block. "
            "The four free sites can consequently create a suitable hole, but only if a "
            "reachable pre-sparse block-I/O call supplies an unaligned buffer. That caller "
            "condition and lifetime are not yet proven, so this is a candidate, not a live "
            "heap placement claim."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_BLOCKIO_BOUNCE_FREE_CANDIDATE_VERIFY_PASS")


if __name__ == "__main__":
    main()
