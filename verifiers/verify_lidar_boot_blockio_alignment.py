#!/usr/bin/env python3
"""Verify that boot-main image reads cannot create an unaligned block-I/O hole."""

import hashlib
import json
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OUT = Path("generated/lidar-boot-blockio-alignment.json")
SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"


def cut(blob: bytes, address: int, end: int) -> bytes:
    return blob[address - BASE : end - BASE]


def decode(blob: bytes, address: int, end: int) -> list[tuple[int, str, str]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    return [(ins.address, ins.mnemonic, ins.op_str) for ins in md.disasm(cut(blob, address, end), address)]


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA256

    # FUN_41e110f4 is a two-instruction constant-return helper.
    assert cut(blob, 0x41E110F4, 0x41E110FA).hex() == "4ff08a407047"
    assert decode(blob, 0x41E110F4, 0x41E110FA) == [
        (0x41E110F4, "mov.w", "r0, #0x45000000"),
        (0x41E110F8, "bx", "lr"),
    ]

    paths = [
        (0x41E1C1B0, 0x41E1C1BC, "boot_mode_7"),
        (0x41E1C1EC, 0x41E1C1FA, "boot_mode_0x62"),
        (0x41E1C21C, 0x41E1C22A, "boot_mode_0x61"),
        (0x41E1C262, 0x41E1C26E, "boot_modes_4_or_6"),
    ]
    path_evidence = []
    for start, end, name in paths:
        insns = decode(blob, start, end)
        assert insns[0][1:] == ("bl", "#0x41e110f4")
        assert insns[1][1:] == ("mov", "r1, r0")
        assert insns[-1][1:] == ("bl", "#0x41e10b60")
        path_evidence.append({
            "name": name,
            "constant_buffer_call": f"0x{start:x} -> 0x41e110f4",
            "buffer_argument_move": f"0x{insns[1][0]:x}: mov r1, r0",
            "image_loader_call": f"0x{insns[-1][0]:x} -> 0x41e10b60",
        })

    # FUN_41e10b60 passes its data pointer through to FUN_41e187a8.
    loader_calls = decode(blob, 0x41E10BC0, 0x41E10BD0) + decode(blob, 0x41E10C98, 0x41E10CA8)
    read_calls = [ins for ins in loader_calls if ins[1] == "bl" and ins[2] == "#0x41e187a8"]
    assert [ins[0] for ins in read_calls] == [0x41E10BC8, 0x41E10CA0]

    buffer = 0x45000000
    assert buffer % 4 == 0
    report = {
        "classification": "boot_main_image_reads_aligned_no_bounce_hole",
        "lk_sha256": SHA256,
        "boot_main": "0x41e1c128",
        "buffer_helper": "0x41e110f4",
        "buffer_address": f"0x{buffer:08x}",
        "buffer_mod_4": buffer % 4,
        "image_loader": "0x41e10b60",
        "read_wrapper": "0x41e187a8",
        "read_wrapper_calls": [f"0x{ins[0]:x}" for ins in read_calls],
        "paths": path_evidence,
        "conclusion": (
            "Every resolved boot-main call to the image loader obtains r1 from the "
            "constant-return helper 0x41e110f4. The resulting 0x45000000 data buffer "
            "is 4-byte aligned, so the block-read callback bypasses its bounce allocation."
        ),
        "scope": (
            "This excludes the boot-main image-load chain only; it does not classify "
            "all indirect or asynchronous block-I/O users."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_BOOT_BLOCKIO_ALIGNMENT_VERIFY_PASS")


if __name__ == "__main__":
    main()
