#!/usr/bin/env python3
"""Exclude block-I/O bounce frees from the live sparse command path."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
SPARSE = Path(__file__).with_name("generated") / "sparse-poc-lidar-corrected.bin"
OUT = Path(__file__).with_name("generated") / "lidar-sparse-blockio-bounce-exclusion.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
SPARSE_MAGIC = 0xED26FF3A


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def decode(blob: bytes, start: int) -> list[dict[str, str]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    return [
        {"address": hex(i.address), "bytes": i.bytes.hex(), "instruction": f"{i.mnemonic} {i.op_str}"}
        for i in md.disasm(blob, start)
    ]


def main() -> None:
    lk = LK.read_bytes()
    sparse = SPARSE.read_bytes()
    assert hashlib.sha256(lk).hexdigest() == EXPECTED_LK_SHA256
    assert struct.unpack_from("<I", sparse)[0] == SPARSE_MAGIC

    # FUN_41e1e568 retains its input buffer in r5, compares the first word with
    # sparse magic, and dispatches to exactly one of the raw or sparse handlers.
    retain = decode(cut(lk, 0x41E1E56E, 0x41E1E576), 0x41E1E56E)
    assert retain == [
        {"address": "0x41e1e56e", "bytes": "0446", "instruction": "mov r4, r0"},
        {"address": "0x41e1e570", "bytes": "0d46", "instruction": "mov r5, r1"},
        {"address": "0x41e1e572", "bytes": "1646", "instruction": "mov r6, r2"},
        {"address": "0x41e1e574", "bytes": "0392", "instruction": "str r2, [sp, #0xc]"},
    ]
    dispatch = decode(cut(lk, 0x41E1E64C, 0x41E1E664), 0x41E1E64C)
    assert dispatch == [
        {"address": "0x41e1e64c", "bytes": "2a68", "instruction": "ldr r2, [r5]"},
        {"address": "0x41e1e64e", "bytes": "2046", "instruction": "mov r0, r4"},
        {"address": "0x41e1e650", "bytes": "094b", "instruction": "ldr r3, [pc, #0x24]"},
        {"address": "0x41e1e652", "bytes": "2946", "instruction": "mov r1, r5"},
        {"address": "0x41e1e654", "bytes": "9a42", "instruction": "cmp r2, r3"},
        {"address": "0x41e1e656", "bytes": "039a", "instruction": "ldr r2, [sp, #0xc]"},
        {"address": "0x41e1e658", "bytes": "02d0", "instruction": "beq #0x41e1e660"},
        {"address": "0x41e1e65a", "bytes": "fff725fc", "instruction": "bl #0x41e1dea8"},
        {"address": "0x41e1e65e", "bytes": "01e0", "instruction": "b #0x41e1e664"},
        {"address": "0x41e1e660", "bytes": "fff74efd", "instruction": "bl #0x41e1e100"},
    ]
    magic = struct.unpack_from("<I", lk, 0x41E1E678 - BASE)[0]
    assert magic == SPARSE_MAGIC

    # Sparse scratch allocation occurs inside FUN_41e1e100. The only path to
    # block write callback +0x14 is the mutually exclusive raw handler.
    scratch = decode(cut(lk, 0x41E1E1F4, 0x41E1E204), 0x41E1E1F4)
    assert scratch[0] == {"address": "0x41e1e1f4", "bytes": "4020", "instruction": "movs r0, #0x40"}
    assert scratch[3] == {"address": "0x41e1e1fc", "bytes": "00f0e5ff", "instruction": "bl #0x41e1f1ca"}

    # The write callback's bounce path is guarded by source_pointer & 3.
    alignment_gate = decode(cut(lk, 0x41E18A60, 0x41E18A66), 0x41E18A60)
    assert alignment_gate == [
        {"address": "0x41e18a60", "bytes": "ab07", "instruction": "lsls r3, r5, #0x1e"},
        {"address": "0x41e18a62", "bytes": "8146", "instruction": "mov sb, r0"},
        {"address": "0x41e18a64", "bytes": "48d0", "instruction": "beq #0x41e18af8"},
    ]

    # Exact image carries the configured fastboot buffer twice; both are aligned.
    download_buffer_words = [
        hex(struct.unpack_from("<I", lk, va - BASE)[0])
        for va in (0x41E2FF88, 0x41E2FF90)
    ]
    assert download_buffer_words == ["0x44fff000", "0x44fff000"]
    assert 0x44FFF000 % 4 == 0

    report = {
        "lk_sha256": EXPECTED_LK_SHA256,
        "stage2_sparse_sha256": hashlib.sha256(sparse).hexdigest(),
        "stage2_sparse_size": len(sparse),
        "stage2_magic": hex(SPARSE_MAGIC),
        "dispatcher": "0x41e1e568",
        "magic_compare": "0x41e1e654",
        "raw_branch_call": "0x41e1e65a -> 0x41e1dea8",
        "sparse_branch_call": "0x41e1e660 -> 0x41e1e100",
        "sparse_scratch_allocator_call": "0x41e1e1fc",
        "write_bounce_alignment_gate": "0x41e18a60",
        "configured_fastboot_buffer": "0x44fff000",
        "blockio_free_sites": ["0x41e18ae4", "0x41e18af2", "0x41e18d3c", "0x41e18d58"],
        "classification": "excluded_from_same_sparse_command_preallocation",
        "bounded_conclusion": (
            "The exact Stage-2 artifact begins with sparse magic. FUN_41e1e568 compares "
            "that first word and branches directly to FUN_41e1e100 at 0x41e1e660; its "
            "raw-handler call at 0x41e1e65a is mutually exclusive. Consequently this "
            "Stage-2 command cannot execute either block-I/O bounce-buffer free cluster "
            "before sparse scratch allocation at 0x41e1e1fc. The configured fastboot "
            "buffer is also 4-byte aligned, which would bypass the write bounce path. "
            "This excludes same-command grooming through these four sites. It does not "
            "exclude a hole left earlier by a boot-time block-I/O caller."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_SPARSE_BLOCKIO_BOUNCE_EXCLUSION_VERIFY_PASS")


if __name__ == "__main__":
    main()
