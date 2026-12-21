#!/usr/bin/env python3
"""Byte-pin the lower-hole candidates before LIDAR sparse scratch allocation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
BASE = 0x41E00000
OUT = Path(__file__).with_name("generated") / "lidar-prefastboot-holes.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def block_size(request: int, alignment: int = 0) -> int:
    size = max(request + 0xC, 0xC)
    size = (size + 3) & ~3
    if alignment:
        size += max(alignment, 0x10)
    return size & 0xFFFFFFFF


def require(blob: bytes, address: int, expected: bytes, label: str) -> None:
    actual = cut(blob, address, address + len(expected))
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def consume_first_fit(hole: int, request: int) -> int:
    need = block_size(request)
    assert hole >= need
    return hole - need if need + 0xC < hole else 0


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_LK_SHA256

    # unlock-status blob decoder: request derived from 0x100 bytes, malloc, then free.
    assert int.from_bytes(cut(blob, 0x41E01C14, 0x41E01C18), "little") == 0xAAAAAAAB
    require(blob, 0x41E01B6E, bytes.fromhex("294b0232a2fb03235c08a400"), "size derivation")
    require(blob, 0x41E01B7E, bytes.fromhex("48461df020fb"), "temporary malloc")
    require(blob, 0x41E01BFE, bytes.fromhex("40461df003fb"), "temporary free")
    high = (((0x100 + 2) * 0xAAAAAAAB) >> 32) & 0xFFFFFFFF
    temp_request = ((high >> 1) << 2) + 5
    assert temp_request == 0x15D
    transient_hole = block_size(temp_request)
    assert transient_hole == 0x16C

    # Every fastboot command registration retains malloc(0x18).
    require(blob, 0x41E1CB7A, bytes.fromhex("1820"), "registration request")
    require(blob, 0x41E1CB82, bytes.fromhex("02f01ffb"), "registration malloc")
    registration_block = block_size(0x18)
    assert registration_block == 0x24

    # fastboot_init contains 14 direct registration calls before thread_create.
    fastboot_init = cut(blob, 0x41E1D018, 0x41E1D272)
    register_target = 0x41E1CB74
    thread_target = 0x41E1A0C0
    from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
    from capstone.arm import ARM_OP_IMM

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    calls: list[tuple[int, int]] = []
    for insn in md.disasm(fastboot_init, 0x41E1D018):
        if insn.mnemonic in ("bl", "blx") and insn.operands and insn.operands[0].type == ARM_OP_IMM:
            calls.append((insn.address, insn.operands[0].imm & ~1))
    register_calls = [address for address, target in calls if target == register_target]
    thread_calls = [address for address, target in calls if target == thread_target]
    assert len(register_calls) == 14
    assert thread_calls == [0x41E1D23E]
    assert max(register_calls) < thread_calls[0]

    remaining = transient_hole
    registrations_to_exhaust = 0
    while remaining:
        remaining = consume_first_fit(remaining, 0x18)
        registrations_to_exhaust += 1
    assert registrations_to_exhaust == 10
    assert registrations_to_exhaust < len(register_calls)

    # The deferred-work submitter queues malloc(0x10); its worker invokes the
    # stored callback and later frees the item.  This is not thread_resume:
    # thread_resume is 0x41e1a244 and has no allocator call.
    require(blob, 0x41E19D7C, bytes.fromhex("1020"), "work-item request")
    require(blob, 0x41E19D82, bytes.fromhex("05f01ffa"), "work-item malloc")
    require(blob, 0x41E19CC0, bytes.fromhex("2de9f041"), "worker entry")
    work_item_block = block_size(0x10)
    assert work_item_block == 0x1C

    # Wrapped sparse memalign(0x40, 0) consumes at least 0x4c of a free block.
    wrapped_scratch_block = block_size(0, 0x40)
    assert wrapped_scratch_block == 0x4C
    assert work_item_block < wrapped_scratch_block

    report = {
        "lk_sha256": EXPECTED_LK_SHA256,
        "unlock_status_temporary": {
            "input_length": 0x100,
            "malloc_request": temp_request,
            "free_block_size": transient_hole,
            "malloc_call": "0x41e01b80",
            "free_call": "0x41e01c00",
        },
        "fastboot_registration": {
            "request": 0x18,
            "block_size": registration_block,
            "direct_calls_in_fastboot_init": len(register_calls),
            "call_sites": [hex(address) for address in register_calls],
            "registrations_to_exhaust_0x16c_hole": registrations_to_exhaust,
            "thread_create_call": hex(thread_calls[0]),
            "all_direct_registrations_precede_thread": True,
        },
        "deferred_work_item": {
            "request": 0x10,
            "block_size": work_item_block,
            "worker_frees_item": True,
            "submitter": "0x41e19d78",
            "worker": "0x41e19cc0",
            "thread_resume": "0x41e1a244",
            "resolved_direct_submitter_callers": 1,
            "resolved_direct_submitter_call_sites": ["0x41e1a19e"],
        },
        "wrapped_sparse_scratch": {
            "alignment": 0x40,
            "rounded_request": 0,
            "minimum_block_size": wrapped_scratch_block,
        },
        "bounded_conclusion": (
            "The verified 0x16c unlock-status transient hole is exhausted by the first ten "
            "of fourteen retained fastboot registrations before the fastboot thread is created. "
            "A freed 0x1c deferred-work item cannot satisfy wrapped sparse memalign, which needs "
            "a 0x4c free block. Sparse scratch therefore cannot be placed by either candidate; "
            "any lower placement requires a different >=0x4c live free block."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("PREFastboot_HOLE_VERIFY_PASS")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
