#!/usr/bin/env python3
"""Byte-pin whether deferred work can mutate the steady fastboot heap."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
BASE = 0x41E00000
OUT = Path(__file__).with_name("generated") / "lidar-deferred-work-heap-mutation.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
SUBMITTER = 0x41E19D78
WORKER = 0x41E19CC0
THREAD_EXIT = 0x41E1A170


def cut(blob: bytes, address: int, size: int) -> bytes:
    return blob[address - BASE : address - BASE + size]


def require(blob: bytes, address: int, expected: bytes, label: str) -> None:
    actual = cut(blob, address, len(expected))
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def block_size(request: int) -> int:
    return max(request + 0xC, 0xC) + 3 & ~3


def direct_calls(blob: bytes, target: int) -> list[int]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    calls: list[int] = []
    for offset in range(0, len(blob) - 4, 2):
        address = BASE + offset
        decoded = list(md.disasm(blob[offset : offset + 4], address, count=1))
        if not decoded or decoded[0].address != address or decoded[0].size != 4:
            continue
        insn = decoded[0]
        if (
            insn.mnemonic in ("bl", "blx")
            and insn.operands
            and insn.operands[0].type == ARM_OP_IMM
            and (insn.operands[0].imm & ~1) == target
        ):
            calls.append(address)
    return calls


def absolute_references(blob: bytes, target: int) -> list[int]:
    references: list[int] = []
    for value in (target, target | 1):
        needle = struct.pack("<I", value)
        start = 0
        while (offset := blob.find(needle, start)) >= 0:
            references.append(BASE + offset)
            start = offset + 1
    return sorted(references)


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_LK_SHA256

    # submit_deferred_work(callback, argument, flags): allocate one 0x10-byte
    # item, store callback/argument at +8/+0xc, link it, then signal the worker.
    require(blob, 0x41E19D78, bytes.fromhex("f8b5074610200c46164605f01ffa"), "submitter allocation")
    require(blob, 0x41E19D8A, bytes.fromhex("8760c460"), "submitter callback and argument stores")
    require(blob, 0x41E19DA2, bytes.fromhex("0c4b06f001010b4881f00101"), "submitter flag normalization")
    require(blob, 0x41E19DB4, bytes.fromhex("1d6085e80c00556000f046f8"), "submitter queue and signal")

    # The worker unlinks an item, calls item->callback(item->argument), and
    # frees the same item on every resolved normal iteration.
    require(blob, 0x41E19CEC, bytes.fromhex("7468b44216d0"), "worker queue test")
    require(blob, 0x41E19CF2, bytes.fromhex("94e80c0000201a602268536060602060"), "worker unlink")
    require(blob, 0x41E19D12, bytes.fromhex("e068a568a847204605f076fa"), "worker callback then free")

    # The sole decoded direct caller is the thread-exit path.  It obtains the
    # current thread, passes the cleanup callback and thread object, submits,
    # then schedules.  This is lifecycle cleanup, not a fastboot command path.
    require(blob, THREAD_EXIT, bytes.fromhex("0f4a744608b505467a44"), "thread-exit entry")
    require(blob, 0x41E1A18A, bytes.fromhex("0a48052278440068016808488a6101220d647844fff7ebfdfff715ff"), "thread-exit submit and schedule")

    calls = direct_calls(blob, SUBMITTER)
    references = absolute_references(blob, SUBMITTER)
    assert calls == [0x41E1A19E]
    assert references == []

    request = 0x10
    item_block = block_size(request)
    assert item_block == 0x1C

    report = {
        "lk_sha256": EXPECTED_LK_SHA256,
        "submitter": hex(SUBMITTER),
        "worker": hex(WORKER),
        "work_item": {
            "malloc_request": request,
            "allocator_block_size": item_block,
            "callback_offset": 8,
            "argument_offset": 12,
            "worker_calls_callback_before_free": True,
            "worker_frees_item": True,
        },
        "whole_image_reference_scan": {
            "decoded_direct_call_sites": [hex(address) for address in calls],
            "absolute_even_or_thumb_pointer_sites": [hex(address) for address in references],
            "sole_decoded_direct_caller_is_thread_exit": True,
        },
        "thread_exit_path": {
            "entry": hex(THREAD_EXIT),
            "submit_call": hex(calls[0]),
            "schedule_call": "0x41e1a1a2",
        },
        "verdict": {
            "verified_steady_fastboot_direct_submitter": False,
            "verified_absolute_submitter_pointer": False,
            "deferred_item_survives_resolved_worker_iteration": False,
            "resolved_deferred_work_can_shape_sparse_entry_first_fit": False,
        },
        "bounded_conclusion": (
            "Across the exact LK image, the deferred-work submitter has one decoded direct caller, "
            "the thread-exit path at 0x41e1a19e, and no absolute even/Thumb pointer reference. The "
            "submitter allocates a 0x1c allocator block; the worker invokes its stored callback and "
            "then frees that item. This closes the resolved direct and absolute-pointer deferred-work "
            "path as an asynchronous heap mutation during steady flash:unlock processing. Computed "
            "callers not represented by a direct branch or absolute pointer remain outside this proof."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_DEFERRED_WORK_HEAP_MUTATION_PASS")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
