#!/usr/bin/env python3
"""Classify the 0x41e1c9c2 free reference as an unused wrapper body."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OUT = Path(__file__).with_name("generated") / "lidar-free-wrapper-exclusion.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
FREE_WRAPPER = 0x41E1C9C0
CALLOC_WRAPPER = 0x41E1C9C6


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def direct_calls(blob: bytes, targets: set[int]) -> list[dict[str, str]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    found = []
    for offset in range(0, len(blob) - 3, 2):
        address = BASE + offset
        decoded = list(md.disasm(blob[offset : offset + 4], address, count=1))
        if len(decoded) != 1:
            continue
        insn = decoded[0]
        if insn.size != 4 or insn.mnemonic not in ("bl", "blx", "b.w"):
            continue
        if len(insn.operands) != 1 or insn.operands[0].type != ARM_OP_IMM:
            continue
        target = insn.operands[0].imm & ~1
        if target in targets:
            found.append({"site": hex(address), "target": hex(target), "bytes": insn.bytes.hex()})
    return found


def raw_pointer_offsets(blob: bytes, values: set[int]) -> list[dict[str, str]]:
    found = []
    for value in sorted(values):
        needle = struct.pack("<I", value)
        start = 0
        while True:
            offset = blob.find(needle, start)
            if offset < 0:
                break
            found.append({"address": hex(BASE + offset), "value": hex(value)})
            start = offset + 1
    return found


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_LK_SHA256

    wrapper_bytes = cut(blob, FREE_WRAPPER, 0x41E1C9D4)
    assert wrapper_bytes.hex() == "084602f022bc4a4302f10f0020f00f0002f0f8bb"

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    decoded = [
        {"address": hex(i.address), "bytes": i.bytes.hex(), "instruction": f"{i.mnemonic} {i.op_str}"}
        for i in md.disasm(wrapper_bytes, FREE_WRAPPER)
    ]
    assert [i["address"] for i in decoded] == [
        "0x41e1c9c0", "0x41e1c9c2", "0x41e1c9c6", "0x41e1c9c8",
        "0x41e1c9cc", "0x41e1c9d0",
    ]
    assert decoded[0]["instruction"] == "mov r0, r1"
    assert decoded[1]["instruction"] == "b.w #0x41e1f20a"
    assert decoded[2]["instruction"] == "muls r2, r1, r2"
    assert decoded[-1]["instruction"] == "b.w #0x41e1f1c4"

    targets = {FREE_WRAPPER, CALLOC_WRAPPER}
    calls = direct_calls(blob, targets)
    pointers = raw_pointer_offsets(blob, targets | {FREE_WRAPPER | 1, CALLOC_WRAPPER | 1})
    assert calls == []
    assert pointers == []

    report = {
        "lk_sha256": EXPECTED_LK_SHA256,
        "free_wrapper": hex(FREE_WRAPPER),
        "calloc_wrapper": hex(CALLOC_WRAPPER),
        "wrapper_bytes": wrapper_bytes.hex(),
        "decoded": decoded,
        "resolved_direct_calls_to_wrappers": calls,
        "raw_pointer_references_to_wrappers": pointers,
        "classification": "wrapper_definition_not_runtime_free_site",
        "bounded_conclusion": (
            "The inventory entry at 0x41e1c9c2 is the tail branch inside a six-byte "
            "free ABI wrapper, not an independent allocation lifetime. Its adjacent "
            "0x41e1c9c6 function is a calloc-style multiply/16-byte-round/malloc wrapper, "
            "not a paired allocation in the same flow. Exact-LK scans find no direct "
            "calls or raw pointers to either wrapper. This entry is excluded from the "
            "reachable direct-free-site classification; unresolved computed callers "
            "remain outside this bounded result."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_FREE_WRAPPER_EXCLUSION_VERIFY_PASS")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
