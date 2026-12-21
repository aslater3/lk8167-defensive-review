#!/usr/bin/env python3
"""Pin the reachable pre-fastboot 0x1800 allocation/free candidate.

This is shipped-LK byte evidence. It proves a sufficiently large reusable block
can be created before fastboot; it does not yet prove that intervening
allocations leave the block intact until sparse processing.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
REPORT = ROOT / "generated/lidar-prefastboot-large-hole-candidate.json"
BASE = 0x41E00000
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
MALLOC = 0x41E1F1C4
FREE = 0x41E1F20A

FUNCTIONS = {
    "boot_main": (0x41E0F908, 0x41E0FA4E, "bad1903c6a4e3c31764b32e2339d6f1e75e19ef90d35d9684fbf6759133cec55"),
    "boot_mode": (0x41E10044, 0x41E101D0, "6f6811c28a8c452013a4bba56d22bf559d1c977f20cd2ea6732f9af8cec14cfc"),
    "wrapper": (0x41E11A08, 0x41E11A18, "0eb85048d32760febdd976e28c3faa0bdca8f3afdfc18e145e1ddab206958776"),
    "candidate": (0x41E117C8, 0x41E1182C, "69e07265035440065d115f39118cfad5dd514a4fd4794f8f53aadc264c67b68f"),
}


def instructions(blob: bytes, start: int, end: int) -> list[dict[str, object]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    out: list[dict[str, object]] = []
    for insn in md.disasm(blob[start - BASE : end - BASE], start):
        target = None
        if insn.mnemonic in ("bl", "blx") and insn.operands and insn.operands[0].type == ARM_OP_IMM:
            target = insn.operands[0].imm & ~1
        out.append(
            {
                "address": hex(insn.address),
                "bytes": insn.bytes.hex(),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
                "target": hex(target) if target is not None else None,
            }
        )
    return out


def at(decoded: list[dict[str, object]], address: int) -> dict[str, object]:
    return next(insn for insn in decoded if int(str(insn["address"]), 16) == address)


def main() -> None:
    blob = LK.read_bytes()
    assert len(blob) == 212_112
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256

    decoded: dict[str, list[dict[str, object]]] = {}
    for name, (start, end, expected_hash) in FUNCTIONS.items():
        raw = blob[start - BASE : end - BASE]
        assert hashlib.sha256(raw).hexdigest() == expected_hash
        decoded[name] = instructions(blob, start, end)

    # Unconditional direct call chain into the conditional boot-mode branch.
    assert at(decoded["boot_main"], 0x41E0F9C6)["target"] == "0x41e10044"
    assert at(decoded["boot_mode"], 0x41E100D8)["target"] == "0x41e11a08"
    assert at(decoded["wrapper"], 0x41E11A0A)["target"] == "0x41e117c8"

    candidate = decoded["candidate"]
    assert at(candidate, 0x41E117CA)["op_str"] == "r0, #0x1800"
    assert at(candidate, 0x41E117D2)["target"] == hex(MALLOC)
    assert at(candidate, 0x41E117E8)["target"] == "0x41e10ef4"
    assert at(candidate, 0x41E117F2)["target"] == hex(FREE)
    assert at(candidate, 0x41E11806)["target"] == hex(FREE)

    # 0x117f2 is error cleanup. On the successful read path the 0x1800 buffer is
    # copied to a stack-local 0x440 structure and then freed at 0x11806.
    request = 0x1800
    sparse_minimum_allocator_block = 0x4C
    assert request > sparse_minimum_allocator_block

    report = {
        "evidence_class": "SHIPPED_ARTIFACT_BYTE_DERIVED",
        "lk": {"path": str(LK), "size": len(blob), "sha256": LK_SHA256, "load_base": hex(BASE)},
        "call_chain": [
            {"site": "0x41e0f9c6", "target": "0x41e10044", "function": "boot_main"},
            {"site": "0x41e100d8", "target": "0x41e11a08", "function": "boot_mode"},
            {"site": "0x41e11a0a", "target": "0x41e117c8", "function": "wrapper"},
        ],
        "candidate": {
            "function": "0x41e117c8",
            "malloc_request": hex(request),
            "malloc_site": "0x41e117d2",
            "block_read_site": "0x41e117e8",
            "error_free_site": "0x41e117f2",
            "success_free_site": "0x41e11806",
            "success_path_lifetime": "allocated, read, first 0x440 bytes copied to stack, then freed before return",
            "minimum_sparse_allocator_block": hex(sparse_minimum_allocator_block),
            "large_enough_for_sparse_scratch": True,
        },
        "classification": "reachable_pre_fastboot_large_hole_candidate",
        "settled": (
            "The finite free inventory contains a reachable boot-mode path that allocates and frees a 0x1800 buffer. "
            "This is the first byte-pinned pre-fastboot free candidate substantially larger than sparse's 0x4c minimum."
        ),
        "unresolved": (
            "The candidate is conditional, and intervening allocations between its free and sparse processing have not yet "
            "been replayed. This report does not claim the full 0x1800 block survives or identify its runtime address."
        ),
        "functions": {
            name: {
                "range": [hex(start), hex(end)],
                "body_sha256": expected_hash,
                "instructions": decoded[name],
            }
            for name, (start, end, expected_hash) in FUNCTIONS.items()
        },
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_PREFASTBOOT_LARGE_HOLE_CANDIDATE_VERIFY_PASS report={REPORT}")


if __name__ == "__main__":
    main()
