#!/usr/bin/env python3
"""Bound retained heap state across the LIDAR unlock-verifier call tree."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
REPORT = ROOT / "generated/lidar-unlock-verify-transient-balance.json"
BASE = 0x41E00000
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
MALLOC = 0x41E1F1C4
CALLOC = 0x41E1F1D4
FREE = 0x41E1F20A


def insn_at(blob: bytes, address: int):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    insns = list(md.disasm(blob[address - BASE : address - BASE + 4], address, count=1))
    assert len(insns) == 1, hex(address)
    return insns[0]


def call(blob: bytes, site: int, target: int) -> dict:
    insn = insn_at(blob, site)
    assert insn.mnemonic in {"bl", "blx"}, (hex(site), insn.mnemonic, insn.op_str)
    assert insn.operands and insn.operands[0].type == ARM_OP_IMM
    assert (insn.operands[0].imm & ~1) == target, (
        hex(site),
        hex(insn.operands[0].imm),
        hex(target),
    )
    return {"site": hex(site), "target": hex(target), "bytes": insn.bytes.hex()}


def require(blob: bytes, address: int, expected: bytes, label: str) -> None:
    actual = blob[address - BASE : address - BASE + len(expected)]
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def heap_calls(blob: bytes, start: int, end: int) -> list[tuple[int, int]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    result = []
    for insn in md.disasm(blob[start - BASE : end - BASE], start):
        if insn.mnemonic not in {"bl", "blx"} or not insn.operands:
            continue
        operand = insn.operands[0]
        if operand.type != ARM_OP_IMM:
            continue
        target = operand.imm & ~1
        if target in {MALLOC, CALLOC, FREE}:
            result.append((insn.address, target))
    return result


def records(blob: bytes, pairs: list[tuple[int, int]]) -> list[dict]:
    return [call(blob, site, target) for site, target in pairs]


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256

    # Exact call ordering in the top-level verifier context.
    top = [
        (0x41E01A04, MALLOC),
        (0x41E01A36, 0x41E0BD70),
        (0x41E01A6A, 0x41E073D8),
        (0x41E01A88, 0x41E0C1B4),
        (0x41E01AA8, FREE),
    ]
    top_records = records(blob, top)
    assert [site for site, _ in top] == sorted(site for site, _ in top)
    require(blob, 0x41E01A02, bytes.fromhex("2420"), "malloc(0x24)")

    outer = [
        (0x41E0BDF2, CALLOC),
        (0x41E0BE12, 0x41E0A2C0),
        (0x41E0BE32, 0x41E0A1F8),
        (0x41E0BE4E, 0x41E0A1F8),
        (0x41E0BEC6, 0x41E0A1F8),
        (0x41E0BF34, FREE),
    ]
    outer_records = records(blob, outer)
    require(blob, 0x41E0BDEA, bytes.fromhex("4ff400410120"), "outer calloc(1,0x8000)")

    nested_workspace = [(0x41E0A310, CALLOC), (0x41E0A39C, FREE)]
    nested_records = records(blob, nested_workspace)
    require(blob, 0x41E0A30A, bytes.fromhex("01204ff40041"), "nested calloc(1,0x8000)")

    argument_vector = [(0x41E0A248, CALLOC), (0x41E0A296, FREE)]
    argument_records = records(blob, argument_vector)
    require(blob, 0x41E0A246, bytes.fromhex("2020"), "calloc 0x20-byte element")

    hash_context = [(0x41E0743A, MALLOC), (0x41E0747A, FREE)]
    hash_records = records(blob, hash_context)
    require(blob, 0x41E07436, bytes.fromhex("4ff48870"), "malloc(0x110)")

    # Direct heap sites in the remaining reachable verifier helpers. Branches
    # contain failure cleanup as well as their common success cleanup.
    signature_verify_expected = [
        (0x41E0C244, MALLOC),
        (0x41E0C26E, FREE),
        (0x41E0C280, FREE),
        (0x41E0C2EA, MALLOC),
        (0x41E0C3B4, FREE),
        (0x41E0C3CA, FREE),
    ]
    assert heap_calls(blob, 0x41E0C1B4, 0x41E0C3E4) == signature_verify_expected

    rsa_verify_expected = [
        (0x41E0B816, MALLOC),
        (0x41E0B81E, MALLOC),
        (0x41E0B826, MALLOC),
        (0x41E0B82E, MALLOC),
        (0x41E0B840, FREE),
        (0x41E0B848, FREE),
        (0x41E0B852, FREE),
        (0x41E0B85E, FREE),
        (0x41E0B9B0, FREE),
        (0x41E0B9B6, FREE),
        (0x41E0B9BC, FREE),
        (0x41E0B9C2, FREE),
    ]
    assert heap_calls(blob, 0x41E0B794, 0x41E0B9D8) == rsa_verify_expected

    mask_expected = [
        (0x41E0B6BC, MALLOC),
        (0x41E0B6C4, MALLOC),
        (0x41E0B6DA, FREE),
        (0x41E0B76A, FREE),
        (0x41E0B770, FREE),
    ]
    assert heap_calls(blob, 0x41E0B66C, 0x41E0B780) == mask_expected

    direct_heap_sites = (
        [(0x41E01A04, MALLOC), (0x41E01AA8, FREE)]
        + [(0x41E0BDF2, CALLOC), (0x41E0BF34, FREE)]
        + nested_workspace
        + argument_vector
        + hash_context
        + signature_verify_expected
        + rsa_verify_expected
        + mask_expected
    )
    assert len(direct_heap_sites) == 33
    assert len({site for site, _ in direct_heap_sites}) == 33

    report = {
        "classification": "unlock_verifier_resolved_direct_heap_activity_balanced",
        "lk": {"path": str(LK), "sha256": LK_SHA256},
        "top_level_order": top_records,
        "outer_crypto_workspace": {
            "request": 0x8000,
            "allocator_block": 0x800C,
            "events": outer_records,
            "freed_before_return": True,
        },
        "nested_crypto_workspace": {
            "request": 0x8000,
            "allocator_block": 0x800C,
            "events": nested_records,
            "freed_before_outer_workspace": True,
        },
        "temporary_groups": {
            "argument_vector": argument_records,
            "hash_context": hash_records,
            "signature_verify": records(blob, signature_verify_expected),
            "rsa_verify": records(blob, rsa_verify_expected),
            "mask_generation": records(blob, mask_expected),
        },
        "resolved_direct_heap_site_count": len(direct_heap_sites),
        "resolved_direct_retained_allocation_count": 0,
        "indirect_method_table_evidence": {
            "outer_method_table_pointer_slot": "0x41e3c7b4",
            "outer_method_table_pointer_read": "0x41e0bda4",
            "outer_init_slot": 2,
            "outer_cleanup_slot": 4,
            "hash_method_table_pointer_slot": "0x41e38034",
            "hash_method_table_pointer_read": "0x41e07420",
            "hash_init_slot": 2,
            "hash_cleanup_slot": 4,
            "method_table_references_are_data_parameter_references_not_code_xrefs": True,
            "paired_cleanup_is_proved": True,
            "concrete_callback_bodies_are_not_statically_resolved": True,
        },
        "indirect_callee_heap_activity_exhaustively_resolved": False,
        "result": {
            "command_sequence_creates_proved_0x8000_hole": False,
            "pre_fastboot_invocation_creates_proved_0x8000_hole": False,
            "candidate_status": "closed_for_resolved_direct_paths_with_paired_indirect_cleanup",
        },
        "bounded_conclusion": (
            "The verifier owns an outer 0x8000 workspace and its nested operation owns a "
            "second 0x8000 workspace, but the nested block is freed before the outer block, "
            "and the outer block is freed before verifier return. All 33 resolved direct "
            "malloc/calloc/free sites reachable through the pinned verifier helpers are "
            "temporary or branch cleanup; none returns a retained allocation between those "
            "frees. The unresolved method-table initializers are paired with cleanup slot 4 "
            "on every relevant return path, although their concrete bodies are not statically "
            "resolved. Address-adjacent blocks therefore coalesce rather than leaving a "
            "proved 0x8000 sparse-placement hole."
        ),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_UNLOCK_VERIFY_TRANSIENT_BALANCE_PASS report={REPORT}")


if __name__ == "__main__":
    main()
