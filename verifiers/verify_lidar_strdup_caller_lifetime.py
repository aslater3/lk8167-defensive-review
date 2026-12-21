#!/usr/bin/env python3
"""Byte-pin the exact LIDAR strdup-helper caller lifetimes.

Host-only bounded analysis. This classifies every decoded direct caller of the
helper; runtime-computed targets remain outside the result.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
BASE = 0x41E00000
OUT = Path(__file__).with_name("generated") / "lidar-strdup-caller-lifetime.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"

STRDUP_HELPER = 0x41E1F432
STRLEN = 0x41E1F480
MALLOC = 0x41E1F1C4
MEMCPY = 0x41E1F228
FREE = 0x41E1F20A
FASTBOOT_INIT = 0x41E1D018
PUBLISH_GETVAR = 0x41E1CBB0
RETAIN_WRAPPER = 0x41E1CC04

RANGES = {
    "strdup_helper": (0x41E1F432, 0x41E1F452),
    "lookup_parser": (0x41E13784, 0x41E13866),
    "boot_publication_window": (0x41E1C7B2, 0x41E1C816),
    "publish_getvar": (0x41E1CBB0, 0x41E1CC04),
    "retain_wrapper": (0x41E1CC04, 0x41E1CC0A),
}
EXPECTED_RANGE_SHA256 = {
    "strdup_helper": "ec628f4dd9b194178129d98ee063400f86a4e7bf647f58af7045e70436d5fdf6",
    "lookup_parser": "69c404fbb263c79ac21e4a0c5d55e12b9a1423a8f0ce2e783bd72ab8bd9bdb90",
    "boot_publication_window": "7411417defa06df3639d5a13436c59e1bc00a96ecf7aa6cf5c52b1279dfaa95d",
    "publish_getvar": "37ce5ec72a764e765dcd4803a1bae57ce69efb76596a575a426c6c053926f507",
    "retain_wrapper": "ad2019aadfc18210d5eff78dc6d983a6f33ab00ecd538d799534612307e9cc3e",
}
EXPECTED_HELPER_SITES = [0x41E1378A, 0x41E1C7D6, 0x41E1C808]


def raw_range(blob: bytes, name: str) -> bytes:
    start, end = RANGES[name]
    raw = blob[start - BASE : end - BASE]
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_RANGE_SHA256[name]
    return raw


def decode(raw: bytes, start: int):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    return list(md.disasm(raw, start))


def immediate_transfers(insns) -> list[dict[str, int | str]]:
    rows = []
    for insn in insns:
        if insn.mnemonic not in ("bl", "blx", "b.w"):
            continue
        if len(insn.operands) != 1 or insn.operands[0].type != ARM_OP_IMM:
            continue
        rows.append({
            "site": insn.address,
            "target": insn.operands[0].imm & ~1,
            "instruction": f"{insn.mnemonic} {insn.op_str}",
            "bytes": bytes(insn.bytes).hex(),
        })
    return rows


def transfer_map(insns) -> dict[int, int]:
    return {int(row["site"]): int(row["target"]) for row in immediate_transfers(insns)}


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_LK_SHA256

    # Decode every halfword in isolation so data islands cannot terminate the
    # search. This is the same finite direct-reference surface method as RCP-22.
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    helper_refs = []
    for off in range(0, len(blob) - 3, 2):
        decoded = list(md.disasm(blob[off : off + 4], BASE + off, count=1))
        if not decoded:
            continue
        insn = decoded[0]
        if insn.size != 4 or insn.mnemonic not in ("bl", "blx", "b.w"):
            continue
        if len(insn.operands) != 1 or insn.operands[0].type != ARM_OP_IMM:
            continue
        if (insn.operands[0].imm & ~1) != STRDUP_HELPER:
            continue
        helper_refs.append({
            "site": insn.address,
            "bytes": bytes(insn.bytes).hex(),
            "instruction": f"{insn.mnemonic} {insn.op_str}",
        })
    assert [row["site"] for row in helper_refs] == EXPECTED_HELPER_SITES

    helper_raw = raw_range(blob, "strdup_helper")
    helper = decode(helper_raw, RANGES["strdup_helper"][0])
    helper_xfers = transfer_map(helper)
    assert helper_xfers == {
        0x41E1F436: STRLEN,
        0x41E1F43E: MALLOC,
        0x41E1F44A: MEMCPY,
    }
    helper_text = {insn.address: (insn.mnemonic, insn.op_str) for insn in helper}
    assert helper_text[0x41E1F43A] == ("adds", "r4, r0, #1")
    assert helper_text[0x41E1F444][0] == "cbz"
    assert helper_text[0x41E1F450][0] == "pop" and "pc" in helper_text[0x41E1F450][1]

    parser_raw = raw_range(blob, "lookup_parser")
    parser = decode(parser_raw, RANGES["lookup_parser"][0])
    parser_xfers = transfer_map(parser)
    assert parser_xfers[0x41E1378A] == STRDUP_HELPER
    assert parser_xfers[0x41E1385A] == FREE
    assert sum(target == STRDUP_HELPER for target in parser_xfers.values()) == 1
    assert sum(target == FREE for target in parser_xfers.values()) == 1
    parser_returns = [
        insn.address for insn in parser
        if (insn.mnemonic == "pop" or insn.mnemonic == "pop.w") and "pc" in insn.op_str
    ]
    assert parser_returns == [0x41E13862]
    assert 0x41E1385A < parser_returns[0]
    # All early decisions after allocation branch within the pinned body; the
    # sole function return is after the common free epilogue.
    for insn in parser:
        if insn.mnemonic in ("b", "b.w", "beq", "bne", "ble", "bhi", "cbz", "cbnz"):
            if not insn.operands or insn.operands[-1].type != ARM_OP_IMM:
                continue
            target = insn.operands[-1].imm & ~1
            assert RANGES["lookup_parser"][0] <= target < RANGES["lookup_parser"][1]

    boot_raw = raw_range(blob, "boot_publication_window")
    boot = decode(boot_raw, RANGES["boot_publication_window"][0])
    boot_xfers = transfer_map(boot)
    assert boot_xfers[0x41E1C7B8] == FASTBOOT_INIT
    assert boot_xfers[0x41E1C7D6] == STRDUP_HELPER
    assert boot_xfers[0x41E1C7E0] == RETAIN_WRAPPER
    assert boot_xfers[0x41E1C808] == STRDUP_HELPER
    assert boot_xfers[0x41E1C812] == RETAIN_WRAPPER
    boot_text = {insn.address: (insn.mnemonic, insn.op_str) for insn in boot}
    assert boot_text[0x41E1C7DA] == ("mov", "r1, r0")
    assert boot_text[0x41E1C80C] == ("mov", "r1, r0")

    wrapper_raw = raw_range(blob, "retain_wrapper")
    wrapper = decode(wrapper_raw, RANGES["retain_wrapper"][0])
    wrapper_xfers = transfer_map(wrapper)
    assert wrapper[0].address == 0x41E1CC04
    assert (wrapper[0].mnemonic, wrapper[0].op_str) == ("movs", "r2, #1")
    assert wrapper_xfers == {0x41E1CC06: PUBLISH_GETVAR}

    publish_raw = raw_range(blob, "publish_getvar")
    publish = decode(publish_raw, RANGES["publish_getvar"][0])
    publish_xfers = transfer_map(publish)
    assert publish_xfers[0x41E1CBE0] == MALLOC
    assert FREE not in publish_xfers.values()
    publish_text = {insn.address: (insn.mnemonic, insn.op_str) for insn in publish}
    assert publish_text[0x41E1CBDE] == ("movs", "r0, #0x10")
    assert publish_text[0x41E1CBEE] == ("str", "r6, [r4, #4]")
    assert publish_text[0x41E1CBF0] == ("str", "r7, [r4, #8]")
    assert publish_text[0x41E1CBF2][0] == "str.w" and "#0xc" in publish_text[0x41E1CBF2][1]

    report = {
        "classification": "host-only shipped-byte direct-caller lifetime bound",
        "lk_sha256": EXPECTED_LK_SHA256,
        "strdup_helper": {
            "range": [hex(value) for value in RANGES["strdup_helper"]],
            "body_sha256": EXPECTED_RANGE_SHA256["strdup_helper"],
            "semantics": (
                "strlen(source)+1 is passed to malloc; on success that length is copied "
                "from source to the allocation and the allocation is returned."
            ),
        },
        "decoded_direct_caller_count": len(helper_refs),
        "decoded_direct_callers": [
            {**row, "site": hex(int(row["site"]))} for row in helper_refs
        ],
        "lookup_parser": {
            "range": [hex(value) for value in RANGES["lookup_parser"]],
            "body_sha256": EXPECTED_RANGE_SHA256["lookup_parser"],
            "allocation_site": hex(0x41E1378A),
            "common_free_site": hex(0x41E1385A),
            "sole_return_site": hex(0x41E13862),
            "lifetime": "balanced on every return from the pinned function body",
        },
        "boot_publications": {
            "range": [hex(value) for value in RANGES["boot_publication_window"]],
            "body_sha256": EXPECTED_RANGE_SHA256["boot_publication_window"],
            "allocation_sites": [hex(0x41E1C7D6), hex(0x41E1C808)],
            "consumer_sites": [hex(0x41E1C7E0), hex(0x41E1C812)],
            "consumer": hex(RETAIN_WRAPPER),
            "lifetime": (
                "one-time boot values retained by publish_getvar; value pointers are stored "
                "at node+8 and no free occurs in the pinned publisher"
            ),
        },
        "publish_getvar": {
            "range": [hex(value) for value in RANGES["publish_getvar"]],
            "body_sha256": EXPECTED_RANGE_SHA256["publish_getvar"],
            "node_allocation_site": hex(0x41E1CBE0),
            "key_store_site": hex(0x41E1CBEE),
            "value_store_site": hex(0x41E1CBF0),
            "flag_store_site": hex(0x41E1CBF2),
            "free_call_present": False,
        },
        "bounded_conclusion": (
            "All three decoded direct callers of the exact strdup-like helper are now "
            "lifetime-classified. The lookup/parser caller frees its duplicate through a "
            "common epilogue before its sole return. The two boot callers publish their "
            "duplicates as retained one-time getvar values after fastboot initialization. "
            "None is a repeatable steady-fastboot allocator mutator. Runtime-computed helper "
            "targets remain outside this direct-reference bound."
        ),
        "decoded_direct_strdup_callers_complete": True,
        "parser_duplicate_balanced": True,
        "boot_duplicates_retained": True,
        "steady_fastboot_repeatable_mutator_found": False,
        "selected_control_target": False,
        "control_transfer_to_stage2_proved": False,
        "physical_execution_proved": False,
        "device_probe_justified": False,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_STRDUP_CALLER_LIFETIME_PASS")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
