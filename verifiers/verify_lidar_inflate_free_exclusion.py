#!/usr/bin/env python3
"""Exclude the inflate free callback from the live-fastboot heap."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
POSTFASTBOOT = Path(__file__).with_name("generated") / "lidar-postfastboot-hole-exclusion.json"
OUT = Path(__file__).with_name("generated") / "lidar-inflate-free-exclusion.json"
EXPECTED_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"

CHAIN = {
    0x41E1AE6C: (0x41E1C09A, "fef7e7fe"),
    0x41E1CAF0: (0x41E1B176, "01f0bbfc"),
    0x41E1CA7C: (0x41E1CB10, "fff7b4ff"),
    0x41E1C9D4: (0x41E1CAE0, "fff778ff"),
    0x41E20C88: (0x41E1C9FC, "04f044f9"),
}


def calls_to(blob: bytes, targets: set[int]) -> dict[int, list[dict[str, str]]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    found = {target: [] for target in targets}
    for offset in range(0, len(blob) - 3, 2):
        address = BASE + offset
        insns = list(md.disasm(blob[offset : offset + 4], address, count=1))
        if len(insns) != 1:
            continue
        insn = insns[0]
        if insn.size != 4 or insn.mnemonic not in ("bl", "blx", "b.w"):
            continue
        if len(insn.operands) != 1 or insn.operands[0].type != ARM_OP_IMM:
            continue
        target = insn.operands[0].imm & ~1
        if target in found:
            found[target].append({"site": hex(address), "bytes": insn.bytes.hex()})
    return found


def s32(blob: bytes, address: int) -> int:
    return struct.unpack_from("<i", blob, address - BASE)[0]


def u32(blob: bytes, address: int) -> int:
    return struct.unpack_from("<I", blob, address - BASE)[0]


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_SHA256
    prior = json.loads(POSTFASTBOOT.read_text())
    assert prior["classification"] == "excluded_from_live_fastboot_heap"
    assert prior["conditional_launch_path"][-1] == {
        "site": "0x41e1c09a", "target": "0x41e1ae6c", "bytes": "fef7e7fe"
    }

    calls = calls_to(blob, set(CHAIN))
    for target, (site, encoded) in CHAIN.items():
        assert calls[target] == [{"site": hex(site), "bytes": encoded}], (hex(target), calls[target])

    malloc_cell = (s32(blob, 0x41E20D20) + 0x41E20CB0) & 0xFFFFFFFF
    free_cell = (s32(blob, 0x41E20D24) + 0x41E20CBC) & 0xFFFFFFFF
    assert malloc_cell == 0x41E33AFC
    assert free_cell == 0x41E3399C
    assert u32(blob, malloc_cell) == 0x41E20B9D
    assert u32(blob, free_cell) == 0x41E20BA5
    assert blob[0x41E20BA4 - BASE : 0x41E20BAA - BASE].hex() == "0846fef730bb"

    report = {
        "lk_sha256": EXPECTED_SHA256,
        "free_inventory_site": "0x41e20ba6",
        "free_callback_entry": "0x41e20ba4",
        "free_callback_thumb_pointer": "0x41e20ba5",
        "free_callback_cell": hex(free_cell),
        "malloc_callback_thumb_pointer": "0x41e20b9d",
        "malloc_callback_cell": hex(malloc_cell),
        "inflate_state_request": "0x2530",
        "resolved_direct_call_chain": [
            {"caller": hex(site), "callee": hex(target), "bytes": encoded}
            for target, (site, encoded) in CHAIN.items()
        ],
        "launch_path_dependency": "generated/lidar-postfastboot-hole-exclusion.json",
        "classification": "excluded_image_launch_inflate_callback",
        "bounded_conclusion": (
            "The 0x41e20ba6 inventory entry is the tail branch in the free callback "
            "stored at 0x41e3399c for the inflate initializer at 0x41e20c88. The sole "
            "resolved direct call chain is 0x41e1c09a -> 0x41e1ae6c, 0x41e1b176 -> "
            "0x41e1caf0, 0x41e1cb10 -> 0x41e1ca7c, 0x41e1cae0 -> 0x41e1c9d4, "
            "and 0x41e1c9fc -> 0x41e20c88. The root 0x41e1c09a is already proven "
            "terminal image-launch-only, so this callback cannot create a hole while "
            "locked fastboot remains available for flash:unlock. Indirect callers not "
            "represented by the callback cell remain outside this bounded conclusion."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_INFLATE_FREE_EXCLUSION_VERIFY_PASS")


if __name__ == "__main__":
    main()
