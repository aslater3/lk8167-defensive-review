#!/usr/bin/env python3
"""Byte-pin the exact LIDAR LK allocator entry reference surface.

Host-only bounded inventory. This covers decoded direct calls/branches and the
firmware's PIC/absolute-pointer forms; arbitrary computed targets remain out of
scope.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC

LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
BASE = 0x41E00000
OUT = Path(__file__).with_name("generated") / "lidar-allocator-reference-surface.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
EXPECTED_DIRECT_SITE_BYTES_SHA256 = "de813f4265dddfcc47f11d3bd07775dfc2449c455911c85afccff42f3e424fb5"

TARGETS = {
    0x41E1F1C4: "malloc_public",
    0x41E1F1CA: "memalign_public",
    0x41E1F1D4: "calloc_public",
    0x41E1F20A: "free_public",
    0x41E1E9A8: "heap_alloc_core",
    0x41E1EAA8: "free_core",
}
EXPECTED_DIRECT_COUNTS = {
    "malloc_public": 52,
    "memalign_public": 3,
    "calloc_public": 25,
    "free_public": 67,
    "heap_alloc_core": 3,
    "free_core": 3,
}


def s32(value: int) -> int:
    return value - (1 << 32) if value & 0x80000000 else value


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_LK_SHA256

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    # Decode each halfword independently so data islands cannot terminate the
    # sweep. Keep only 32-bit immediate control transfers to exact entry VAs.
    direct = []
    site_bytes = bytearray()
    for off in range(0, len(blob) - 3, 2):
        decoded = list(md.disasm(blob[off : off + 4], BASE + off, count=1))
        if not decoded:
            continue
        insn = decoded[0]
        if insn.size != 4 or insn.mnemonic not in ("bl", "blx", "b.w"):
            continue
        if len(insn.operands) != 1 or insn.operands[0].type != ARM_OP_IMM:
            continue
        target = insn.operands[0].imm & ~1
        if target not in TARGETS:
            continue
        raw = bytes(insn.bytes)
        site_bytes.extend(raw)
        direct.append({
            "site": hex(insn.address),
            "bytes": raw.hex(),
            "instruction": f"{insn.mnemonic} {insn.op_str}",
            "target": hex(target),
            "target_name": TARGETS[target],
        })

    # Scan the shipped PIC idiom (literal delta + add reg,pc) and aligned
    # absolute words for allocator entry addresses, including Thumb-tagged VAs.
    stream = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    stream.detail = True
    stream.skipdata = True
    insns = list(stream.disasm(blob, BASE))
    pic = []
    for index, insn in enumerate(insns):
        if insn.mnemonic not in ("ldr", "ldr.w") or len(insn.operands) != 2:
            continue
        mem = insn.operands[1]
        if mem.type != ARM_OP_MEM or mem.mem.base != ARM_REG_PC:
            continue
        literal = ((insn.address + 4) & ~3) + mem.mem.disp
        literal_off = literal - BASE
        if literal_off < 0 or literal_off + 4 > len(blob):
            continue
        word = struct.unpack_from("<I", blob, literal_off)[0]
        destination = insn.operands[0].reg
        for step in range(1, 4):
            if index + step >= len(insns):
                break
            add = insns[index + step]
            if add.address - insn.address > 10:
                break
            if add.mnemonic not in ("add", "add.w") or len(add.operands) not in (2, 3):
                continue
            first, second = add.operands[0], add.operands[1]
            if not (first.type == ARM_OP_REG and second.type == ARM_OP_REG):
                continue
            if first.reg != destination or second.reg != ARM_REG_PC:
                continue
            target = (s32(word) + add.address + 4) & 0xFFFFFFFF
            target &= ~1
            if target in TARGETS:
                pic.append({
                    "load_site": hex(insn.address),
                    "add_site": hex(add.address),
                    "literal_site": hex(literal),
                    "literal_word": hex(word),
                    "target": hex(target),
                    "target_name": TARGETS[target],
                })
            break

    absolute = []
    for off in range(0, len(blob) - 3, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        target = word & ~1
        if target in TARGETS:
            absolute.append({
                "site": hex(BASE + off),
                "word": hex(word),
                "target": hex(target),
                "target_name": TARGETS[target],
                "thumb_tagged": bool(word & 1),
            })

    counts = {name: 0 for name in TARGETS.values()}
    for row in direct:
        counts[row["target_name"]] += 1
    assert counts == EXPECTED_DIRECT_COUNTS, counts
    assert len(direct) == sum(EXPECTED_DIRECT_COUNTS.values()) == 153
    assert len({row["site"] for row in direct}) == len(direct)
    assert hashlib.sha256(site_bytes).hexdigest() == EXPECTED_DIRECT_SITE_BYTES_SHA256
    assert pic == []
    assert absolute == []

    report = {
        "classification": "host-only shipped-byte static reference inventory",
        "lk_sha256": EXPECTED_LK_SHA256,
        "allocator_entries": {name: hex(address) for address, name in TARGETS.items()},
        "direct_reference_count": len(direct),
        "direct_counts": counts,
        "direct_site_bytes_sha256": EXPECTED_DIRECT_SITE_BYTES_SHA256,
        "pic_reference_count": len(pic),
        "absolute_pointer_reference_count": len(absolute),
        "direct_references": direct,
        "pic_references": pic,
        "absolute_pointer_references": absolute,
        "bounded_conclusion": (
            "The exact LK exposes its six audited allocator entries through 153 decoded direct "
            "control transfers and no shipped PIC or aligned absolute-pointer references. This "
            "removes allocator function-pointer tables and the firmware's ordinary PIC address "
            "materialisation as undocumented computed/asynchronous mutator sources. Arbitrary "
            "runtime-computed targets, unaligned encoded data, and reachability/lifetime of each "
            "direct caller remain outside this bounded inventory."
        ),
        "attacker_selected_control_target": False,
        "control_transfer_to_stage2_proved": False,
        "physical_execution_proved": False,
        "device_probe_justified": False,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_ALLOCATOR_REFERENCE_SURFACE_VERIFY_PASS")
    print(json.dumps({key: value for key, value in report.items() if key != "direct_references"}, indent=2))


if __name__ == "__main__":
    main()
