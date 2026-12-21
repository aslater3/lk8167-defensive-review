#!/usr/bin/env python3
"""Byte-pin every resolved direct reference to the LIDAR heap-free path."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
BASE = 0x41E00000
OUT = Path(__file__).with_name("generated") / "lidar-free-call-inventory.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
EXPECTED_SITE_BYTES_SHA256 = "6731207350d565c17910a15a71e6e62daaf8ac1a6b4023b12bd4d0fe2f862580"
FREE_CORE = 0x41E1EAA8
FREE_THUNK = 0x41E1F20A
DIRECT_CORE_SITES = {0x41E1EB10, 0x41E1EB18, 0x41E1F20A}
SITES = [
    0x41E00E50, 0x41E0108A, 0x41E01170, 0x41E01408, 0x41E01440,
    0x41E0164E, 0x41E0183E, 0x41E01846, 0x41E018C6, 0x41E01AA8,
    0x41E01C00, 0x41E02844, 0x41E0747A, 0x41E074CC, 0x41E077A6,
    0x41E07F36, 0x41E07F72, 0x41E08098, 0x41E08102, 0x41E0A198,
    0x41E0A296, 0x41E0A39C, 0x41E0A940, 0x41E0A948, 0x41E0A9FC,
    0x41E0AAAE, 0x41E0AAC4, 0x41E0AB76, 0x41E0AB7C, 0x41E0B6DA,
    0x41E0B76A, 0x41E0B770, 0x41E0B840, 0x41E0B848, 0x41E0B852,
    0x41E0B85E, 0x41E0B9B0, 0x41E0B9B6, 0x41E0B9BC, 0x41E0B9C2,
    0x41E0BF34, 0x41E0C26E, 0x41E0C280, 0x41E0C3B4, 0x41E0C3CA,
    0x41E0C5C6, 0x41E0C86A, 0x41E0C870, 0x41E0CC76, 0x41E0CC96,
    0x41E117F2, 0x41E11806, 0x41E1302C, 0x41E1385A, 0x41E18AE4,
    0x41E18AF2, 0x41E18D3C, 0x41E18D58, 0x41E19D1A, 0x41E1A114,
    0x41E1B2E8, 0x41E1C9C2, 0x41E1DB42, 0x41E1E3BE, 0x41E1EB10,
    0x41E1EB18, 0x41E1F20A, 0x41E20BA6,
]


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_LK_SHA256
    assert len(SITES) == 68 and len(set(SITES)) == len(SITES)

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    rows = []
    site_bytes = bytearray()
    for site in SITES:
        raw = blob[site - BASE : site - BASE + 4]
        assert len(raw) == 4
        decoded = list(md.disasm(raw, site, count=1))
        assert len(decoded) == 1
        insn = decoded[0]
        assert insn.size == 4 and insn.mnemonic in ("bl", "b.w")
        assert len(insn.operands) == 1 and insn.operands[0].type == ARM_OP_IMM
        target = insn.operands[0].imm & ~1
        expected = FREE_CORE if site in DIRECT_CORE_SITES else FREE_THUNK
        assert target == expected, f"{site:#x}: {target:#x} != {expected:#x}"
        site_bytes.extend(raw)
        rows.append({
            "site": hex(site),
            "bytes": raw.hex(),
            "instruction": f"{insn.mnemonic} {insn.op_str}",
            "target": hex(target),
            "route": "direct-core" if expected == FREE_CORE else "via-thunk",
        })

    assert hashlib.sha256(site_bytes).hexdigest() == EXPECTED_SITE_BYTES_SHA256
    via_thunk = sum(row["route"] == "via-thunk" for row in rows)
    direct_core = sum(row["route"] == "direct-core" for row in rows)
    assert via_thunk == 65 and direct_core == 3

    report = {
        "lk_sha256": EXPECTED_LK_SHA256,
        "heap_free_core": hex(FREE_CORE),
        "heap_free_thunk": hex(FREE_THUNK),
        "resolved_reference_count": len(rows),
        "via_thunk_count": via_thunk,
        "direct_core_count": direct_core,
        "site_bytes_sha256": EXPECTED_SITE_BYTES_SHA256,
        "sites": rows,
        "bounded_conclusion": (
            "The exact LK contains 68 Ghidra-resolved direct references into the heap-free "
            "path: 65 target the public thunk and three target the core (including the thunk). "
            "This byte-pinned inventory defines the finite static call-site set for subsequent "
            "boot-path reachability and allocation-lifetime classification; indirect calls remain "
            "outside this bounded result."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_FREE_CALL_INVENTORY_VERIFY_PASS")
    print(json.dumps({key: value for key, value in report.items() if key != "sites"}, indent=2))


if __name__ == "__main__":
    main()
