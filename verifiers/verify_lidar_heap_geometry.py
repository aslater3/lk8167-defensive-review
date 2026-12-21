#!/usr/bin/env python3
"""Derive the exact LIDAR LK heap arena from pinned shipped bytes.

Host-only. This rejects the historical 0x44000000 emulator arena and records
what the heap initializer at 0x41e1eb28 actually consumes.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
BASE = 0x41E00000
HEAP_INIT = 0x41E1EB28
HEAP_STRUCT = 0x41E3C7A0
HEAP_BASE_SLOT = 0x41E33B4C
HEAP_END_INDIRECT_SLOT = 0x41E33964
HEAP_END_VALUE = 0x41E220A4
EXPECTED_HEAP_BASE = 0x41E4706C
EXPECTED_HEAP_END = 0x42200000
HISTORICAL_EMULATOR_HEAP = 0x44000000
REPORT = Path(__file__).resolve().parent / 'generated/lidar-heap-geometry.json'


def u32(blob: bytes, address: int) -> int:
    return struct.unpack_from('<I', blob, address - BASE)[0]


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256

    # Byte pins cover heap_init's literal loads, PC-relative address formation,
    # struct stores, initial free-chunk insertion, and initialized flag store.
    expected = bytes.fromhex(
        '0d4a08b50d4b7a4412680d4811687b44'
        '03f1080278440068da60091a9a601860'
        '5960fff72dfffff7e5fe064801237844'
        '0068036008bd'
    )
    actual = blob[HEAP_INIT - BASE:HEAP_INIT - BASE + len(expected)]
    assert actual == expected

    assert u32(blob, HEAP_BASE_SLOT) == EXPECTED_HEAP_BASE
    assert u32(blob, HEAP_END_INDIRECT_SLOT) == HEAP_END_VALUE
    assert u32(blob, HEAP_END_VALUE) == EXPECTED_HEAP_END
    assert EXPECTED_HEAP_BASE < EXPECTED_HEAP_END < HISTORICAL_EMULATOR_HEAP

    report = {
        'evidence_class': 'SHIPPED_ARTIFACT_BYTE_DERIVED',
        'lk': str(LK),
        'lk_sha256': LK_SHA256,
        'heap_init': f'0x{HEAP_INIT:08x}',
        'heap_struct': f'0x{HEAP_STRUCT:08x}',
        'heap_base_slot': f'0x{HEAP_BASE_SLOT:08x}',
        'heap_end_indirect_slot': f'0x{HEAP_END_INDIRECT_SLOT:08x}',
        'heap_end_value_address': f'0x{HEAP_END_VALUE:08x}',
        'heap_base': f'0x{EXPECTED_HEAP_BASE:08x}',
        'heap_end_exclusive': f'0x{EXPECTED_HEAP_END:08x}',
        'heap_length': f'0x{EXPECTED_HEAP_END - EXPECTED_HEAP_BASE:x}',
        'heap_length_bytes': EXPECTED_HEAP_END - EXPECTED_HEAP_BASE,
        'historical_emulator_heap': f'0x{HISTORICAL_EMULATOR_HEAP:08x}',
        'historical_emulator_heap_is_physical_geometry': False,
        'consequence': (
            'The 0x44000000 arena and 0x4400102c/0x44000130 transfer geometry '
            'were emulator fixtures, not device addresses. Future Stage-2 work '
            'must model allocations inside [0x41e4706c,0x42200000).'
        ),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    print(f'HEAP_GEOMETRY_VERIFY_PASS report={REPORT}')


if __name__ == '__main__':
    main()
