#!/usr/bin/env python3
"""Pin fastboot-init heap lifetime around the active fastboot thread.

Host-only shipped-byte evidence. This narrows any lower-hole hypothesis to heap
activity before fastboot_init; it does not reconstruct that earlier activity.
Run with: uv run --with capstone python3 verify_lidar_fastboot_heap_lifetime.py
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
BASE = 0x41E00000
MALLOC = 0x41E1F1C4
FREE = 0x41E1F20A
REPORT = Path(__file__).resolve().parent / 'generated/lidar-fastboot-heap-lifetime.json'

FUNCTIONS = {
    'thread_create': (0x41E1A0C0, 0x41E1A16A),
    'fastboot_register': (0x41E1CB74, 0x41E1CBB0),
    'publish_getvar': (0x41E1CBB0, 0x41E1CC04),
    'publish_partitions': (0x41E1CF64, 0x41E1D018),
    'fastboot_init': (0x41E1D018, 0x41E1D274),
}

# Full-body hashes make the decoded call inventory byte-pinned.
BODY_SHA256 = {
    'thread_create': '54ef19385dcec0f9fa4c6a06cf6e0414cd4b1187f5ab34ef35f3dd2ab2a29fb6',
    'fastboot_register': 'c6557d0c8276e36d4ebe84beab0bb2bdba4cbd3a7fa72cc740a3a77326d47d2c',
    'publish_getvar': '37ce5ec72a764e765dcd4803a1bae57ce69efb76596a575a426c6c053926f507',
    'publish_partitions': '16c5fbcffa4f5b298780fbc02e9871986e121bb403adcb5606773d90e1cce36e',
    'fastboot_init': 'b31dcc0e25bbd92aae2f1f68e4743cfbfd12e6d33cdcbc38cdbd09c1cebc308a',
}


def body(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE:end - BASE]


def calls(code: bytes, start: int) -> list[dict[str, str]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    out = []
    for insn in md.disasm(code, start):
        if insn.mnemonic not in ('bl', 'blx') or not insn.operands:
            continue
        op = insn.operands[0]
        if op.type == ARM_OP_IMM:
            out.append({'site': hex(insn.address), 'target': hex(op.imm & ~1)})
    return out


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256
    decoded = {}
    for name, (start, end) in FUNCTIONS.items():
        raw = body(blob, start, end)
        digest = hashlib.sha256(raw).hexdigest()
        assert digest == BODY_SHA256[name], (name, digest)
        decoded[name] = calls(raw, start)

    direct = {
        name: {
            'malloc_sites': [c['site'] for c in cs if int(c['target'], 16) == MALLOC],
            'free_sites': [c['site'] for c in cs if int(c['target'], 16) == FREE],
        }
        for name, cs in decoded.items()
    }
    assert direct['fastboot_register'] == {
        'malloc_sites': ['0x41e1cb82'], 'free_sites': []}
    assert direct['publish_getvar'] == {
        'malloc_sites': ['0x41e1cbe0'], 'free_sites': []}
    assert direct['publish_partitions'] == {
        'malloc_sites': ['0x41e1cfa8', '0x41e1cfd0', '0x41e1cfe2'],
        'free_sites': []}
    assert direct['thread_create'] == {
        'malloc_sites': ['0x41e1a0d0', '0x41e1a108'],
        'free_sites': ['0x41e1a114']}

    init_targets = [int(c['target'], 16) for c in decoded['fastboot_init']]
    assert init_targets.count(0x41E1CB74) == 14
    assert init_targets.count(0x41E1CF64) == 1
    assert init_targets.count(0x41E1A0C0) == 1
    assert FREE not in init_targets

    report = {
        'evidence_class': 'SHIPPED_ARTIFACT_BYTE_DERIVED',
        'lk_sha256': LK_SHA256,
        'functions': {
            name: {
                'range': [hex(start), hex(end)],
                'body_sha256': BODY_SHA256[name],
                **direct[name],
            }
            for name, (start, end) in FUNCTIONS.items()
        },
        'fastboot_init_direct_registration_calls': 14,
        'fastboot_init_partition_publisher_calls': 1,
        'thread_create_allocation_order': [
            'malloc(0x64) TCB', 'malloc(0x8000) stack'],
        'thread_create_free_reachability': (
            'The sole free is failure cleanup: TCB free if stack allocation fails. '
            'Successful thread creation retains both the TCB and stack allocations.'
        ),
        'settled': (
            'Fastboot command/getvar/partition nodes allocated by the audited '
            'fastboot-init subtree are retained, and successful thread creation '
            'retains its TCB and stack. This subtree does not create a reusable '
            'lower-address hole before sparse command processing.'
        ),
        'unresolved': (
            'A reusable lower hole can now only come from heap activity before '
            'fastboot_init or from later asynchronous activity. Those lifetimes '
            'still require reconstruction or a live heap snapshot.'
        ),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    print(f'FASTBOOT_HEAP_LIFETIME_VERIFY_PASS report={REPORT}')


if __name__ == '__main__':
    main()
