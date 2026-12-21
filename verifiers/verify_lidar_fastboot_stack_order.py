#!/usr/bin/env python3
"""Pin allocation order without inferring address order from first-fit reuse.

Host-only shipped-byte evidence. Exact placement is settled separately by the
bootstrap-hole allocator replay; allocation time alone does not order addresses.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
BASE = 0x41E00000
REPORT = Path(__file__).resolve().parent / 'generated/lidar-fastboot-stack-order.json'


def span(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE:end - BASE]


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256

    # fastboot_init: stack-size 0x8000, priority 0x10, then thread_create.
    fastboot_create = bytes.fromhex('4ff400414348009122464349102378447944fcf73fff')
    assert span(blob, 0x41E1D22C, 0x41E1D242) == fastboot_create

    # thread_create: malloc(0x64) TCB first, then malloc(stack_size), storing
    # the returned stack base at TCB+0x30 and size at TCB+0x34.
    thread_alloc = bytes.fromhex(
        '6420884617461d46089e05f078f80446002840d0'
        '0021642205f02ae9204b20464946202240f8443b'
        '05f0b0f900210120e763e0613046c4f838806561'
        'a1616162a16205f05cf80746206328b9'
    )
    assert span(blob, 0x41E1A0C6, 0x41E1A112) == thread_alloc

    # sparse parser allocates its scratch only while processing the later flash
    # command: memalign(0x40, round_up_64(blk_sz)).
    sparse_alloc = bytes.fromhex('e16840203f3121f03f0100f0e5ff8346')
    assert span(blob, 0x41E1E1F2, 0x41E1E202) == sparse_alloc

    report = {
        'evidence_class': 'SHIPPED_ARTIFACT_BYTE_DERIVED',
        'lk_sha256': LK_SHA256,
        'fastboot_thread_create_callsite': '0x41e1d22c',
        'thread_create': '0x41e1a0c0',
        'fastboot_tcb_allocation_bytes': '0x64',
        'fastboot_stack_allocation_bytes': '0x8000',
        'fastboot_priority': '0x10',
        'sparse_scratch_allocation_callsite': '0x41e1e1f2',
        'allocation_order': [
            'fastboot thread TCB',
            'fastboot thread 0x8000-byte stack',
            'later sparse parser scratch during flash command',
        ],
        'settled': (
            'The fastboot stack is allocated before the sparse scratch. This '
            'does not imply address order because first-fit can reuse an older '
            'lower-address free hole.'
        ),
        'resolved_by_exact_allocator_replay': {
            'verifier': 'verify_lidar_bootstrap_hole_sparse_placement.py',
            'sparse_return': '0x41e51000',
            'fastboot_stack': ['0x41e5f1ec', '0x41e671ec'],
            'ascending_fill_paints_fastboot_stack': True,
        },
        'superseded_inference': (
            'The former monotonic-layout conclusion that the stack preceded '
            'the scratch in address order was wrong and must not be reused.'
        ),
        'physical_control_consistency': (
            'The reset and WDT-disable FILL controls behaving alike is '
            'consistent with no selected word reaching a live saved PC.'
        ),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    print(f'FASTBOOT_STACK_ORDER_VERIFY_PASS report={REPORT}')


if __name__ == '__main__':
    main()
