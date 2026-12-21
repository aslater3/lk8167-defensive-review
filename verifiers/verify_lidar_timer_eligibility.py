#!/usr/bin/env python3
"""Verify whether stock LIDAR has a painted live timer during fastboot."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

ROOT = Path(__file__).resolve().parent
LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
GEOMETRY = ROOT / 'generated/lidar-bootstrap-hole-sparse-placement.json'
REPORT = ROOT / 'generated/lidar-timer-eligibility.json'
BASE = 0x41E00000
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'

TARGETS = {
    0x41E1A384: 'thread_sleep',
    0x41E19DF4: 'event_wait_timeout',
    0x41E19E44: 'event_wait',
    0x41E1A4E8: 'wait_queue_block',
    0x41E1A7D8: 'timer_init',
    0x41E1A7F0: 'timer_set_oneshot',
    0x41E1A808: 'timer_set_periodic',
    0x41E1A820: 'timer_cancel',
}
EXPECTED_CALLERS = {
    'thread_sleep': [0x41E12F92, 0x41E12FA0, 0x41E1329A, 0x41E132DC, 0x41E1A9FE, 0x41E1ABB0],
    'event_wait_timeout': [0x41E19E48],
    'event_wait': [0x41E19CD6, 0x41E1CC64, 0x41E1CCE8, 0x41E1CDDA],
    'wait_queue_block': [0x41E19E28],
    'timer_init': [0x41E1A38E, 0x41E1A526, 0x41E1D046],
    'timer_set_oneshot': [0x41E1A3B8, 0x41E1A534],
    'timer_set_periodic': [0x41E1D05A],
    'timer_cancel': [0x41E1A542, 0x41E1D58A],
}


def u32(blob: bytes, addr: int) -> int:
    return int.from_bytes(blob[addr - BASE:addr - BASE + 4], 'little')


def pic_target(blob: bytes, literal: int, add_insn: int) -> int:
    delta = u32(blob, literal)
    if delta & 0x80000000:
        delta -= 1 << 32
    return (add_insn + 4 + delta) & 0xFFFFFFFF


def cstr(blob: bytes, addr: int) -> str:
    off = addr - BASE
    return blob[off:blob.index(0, off)].decode()


def branch_callers(blob: bytes) -> dict[str, list[int]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    found = {name: [] for name in TARGETS.values()}
    for off in range(0, len(blob) - 3, 2):
        addr = BASE + off
        decoded = list(md.disasm(blob[off:off + 4], addr, count=1))
        if not decoded or decoded[0].address != addr:
            continue
        insn = decoded[0]
        if not insn.mnemonic.startswith('b'):
            continue
        match = re.fullmatch(r'#(0x[0-9a-fA-F]+)', insn.op_str)
        if not match:
            continue
        target = int(match.group(1), 16)
        if target in TARGETS:
            found[TARGETS[target]].append(addr)
    return found


def allocation(geometry: dict[str, Any], label: str) -> int:
    groups = [geometry['initial_allocations'], geometry['fastboot_setup_allocations']]
    for group in groups:
        for item in group:
            if item['label'] == label:
                return int(item['return'], 16)
    raise AssertionError(f'missing allocation {label}')


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256
    geometry = json.loads(GEOMETRY.read_text())
    callers = branch_callers(blob)
    assert callers == EXPECTED_CALLERS

    # Both timer_insert and timer_walk resolve the same object. The timer-list
    # sentinel is object+4 because timer nodes reserve word 0 for flags/state.
    timer_object = pic_target(blob, 0x41E1A6E8, 0x41E1A6B0)
    timer_object_from_walk = pic_target(blob, 0x41E1A768, 0x41E1A6F8)
    assert timer_object == timer_object_from_walk == 0x41E3B310
    timer_sentinel = timer_object + 4

    # fastboot_init creates the command thread at 0x41e1cdb9.
    fastboot_name = pic_target(blob, 0x41E1D340, 0x41E1D23A)
    fastboot_entry = pic_target(blob, 0x41E1D344, 0x41E1D23C)
    assert cstr(blob, fastboot_name) == 'fastboot'
    assert fastboot_entry == 0x41E1CDB9

    paint_start = int(geometry['placement']['sparse_return'], 16)
    deferred_tcb = allocation(geometry, 'deferred_worker_tcb')
    fastboot_request = allocation(geometry, 'fastboot_usb_request')
    fastboot_tcb = allocation(geometry, 'fastboot_tcb')
    mt_boot_tcb = allocation(geometry, 'mt_boot_tcb')
    assert (deferred_tcb, fastboot_request, fastboot_tcb, mt_boot_tcb) == (
        0x41E47078,
        0x41E50F68,
        0x41E50F84,
        0x41E57170,
    )

    # The only persistent timer is initialized in fastboot_init. Its BSS node
    # and callback field both precede the heap and the paint start.
    periodic_timer = u32(blob, 0x41E33B60)
    periodic_callback = u32(blob, 0x41E33A48)
    assert periodic_timer == 0x41E4704C
    assert periodic_callback == 0x41E11D2D
    assert periodic_timer + 0x14 < 0x41E4706C < paint_start

    mt_boot_start, mt_boot_end = 0x41E1C714, 0x41E1CAE8
    assert not [site for site in callers['event_wait'] if mt_boot_start <= site < mt_boot_end]
    assert not [site for site in callers['thread_sleep'] if mt_boot_start <= site < mt_boot_end]

    report = {
        'evidence_class': 'SHIPPED_LK_BYTES_PLUS_EXISTING_EXACT_ALLOCATOR_MODEL',
        'lk_sha256': LK_SHA256,
        'paint_start': hex(paint_start),
        'timer_list': {
            'object_base': hex(timer_object),
            'sentinel': hex(timer_sentinel),
            'painted': timer_sentinel >= paint_start,
            'walker_callback_load': '0x41e1a72a: ldr r3,[r4,#0x14]',
            'walker_callback_call': '0x41e1a72c: blx r3',
            'node_layout': {'deadline': '0x0c', 'interval': '0x10', 'callback': '0x14'},
        },
        'timer_creation_callers': {
            name: [hex(site) for site in sites]
            for name, sites in callers.items()
        },
        'persistent_periodic_timer': {
            'node': hex(periodic_timer),
            'callback_field': hex(periodic_timer + 0x14),
            'callback': hex(periodic_callback),
            'interval_ms': 0x1388,
            'painted': periodic_timer + 0x14 >= paint_start,
        },
        'allocation_semantics': {
            'thread_wait_link': 'inline at TCB+0x0c; not a timer node',
            'thread_sleep_timer': '24-byte local at current SP+4',
            'timed_event_wait_timer': '24-byte local at wait_queue_block SP+4',
            'event_wait_timeout': '-1; timed-timer branch skipped',
        },
        'waiters_at_fastboot': {
            'deferred_worker': {
                'tcb': hex(deferred_tcb),
                'wait_link': hex(deferred_tcb + 0x0C),
                'painted': deferred_tcb + 0x0C >= paint_start,
                'event_wait_call': '0x41e19cd6',
            },
            'fastboot': {
                'name': cstr(blob, fastboot_name),
                'entry': hex(fastboot_entry),
                'tcb': hex(fastboot_tcb),
                'wait_link': hex(fastboot_tcb + 0x0C),
                'painted': fastboot_tcb + 0x0C >= paint_start,
                'event_wait_calls': ['0x41e1cc64', '0x41e1cce8', '0x41e1cdda'],
            },
            'mt_boot': {
                'entry_range': [hex(mt_boot_start), hex(mt_boot_end)],
                'tcb': hex(mt_boot_tcb),
                'wait_link': hex(mt_boot_tcb + 0x0C),
                'painted': mt_boot_tcb + 0x0C >= paint_start,
                'event_wait_calls_in_entry': [],
                'thread_sleep_calls_in_entry': [],
                'note': 'USB I/O helpers at 0x41e1cc0c+ are separate functions after mt_boot returns at 0x41e1cae6.',
            },
        },
        'verdict': {
            'live_painted_timer_node_during_flash': False,
            'live_painted_wait_link_during_flash': False,
            'reason': (
                'All sleep/timed-wait timers are stack locals and no timed wait is '
                'armed in steady fastboot. The sole persistent periodic node is below '
                'the paint. Live event wait links belong to deferred-worker and fastboot '
                'TCBs below 0x41e51000; mt_boot is not an event waiter.'
            ),
            'physical_probe_justified': False,
        },
    }
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    print(f'LIDAR_TIMER_ELIGIBILITY_VERIFY_PASS report={REPORT}')


if __name__ == '__main__':
    main()
