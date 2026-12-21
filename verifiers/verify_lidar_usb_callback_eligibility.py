#!/usr/bin/env python3
"""Prove stock LIDAR USB IRQ callbacks stay below sparse FILL paint."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

ROOT = Path(__file__).resolve().parent
LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
GEOMETRY = ROOT / 'generated/lidar-bootstrap-hole-sparse-placement.json'
REPORT = ROOT / 'generated/lidar-usb-callback-eligibility.json'
BASE = 0x41E00000
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'


def u32(blob: bytes, address: int) -> int:
    return struct.unpack_from('<I', blob, address - BASE)[0]


def pic_target(blob: bytes, literal: int, add: int) -> int:
    return (u32(blob, literal) + add + 4) & 0xFFFFFFFF


def insns(blob: bytes, start: int, end: int):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    return list(md.disasm(blob[start - BASE:end - BASE], start))


def calls(blob: bytes, start: int, end: int, target: int) -> list[int]:
    result = []
    for insn in insns(blob, start, end):
        if insn.mnemonic not in {'bl', 'blx'} or not insn.operands:
            continue
        op = insn.operands[0]
        if op.type == ARM_OP_IMM and (op.imm & ~1) == target:
            result.append(insn.address)
    return result


def allocation(report: dict, label: str) -> int:
    for group in (report['initial_allocations'], report['fastboot_setup_allocations']):
        for item in group:
            if item['label'] == label:
                return int(item['return'], 16)
    raise AssertionError(f'missing allocation {label}')


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256
    geometry = json.loads(GEOMETRY.read_text())
    paint_start = int(geometry['placement']['sparse_return'], 16)

    # Four fixed 0x24-byte endpoint records live in BSS. The endpoint allocator
    # returns these records; it does not heap-allocate them.
    endpoint_table_slot = pic_target(blob, 0x41E12930, 0x41E12898)
    endpoint_base = u32(blob, endpoint_table_slot)
    endpoint_end = endpoint_base + 4 * 0x24
    assert endpoint_table_slot == 0x41E33960
    assert endpoint_base == 0x41E3CC40
    assert endpoint_end == 0x41E3CCD0 < paint_start

    # Only fastboot RX/TX submit transfers. Both use the same retained 0x10
    # request allocated at 0x41e1d218, and both install the same callback.
    assert calls(blob, 0x41E1CC0C, 0x41E1CD20, 0x41E13030) == [
        0x41E1CC5A,
        0x41E1CCDC,
    ]
    assert calls(blob, 0x41E1D018, 0x41E1D274, 0x41E12F76) == [0x41E1D218]
    request_global = pic_target(blob, 0x41E1D338, 0x41E1D20E)
    request_global_rx = pic_target(blob, 0x41E1CCA0, 0x41E1CC30)
    request_global_tx = pic_target(blob, 0x41E1CD0C, 0x41E1CCC6)
    assert request_global == request_global_rx == request_global_tx == 0x41E3B350
    request = allocation(geometry, 'fastboot_usb_request')
    callback_field = request + 8
    rx_callback = pic_target(blob, 0x41E1CCAC, 0x41E1CC36)
    tx_callback = pic_target(blob, 0x41E1CD10, 0x41E1CCD2)
    assert request == 0x41E50F68
    assert callback_field == 0x41E50F70 < paint_start
    assert rx_callback == tx_callback == 0x41E1CB35

    # Completion takes endpoint+8 as the request, clears it, then tail-calls
    # request+8. All four completion calls come from the USB IRQ state machine.
    complete_callers = calls(blob, 0x41E129A0, 0x41E12E90, 0x41E12414)
    assert complete_callers == [0x41E12A40, 0x41E12D80, 0x41E12DA2, 0x41E12E50]
    complete = {insn.address: (insn.mnemonic, insn.op_str) for insn in insns(blob, 0x41E12414, 0x41E1245C)}
    assert complete[0x41E12416] == ('ldr', 'r5, [r0, #8]')
    assert complete[0x41E1241E] == ('str', 'r2, [r0, #8]')
    assert complete[0x41E1244E] == ('ldr', 'r3, [r5, #8]')
    assert complete[0x41E1245A] == ('bx', 'r3')

    # The two other indirect USB-IRQ calls use a static gadget callback object.
    # fastboot_init passes 0x41e33728 to usb_start, which retains it at 0x41e3a340.
    assert calls(blob, 0x41E1D018, 0x41E1D274, 0x41E130D8) == [0x41E1D224]
    gadget_object = pic_target(blob, 0x41E1D33C, 0x41E1D222)
    gadget_global_set = pic_target(blob, 0x41E130F4, 0x41E130DC)
    gadget_global_irq_a = pic_target(blob, 0x41E12C9C, 0x41E12A16)
    gadget_global_irq_b = pic_target(blob, 0x41E12CCC, 0x41E12BEA)
    gadget_callback = u32(blob, gadget_object)
    assert gadget_object == 0x41E33728 < paint_start
    assert gadget_global_set == gadget_global_irq_a == gadget_global_irq_b == 0x41E3A340
    assert gadget_callback == 0x41E1CB51

    report = {
        'evidence_class': 'SHIPPED_LK_BYTES_PLUS_CORRECTED_EXACT_ALLOCATOR_MODEL',
        'lk_sha256': LK_SHA256,
        'paint_start': hex(paint_start),
        'endpoint_records': {
            'pointer_slot': hex(endpoint_table_slot),
            'range': [hex(endpoint_base), hex(endpoint_end)],
            'record_size': '0x24',
            'count': 4,
            'painted': endpoint_end > paint_start,
        },
        'fastboot_request': {
            'allocation_call': '0x41e1d218',
            'pointer_slot': hex(request_global),
            'object': hex(request),
            'callback_field': hex(callback_field),
            'callback': hex(rx_callback),
            'submit_calls': ['0x41e1cc5a', '0x41e1ccdc'],
            'painted': callback_field >= paint_start,
        },
        'completion': {
            'entry': '0x41e12414',
            'irq_callers': [hex(site) for site in complete_callers],
            'request_load': 'endpoint+0x08',
            'callback_load': 'request+0x08',
            'tail_call': '0x41e1245a: bx r3',
        },
        'gadget_callback': {
            'pointer_slot': hex(gadget_global_set),
            'object': hex(gadget_object),
            'callback_field': hex(gadget_object),
            'callback': hex(gadget_callback),
            'irq_calls': ['0x41e12a24: blx r4', '0x41e12bf2: blx r2'],
            'painted': gadget_object >= paint_start,
        },
        'geometry_correction': {
            'omitted_allocation': 'fastboot_usb_request',
            'request': hex(request),
            'corrected_fastboot_tcb': geometry['placement']['fastboot_tcb'],
            'corrected_sparse_block': geometry['placement']['sparse_block_range'],
            'paint_start_unchanged': hex(paint_start),
        },
        'verdict': {
            'live_painted_usb_callback_field_during_flash': False,
            'reason': (
                'USB endpoint records and the static gadget callback object are in BSS/data below '
                'the heap. The sole fastboot RX/TX request callback field is 0x90 bytes below '
                'the unchanged 0x41e51000 paint start.'
            ),
            'physical_probe_justified': False,
        },
    }
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(f'LIDAR_USB_CALLBACK_ELIGIBILITY_VERIFY_PASS report={REPORT}')


if __name__ == '__main__':
    main()
