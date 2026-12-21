#!/usr/bin/env python3
"""Host-only differential test of the pinned LK's real USB queue helper.

The queue at 0x41e1ccb4 executes from the pinned image. Only its low-level
transport write and event-wait callees are modeled; no device is accessed.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_MODE_THUMB,
    UC_PROT_ALL, UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
    UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP,
)

LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
BASE = 0x41E00000
MAP_SIZE = 0x100000
QUEUE = 0x41E1CCB4
USB_WRITE = 0x41E13030
EVENT_WAIT = 0x41E19E44
RESPONSE_STATE = 0x41E3B354
REQUEST_PTR = 0x41E3B350
WRITE_CONTEXT_PTR = 0x41E3B34C
STATUS_PTR = 0x41E47048
EVENT = 0x41E3C380
REQUEST = 0x41E40000
BUFFER = 0x44FFF000
STACK = 0x45000000
RETURN = STACK + 0x100
OUT = Path(__file__).resolve().parent / 'generated/real-usb-queue.json'

blob = LK.read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA256


def p32(value: int) -> bytes:
    return struct.pack('<I', value & 0xFFFFFFFF)


def rd32(uc: Uc, address: int) -> int:
    return struct.unpack('<I', bytes(uc.mem_read(address, 4)))[0]


def static_evidence() -> dict[str, object]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    instructions = {
        i.address: (i.bytes.hex(), i.mnemonic, i.op_str)
        for i in md.disasm(blob[QUEUE - BASE:0x41E1CD08 - BASE], QUEUE)
    }
    expected = {
        0x41E1CCC8: ('2b68', 'ldr', 'r3, [r5]'),
        0x41E1CCDC: ('f6f7a8f9', 'bl', '#0x41e13030'),
        0x41E1CCE8: ('fdf7acf8', 'bl', '#0x41e19e44'),
        0x41E1CCFC: ('38bd', 'pop', '{r3, r4, r5, pc}'),
    }
    for address, wanted in expected.items():
        assert instructions.get(address) == wanted, (hex(address), instructions.get(address))
    assert rd32_from_blob(0x41E339D4) == RESPONSE_STATE
    assert rd32_from_blob(0x41E33B1C) == STATUS_PTR
    return {
        'queue_entry': hex(QUEUE),
        'queue_instructions': {hex(k): v for k, v in instructions.items()},
        'response_state_got': hex(0x41E339D4),
        'status_got': hex(0x41E33B1C),
        'transport_stubs': [hex(USB_WRITE), hex(EVENT_WAIT)],
        'boundary': 'The queue and its error/return paths are real pinned instructions; only USB write completion and event waiting are synthetic.',
    }


def rd32_from_blob(address: int) -> int:
    offset = address - BASE
    return struct.unpack('<I', blob[offset:offset + 4])[0]


def run_case(name: str, *, response_state: int = 1, write_result: int = 0,
             write_length: int | None = None, event_status: int = 0,
             request_length: int = 4) -> dict[str, object]:
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(BASE, MAP_SIZE, UC_PROT_ALL)
    uc.mem_write(BASE, blob)
    uc.mem_map(BUFFER, 0x1000, UC_PROT_ALL)
    uc.mem_map(STACK, 0x10000, UC_PROT_ALL)
    uc.mem_write(BUFFER, b'OKAY\0' + bytes(59))
    uc.mem_write(RESPONSE_STATE, p32(response_state))
    uc.mem_write(REQUEST_PTR, p32(REQUEST))
    uc.mem_write(WRITE_CONTEXT_PTR, p32(0))
    uc.mem_write(STATUS_PTR, p32(0))
    uc.reg_write(UC_ARM_REG_CPSR, 0x33)
    uc.reg_write(UC_ARM_REG_SP, STACK + 0x8000)
    uc.reg_write(UC_ARM_REG_LR, RETURN | 1)
    uc.reg_write(UC_ARM_REG_R0, BUFFER)
    uc.reg_write(UC_ARM_REG_R1, request_length)

    state: dict[str, object] = {
        'name': name, 'trace': [], 'writes': [], 'waits': [], 'invalid': [],
        'returned': False, 'hook_pc_writes': [],
    }

    def code(machine: Uc, address: int, _size: int, _data: object) -> None:
        a = address & ~1
        if len(state['trace']) < 128:  # type: ignore[index]
            state['trace'].append(hex(a))  # type: ignore[index]
        if a == RETURN:
            state['returned'] = True
            machine.emu_stop()
            return
        if a == USB_WRITE:
            request = machine.reg_read(UC_ARM_REG_R1)
            state['writes'].append({  # type: ignore[index]
                'context': hex(machine.reg_read(UC_ARM_REG_R0)),
                'request': hex(request),
                'buffer': hex(rd32(machine, request)),
                'length': rd32(machine, request + 4),
                'callback': hex(rd32(machine, request + 8)),
            })
            if write_result == 0:
                machine.mem_write(request + 4, p32(request_length if write_length is None else write_length))
            machine.reg_write(UC_ARM_REG_R0, write_result & 0xFFFFFFFF)
            machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))
            state['hook_pc_writes'].append({'hook': 'usb_write', 'to': hex(machine.reg_read(UC_ARM_REG_LR))})  # type: ignore[index]
            return
        if a == EVENT_WAIT:
            state['waits'].append({'event': hex(machine.reg_read(UC_ARM_REG_R0))})  # type: ignore[index]
            machine.mem_write(STATUS_PTR, p32(event_status))
            machine.reg_write(UC_ARM_REG_R0, 0)
            machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))
            state['hook_pc_writes'].append({'hook': 'event_wait', 'to': hex(machine.reg_read(UC_ARM_REG_LR))})  # type: ignore[index]

    def invalid(machine: Uc, access: int, address: int, size: int, value: int, _data: object) -> bool:
        state['invalid'].append({  # type: ignore[index]
            'access': int(access), 'address': hex(address), 'size': size,
            'value': hex(value), 'pc': hex(machine.reg_read(UC_ARM_REG_PC)),
        })
        return False

    uc.hook_add(UC_HOOK_CODE, code)
    uc.hook_add(UC_HOOK_MEM_INVALID, invalid)
    error = None
    try:
        uc.emu_start(QUEUE | 1, 0, count=1000)
    except UcError as exc:
        error = f'{type(exc).__name__}: {exc}'
    state.update({
        'error': error,
        'returned': bool(state['returned']),
        'return_value': hex(uc.reg_read(UC_ARM_REG_R0)),
        'final_pc': hex(uc.reg_read(UC_ARM_REG_PC)),
        'response_state_after': hex(rd32(uc, RESPONSE_STATE)),
        'request_after': [hex(rd32(uc, REQUEST + 4 * i)) for i in range(3)],
        'status_after': hex(rd32(uc, STATUS_PTR)),
    })
    return state


def main() -> None:
    cases = [
        run_case('success_full_write'),
        run_case('success_short_write', write_length=2),
        run_case('write_error', write_result=-1),
        run_case('event_error', event_status=-1),
        run_case('busy_response_state', response_state=3),
    ]
    by_name = {case['name']: case for case in cases}
    success = by_name['success_full_write']
    short = by_name['success_short_write']
    write_error = by_name['write_error']
    event_error = by_name['event_error']
    busy = by_name['busy_response_state']
    checks = {
        'real_queue_success_returns_length': success['returned'] and success['return_value'] == '0x4',
        'real_queue_short_write_returns_short_length': short['returned'] and short['return_value'] == '0x2',
        'request_buffer_length_and_callback_built_by_real_code': success['writes'][0]['buffer'] == hex(BUFFER)
            and success['writes'][0]['length'] == 4
            and success['writes'][0]['callback'] == '0x41e1cb35',
        'real_queue_waits_on_pinned_event': success['waits'] == [{'event': hex(EVENT)}],
        'write_error_returns_error_and_marks_response_state': write_error['return_value'] == '0xffffffff'
            and write_error['response_state_after'] == '0x3' and not write_error['waits'],
        'event_error_returns_error_and_marks_response_state': event_error['return_value'] == '0xffffffff'
            and event_error['response_state_after'] == '0x3',
        'busy_state_rejects_before_transport': busy['return_value'] == '0xffffffff'
            and not busy['writes'] and not busy['waits'],
        'no_invalid_memory_or_emulation_errors': all(not case['invalid'] and case['error'] is None for case in cases),
        'all_cases_return_through_real_epilogue': all(case['returned'] for case in cases),
    }
    report = {
        'verifier': 'verify_lidar_real_usb_queue.py',
        'classification': 'host-only Unicorn differential of real pinned USB queue with synthetic transport completion; not hardware validation',
        'host_only': True,
        'device_operation': 'none',
        'physical_execution_proved': False,
        'control_transfer_proved': 'host-emulation-only',
        'lk_sha256': LK_SHA256,
        'static_evidence': static_evidence(),
        'fixture': {
            'request': hex(REQUEST), 'response_state': hex(RESPONSE_STATE),
            'request_pointer': hex(REQUEST_PTR), 'status': hex(STATUS_PTR),
            'event': hex(EVENT), 'write_context': hex(WRITE_CONTEXT_PTR),
            'note': 'BSS pointers and completion status are explicit synthetic fixture state; no exact-unit runtime snapshot is claimed.',
        },
        'cases': cases,
        'checks': checks,
        'verdict': 'REAL_USB_QUEUE_PASS__TRANSPORT_STILL_SYNTHETIC' if all(checks.values()) else 'REAL_USB_QUEUE_FAIL',
        'boundary': 'This removes the PC=LR stub at the queue entry, but does not model the USB controller, PHY, DMA, interrupts, enumeration, or physical completion timing.',
    }
    OUT.write_text(json.dumps(report, indent=2) + '\n')
    print('CHECKS=' + json.dumps(checks, sort_keys=True))
    for case in cases:
        print('CASE', case['name'], 'return', case['return_value'], 'state', case['response_state_after'],
              'writes', len(case['writes']), 'waits', len(case['waits']), 'error', case['error'])
    print('VERDICT=' + report['verdict'])
    print('REPORT=' + str(OUT))


if __name__ == '__main__':
    main()
