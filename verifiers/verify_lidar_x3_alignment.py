#!/usr/bin/env python3
"""Host-only X3 alignment verification for the pinned LIDAR LK.

Run with:
  uv run --with unicorn --with capstone python verify_lidar_x3_alignment.py

The raw Unicorn cases demonstrate emulator behavior. The guarded cases implement
the ARMv7-A alignment rule at the pinned context-restore LDM; they are not a
claim that Unicorn or this harness executed physical hardware. No device, USB,
storage, or reset operation is performed.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
from unicorn import (
    Uc,
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_HOOK_MEM_INVALID,
    UC_HOOK_MEM_READ,
    UC_MODE_ARM,
    UC_MODE_THUMB,
    UC_PROT_ALL,
    UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parent
LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
OUT = ROOT / 'generated/lidar-x3-alignment-fidelity.json'
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
BASE = 0x41E00000
MAP_SIZE = 0x80000
SWITCH = 0x41E18EFC
RESTORE_LDM = 0x41E18F10
LOAD_BASE = 0x44000000
LOAD_SIZE = 0x2000000
OLD_SLOT = 0x44002000
OLD_FRAME = 0x44000100
ALIGNED_FRAME = 0x44FFF060
ODD_FRAME = 0x44FFF061
TARGET = 0x44FFF100
ARM_MANUAL_URL = 'https://www.cs.utexas.edu/~simon/378/resources/ARMv7-AR_TRM.pdf'
ARM_MANUAL_SHA256 = '3ce0a6f4af734bad6a4df913d60feb7893eb4f0c3362d20b3c3fcfb0efb1996e'
ARM_TABLE_A3_2 = (
    'ARM DDI 0406B, Table A3-2 (page A3-5): all forms of LDM, LDRD, PUSH, POP, '
    'RFE, SRS, all forms of STM, STRD, and SWP have Word alignment check; the '
    'result if the check fails is Alignment fault for both SCTLR.A == 0 and '
    'SCTLR.A == 1. LDR/STR word accesses permit unaligned access with A == 0 '
    'and produce Alignment fault with A == 1.'
)

blob = LK.read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA256


def p32(value: int) -> bytes:
    return struct.pack('<I', value & 0xFFFFFFFF)


def rd32(uc: Uc, address: int) -> int:
    return struct.unpack('<I', bytes(uc.mem_read(address, 4)))[0]


def static_evidence() -> dict[str, object]:
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    startup = list(md.disasm(blob[0x2C:0x40], BASE + 0x2C))
    expected_startup = [
        (0x41E0002C, '100f11ee', 'mrc', 'p15, #0, r0, c1, c0, #0'),
        (0x41E00030, '0b0ac0e3', 'bic', 'r0, r0, #0xb000'),
        (0x41E00034, '0500c0e3', 'bic', 'r0, r0, #5'),
        (0x41E00038, '020080e3', 'orr', 'r0, r0, #2'),
        (0x41E0003C, '100f01ee', 'mcr', 'p15, #0, r0, c1, c0, #0'),
    ]
    actual_startup = [
        (insn.address, insn.bytes.hex(), insn.mnemonic, insn.op_str)
        for insn in startup
    ]
    assert actual_startup == expected_startup, actual_startup
    restore = list(md.disasm(blob[RESTORE_LDM - BASE:RESTORE_LDM - BASE + 4], RESTORE_LDM))
    assert len(restore) == 1
    insn = restore[0]
    assert (insn.address, insn.bytes.hex(), insn.mnemonic) == (
        RESTORE_LDM, 'f07fd1e8', 'ldm'
    )
    assert 'r1' in insn.op_str and '^' in insn.op_str

    # SCTLR bit 0=M, bit 1=A, bit 2=C. The shipped sequence clears M/C and
    # sets A while preserving unrelated bits except the documented masks.
    transforms = []
    for initial in (0, 0xFFFFFFFF, 0x12345678, 0xA5A5A5A5):
        final = (initial & ~0xB000 & ~0x5) | 0x2
        transforms.append({
            'initial': hex(initial), 'final': hex(final),
            'M': final & 1, 'A': (final >> 1) & 1, 'C': (final >> 2) & 1,
        })
        assert final & 1 == 0
        assert (final >> 1) & 1 == 1
        assert (final >> 2) & 1 == 0
    return {
        'lk_sha256': LK_SHA256,
        'startup': [
            {'address': hex(a), 'bytes': b, 'mnemonic': m, 'operands': o}
            for a, b, m, o in actual_startup
        ],
        'sctlr_transform': 'final = (initial & ~0xb000 & ~0x5) | 0x2',
        'sctlr_examples': transforms,
        'startup_sets_alignment_check': True,
        'startup_clears_mmu_and_data_cache': True,
        'context_restore': {
            'function_entry': hex(SWITCH), 'ldm_address': hex(RESTORE_LDM),
            'bytes': insn.bytes.hex(), 'mnemonic': insn.mnemonic,
            'operands': insn.op_str,
        },
        'arm_reference': {
            'url': ARM_MANUAL_URL, 'pdf_sha256': ARM_MANUAL_SHA256,
            'table': 'A3-2', 'page': 'A3-5', 'rule': ARM_TABLE_A3_2,
        },
    }


def run_restore_case(
    name: str, frame: int, thumb_target: bool, guard: bool, sctlr_a: int
) -> dict[str, object]:
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(BASE, MAP_SIZE, UC_PROT_ALL)
    uc.mem_write(BASE, blob)
    uc.mem_map(LOAD_BASE, LOAD_SIZE, UC_PROT_ALL)
    uc.mem_write(OLD_SLOT, p32(OLD_FRAME))
    for index in range(11):
        uc.mem_write(OLD_FRAME + 4 * index, p32(0x11110000 + index))
        uc.mem_write(frame + 4 * index, p32(0x22220000 + index))
    branch = TARGET | (1 if thumb_target else 0)
    # Register list is r4-r11, ip, sp, lr: ip/lr are words 8 and 10.
    uc.mem_write(frame + 8 * 4, p32(branch))
    uc.mem_write(frame + 9 * 4, p32(0x44FFF800))
    uc.mem_write(frame + 10 * 4, p32(branch))
    uc.mem_write(TARGET, b'\x00\xbf' if thumb_target else b'\x00\x00\xa0\xe1')

    state: dict[str, object] = {
        'hit': False, 'fault': None, 'events': [], 'restore_seen': False,
        'invalid': [],
    }

    def code(machine: Uc, address: int, _size: int, _data: object) -> None:
        if address == RESTORE_LDM:
            state['restore_seen'] = True
            base = machine.reg_read(UC_ARM_REG_R1)
            state['events'].append({
                'event': 'restore', 'base': hex(base),
                'guard': guard, 'sctlr_a': sctlr_a,
            })
            # ARM Table A3-2 rejects an unaligned LDM for either A value.
            if guard and (base & 3):
                state['fault'] = {
                    'type': 'alignment_fault', 'instruction': 'LDM(user registers)',
                    'base': hex(base), 'sctlr_a': sctlr_a, 'pc': hex(address),
                    'target_instruction_executed': False,
                }
                machine.emu_stop()
                return
        if address == TARGET:
            state['hit'] = True
            state['events'].append({'event': 'target_arrival', 'pc': hex(address)})
            machine.emu_stop()

    def invalid(machine: Uc, access: int, address: int, size: int, value: int, _data: object) -> bool:
        state['invalid'].append({
            'access': int(access), 'address': hex(address),
            'size': int(size), 'value': hex(value),
            'pc': hex(machine.reg_read(UC_ARM_REG_PC)),
        })
        return False

    uc.hook_add(UC_HOOK_CODE, code)
    uc.hook_add(UC_HOOK_MEM_INVALID, invalid)
    uc.reg_write(UC_ARM_REG_CPSR, 0x13)  # SVC, ARM state
    uc.reg_write(UC_ARM_REG_SP, 0x44019000)
    uc.reg_write(UC_ARM_REG_R0, OLD_SLOT)
    uc.reg_write(UC_ARM_REG_R1, frame)
    error = None
    try:
        uc.emu_start(SWITCH, 0, count=1000)
    except UcError as exc:
        error = f'{type(exc).__name__}: {exc}'
    return {
        'name': name, 'frame': hex(frame), 'target': hex(branch),
        'thumb_target': thumb_target, 'guard': guard, 'sctlr_a': sctlr_a,
        'hit': state['hit'], 'fault': state['fault'],
        'restore_seen': state['restore_seen'], 'events': state['events'],
        'invalid': state['invalid'], 'error': error,
        'final_pc': hex(uc.reg_read(UC_ARM_REG_PC)),
        'final_lr': hex(uc.reg_read(UC_ARM_REG_LR)),
        'final_sp': hex(uc.reg_read(UC_ARM_REG_SP)),
        'observation': 'target arrival only; no target instruction-effect claim',
    }


def unaligned_ldr_positive_control() -> dict[str, object]:
    """Prove the read hook sees an odd word address; do not model hardware here."""
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x1000, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x2000, 0x1000, UC_PROT_ALL)
    uc.mem_write(0x1000, b'\x08\x68\x70\x47')  # ldr r0,[r1]; bx lr
    uc.mem_write(0x2000, p32(0x12345678))
    events = []

    def read_hook(machine: Uc, access: int, address: int, size: int, value: int, _data: object) -> None:
        events.append({
            'access': int(access), 'address': hex(address), 'size': int(size),
            'value': hex(value), 'pc': hex(machine.reg_read(UC_ARM_REG_PC)),
        })

    uc.hook_add(UC_HOOK_MEM_READ, read_hook)
    uc.reg_write(UC_ARM_REG_R1, 0x2001)
    uc.reg_write(UC_ARM_REG_LR, 0x1005)
    error = None
    try:
        uc.emu_start(0x1001, 0x1100, count=10)
    except UcError as exc:
        error = f'{type(exc).__name__}: {exc}'
    odd_word_events = [event for event in events if event['size'] == 4 and int(event['address'], 16) & 3]
    assert odd_word_events, events
    return {
        'purpose': 'positive control for the alignment audit hook',
        'events': events, 'odd_word_events': odd_word_events,
        'raw_unicorn_r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'error': error,
        'boundary': 'raw Unicorn result is recorded, not used as ARMv7 hardware semantics',
    }


def main() -> None:
    static = static_evidence()
    cases = [
        run_restore_case('aligned_arm_raw', ALIGNED_FRAME, False, False, 1),
        run_restore_case('aligned_arm_guarded', ALIGNED_FRAME, False, True, 1),
        run_restore_case('aligned_thumb_raw', ALIGNED_FRAME, True, False, 1),
        run_restore_case('aligned_thumb_guarded', ALIGNED_FRAME, True, True, 1),
        run_restore_case('odd_raw_a1', ODD_FRAME, True, False, 1),
        run_restore_case('odd_guarded_a1', ODD_FRAME, True, True, 1),
        run_restore_case('odd_guarded_a0', ODD_FRAME, True, True, 0),
    ]
    by_name = {case['name']: case for case in cases}
    control = unaligned_ldr_positive_control()
    checks = {
        'aligned_arm_raw_transfers': by_name['aligned_arm_raw']['hit'] is True,
        'aligned_arm_guarded_transfers': by_name['aligned_arm_guarded']['hit'] is True,
        'aligned_thumb_raw_transfers': by_name['aligned_thumb_raw']['hit'] is True,
        'aligned_thumb_guarded_transfers': by_name['aligned_thumb_guarded']['hit'] is True,
        'raw_unicorn_accepts_odd_ldm': by_name['odd_raw_a1']['hit'] is True,
        'guarded_a1_rejects_odd_ldm': (
            by_name['odd_guarded_a1']['hit'] is False
            and (by_name['odd_guarded_a1']['fault'] or {}).get('type') == 'alignment_fault'
        ),
        'guarded_a0_rejects_odd_ldm': (
            by_name['odd_guarded_a0']['hit'] is False
            and (by_name['odd_guarded_a0']['fault'] or {}).get('type') == 'alignment_fault'
        ),
        'no_guarded_target_instruction_executed': all(
            not case['hit'] for case in cases if case['guard'] and int(case['frame'], 16) & 3
        ),
        'no_unexpected_errors': all(case['error'] is None for case in cases),
        'positive_control_detects_odd_word_read': bool(control['odd_word_events']),
    }
    verdict = (
        'X3_RESOLVED_ARCHITECTURE_REJECTS_ODD_BASE_LDM__RAW_UNICORN_DIVERGES'
        if all(checks.values()) else 'X3_ALIGNMENT_VERIFICATION_FAILED'
    )
    report = {
        'verifier': 'verify_lidar_x3_alignment.py',
        'classification': 'host-only ARMv7-A alignment model and Unicorn differential; not physical validation',
        'host_only': True,
        'device_operation': 'none',
        'physical_execution_proved': False,
        'physical_alignment_fault_observed': False,
        'control_transfer_proved': 'host-emulation-only for aligned controls; odd-base hardware transfer rejected by architecture model',
        'static_evidence': static,
        'cases': cases,
        'positive_control': control,
        'checks': checks,
        'verdict': verdict,
        'x3_conclusion': (
            'The old odd-base forged-LDM construction is not a valid ARMv7-A hardware construction. '
            'Raw Unicorn accepts it, so the earlier host PASS is an emulator-fidelity false positive. '
            'The pinned LK startup also sets SCTLR.A=1. No physical exception or reboot was observed.'
        ),
        'x1_boundary': (
            'This closes only the X3 odd-base LDM question. It does not prove or disprove physical '
            'reachability of the separate aligned sparse-epilogue mechanism; runtime fixture and '
            'live command/heap state remain unvalidated.'
        ),
        'guard_scope': (
            'The guard is installed at the pinned context-restore LDM only. It is an explicit '
            'architecture model, not a complete SCTLR/MMU/exception implementation.'
        ),
    }
    OUT.write_text(json.dumps(report, indent=2) + '\n')
    print('CHECKS=' + json.dumps(checks, sort_keys=True))
    for case in cases:
        print('CASE', case['name'], 'hit=', case['hit'], 'fault=', case['fault'], 'error=', case['error'])
    print('VERDICT=' + verdict)
    print('REPORT=' + str(OUT))


if __name__ == '__main__':
    main()
