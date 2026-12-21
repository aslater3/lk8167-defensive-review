#!/usr/bin/env python3
"""Host-only dynamic verification of the pinned LIDAR LK abort paths.

Run with:
  uv run --with unicorn --with capstone python verify_lidar_abort_paths.py

Exception entry state and leaf services are synthetic; no device is accessed.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_MODE_ARM,
    UC_PROT_ALL, UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
    UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
    UC_ARM_REG_SPSR,
)

LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
BASE = 0x41E00000
MAP_SIZE = 0x100000
ABT_STACK = 0x45000000
ABT_SP = ABT_STACK + 0x8000
COUNTER_PTR = 0x41E339B0
COUNTER = 0x41E40000
REPORTER = 0x41E19474
PRINT = 0x41E1E7D8
DUMP = 0x41E1E888
MODE_DUMP = 0x41E18F20
TERMINAL = 0x41E1E7A4
HALT_ENTRY = 0x41E1003C
HALT_LOOP = 0x41E10042
IRQ_DISABLE = 0x41E191C4
DFSR_READ = 0x41E194E8
DFAR_READ = 0x41E194EC
FAULT_PC = 0x41E18F10

blob = LK.read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA256


def p32(value: int) -> bytes:
    return struct.pack('<I', value & 0xFFFFFFFF)


def rd32(uc: Uc, address: int) -> int:
    return struct.unpack('<I', bytes(uc.mem_read(address, 4)))[0]


def blob_u32(address: int) -> int:
    return struct.unpack_from('<I', blob, address - BASE)[0]


def cstring_memory(uc: Uc, address: int, limit: int = 256) -> str:
    data = bytes(uc.mem_read(address, limit))
    return data.split(b'\0', 1)[0].decode('ascii', 'replace')


def cstring_blob(address: int) -> str:
    data = blob[address - BASE:address - BASE + 256]
    return data.split(b'\0', 1)[0].decode('ascii', 'replace')


def static_evidence() -> dict[str, object]:
    arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    vectors = {
        insn.address: (insn.bytes.hex(), insn.mnemonic, insn.op_str)
        for insn in arm.disasm(blob[0:0x20], BASE)
    }
    assert vectors[0x41E0000C] == ('af6400ea', 'b', '#0x41e192d0')
    assert vectors[0x41E00010] == ('b56400ea', 'b', '#0x41e192ec')

    paths = {}
    for name, vector, entry, veneer, stub, expected_string in [
        ('prefetch_abort', 0x41E0000C, 0x41E192D0, 0x41E22078, 0x41E196B4, 'prefetch abort, halting\n'),
        ('data_abort', 0x41E00010, 0x41E192EC, 0x41E22070, 0x41E196A0, 'data abort, halting\n'),
    ]:
        entry_insns = {
            insn.address: (insn.bytes.hex(), insn.mnemonic, insn.op_str)
            for insn in arm.disasm(blob[entry - BASE:entry - BASE + 0x1C], entry)
        }
        assert entry_insns[entry + 0x14][1:] == ('b', f'#{veneer:#x}')
        veneer_insns = list(arm.disasm(blob[veneer - BASE:veneer - BASE + 4], veneer))
        assert len(veneer_insns) == 1
        assert (veneer_insns[0].mnemonic, veneer_insns[0].op_str) == ('ldr', 'pc, [pc, #-4]')
        literal = blob_u32(veneer + 4)
        assert literal == (stub | 1)
        stub_insns = list(thumb.disasm(blob[stub - BASE:stub - BASE + 0x14], stub))
        add = next(insn for insn in stub_insns if insn.mnemonic == 'add' and insn.op_str == 'r2, pc')
        string_delta = blob_u32(stub + 0x10)
        string_address = (string_delta + add.address + 4) & 0xFFFFFFFF
        assert cstring_blob(string_address) == expected_string
        reporter_call = next(insn for insn in stub_insns if insn.mnemonic == 'bl')
        assert reporter_call.op_str == f'#{REPORTER:#x}'
        paths[name] = {
            'vector': hex(vector), 'arm_entry': hex(entry),
            'entry_instructions': {hex(k): v for k, v in entry_insns.items()},
            'veneer': hex(veneer), 'veneer_literal': hex(literal),
            'thumb_stub': hex(stub), 'string_address': hex(string_address),
            'string': expected_string, 'reporter': hex(REPORTER),
        }

    reporter = list(thumb.disasm(blob[REPORTER - BASE:0x41E19638 - BASE], REPORTER))
    terminal_call = next(insn for insn in reporter if insn.address == 0x41E19634)
    assert (terminal_call.mnemonic, terminal_call.op_str) == ('bl', f'#{TERMINAL:#x}')
    halt = list(thumb.disasm(blob[HALT_ENTRY - BASE:HALT_ENTRY - BASE + 8], HALT_ENTRY))
    assert (halt[1].address, halt[1].mnemonic, halt[1].op_str) == (
        0x41E1003E, 'blx', f'#{IRQ_DISABLE:#x}'
    )
    assert (halt[2].address, halt[2].mnemonic, halt[2].op_str) == (
        HALT_LOOP, 'b', f'#{HALT_LOOP:#x}'
    )
    return {
        'lk_sha256': LK_SHA256,
        'vectors': {hex(k): v for k, v in vectors.items()},
        'paths': paths,
        'reporter_terminal_call': '0x41e19634',
        'terminal_wrapper': hex(TERMINAL),
        'halt_entry': hex(HALT_ENTRY),
        'halt_loop': hex(HALT_LOOP),
        'irq_disable': hex(IRQ_DISABLE),
        'counter_pointer': hex(COUNTER_PTR),
    }


def run_case(name: str, vector: int, expected_stub: int, expected_string: str) -> dict[str, object]:
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(BASE, MAP_SIZE, UC_PROT_ALL)
    uc.mem_write(BASE, blob)
    uc.mem_map(ABT_STACK, 0x10000, UC_PROT_ALL)
    uc.mem_write(COUNTER_PTR, p32(COUNTER))
    uc.mem_write(COUNTER, p32(0))

    state: dict[str, object] = {
        'name': name, 'trace': [], 'prints': [], 'mode_dumps': 0,
        'dump_calls': [], 'dfsr': None, 'dfar': None,
        'reporter_seen': False, 'terminal_seen': False,
        'halt_entry_seen': False, 'halt_loop_hits': 0,
        'irq_disable_seen': False, 'cpsr_at_halt': None,
        'invalid': [], 'error': None,
    }

    def return_to_lr(machine: Uc) -> None:
        lr = machine.reg_read(UC_ARM_REG_LR)
        cpsr = machine.reg_read(UC_ARM_REG_CPSR)
        if lr & 1:
            cpsr |= 0x20
        else:
            cpsr &= ~0x20
        machine.reg_write(UC_ARM_REG_CPSR, cpsr)
        machine.reg_write(UC_ARM_REG_PC, lr)

    def code(machine: Uc, address: int, _size: int, _data: object) -> None:
        a = address & ~1
        if len(state['trace']) < 2048:  # type: ignore[index]
            state['trace'].append(hex(a))  # type: ignore[index]
        if a == PRINT:
            fmt = cstring_memory(machine, machine.reg_read(UC_ARM_REG_R0))
            state['prints'].append(fmt)  # type: ignore[index]
            return_to_lr(machine)
            return
        if a == DUMP:
            state['dump_calls'].append({  # type: ignore[index]
                'address': hex(machine.reg_read(UC_ARM_REG_R0)),
                'length': hex(machine.reg_read(UC_ARM_REG_R1)),
            })
            machine.reg_write(UC_ARM_REG_R0, 0)
            return_to_lr(machine)
            return
        if a == MODE_DUMP:
            state['mode_dumps'] += 1  # type: ignore[index]
            return_to_lr(machine)
            return
        if a == DFSR_READ:
            state['dfsr'] = '0x00000101'  # type: ignore[index]
            machine.reg_write(UC_ARM_REG_R2, 0x101)
            machine.reg_write(UC_ARM_REG_PC, (a + 4) | 1)
            return
        if a == DFAR_READ:
            state['dfar'] = hex(FAULT_PC)  # type: ignore[index]
            machine.reg_write(UC_ARM_REG_R3, FAULT_PC)
            machine.reg_write(UC_ARM_REG_PC, (a + 4) | 1)
            return
        if a == REPORTER:
            state['reporter_seen'] = True
        elif a == TERMINAL:
            state['terminal_seen'] = True
        elif a == IRQ_DISABLE:
            state['irq_disable_seen'] = True
        elif a == HALT_ENTRY:
            state['halt_entry_seen'] = True
        elif a == HALT_LOOP:
            state['halt_loop_hits'] += 1  # type: ignore[index]
            state['cpsr_at_halt'] = hex(machine.reg_read(UC_ARM_REG_CPSR))
            if state['halt_loop_hits'] >= 2:  # type: ignore[index]
                machine.emu_stop()

    def invalid(machine: Uc, access: int, address: int, size: int, value: int, _data: object) -> bool:
        state['invalid'].append({  # type: ignore[index]
            'access': int(access), 'address': hex(address), 'size': size,
            'value': hex(value), 'pc': hex(machine.reg_read(UC_ARM_REG_PC)),
        })
        return False

    uc.hook_add(UC_HOOK_CODE, code)
    uc.hook_add(UC_HOOK_MEM_INVALID, invalid)
    uc.reg_write(UC_ARM_REG_CPSR, 0xD7)  # Abort mode, ARM state, IRQ/FIQ masked
    uc.reg_write(UC_ARM_REG_SPSR, 0x13)  # synthetic previous SVC mode
    uc.reg_write(UC_ARM_REG_SP, ABT_SP)
    uc.reg_write(UC_ARM_REG_LR, FAULT_PC + (8 if name == 'data_abort' else 4))
    try:
        uc.emu_start(vector, 0, count=20000)
    except UcError as exc:
        state['error'] = f'{type(exc).__name__}: {exc}'
    final_pc = uc.reg_read(UC_ARM_REG_PC)
    state.update({
        'expected_stub_seen': hex(expected_stub) in state['trace'],
        'expected_string_printed': expected_string in state['prints'],
        'final_pc': hex(final_pc),
        'final_cpsr': hex(uc.reg_read(UC_ARM_REG_CPSR)),
        'counter_after': hex(rd32(uc, COUNTER)),
        'returned_to_faulting_context': final_pc in {
            FAULT_PC, FAULT_PC + 4, FAULT_PC + 8,
        },
    })
    return state


def main() -> None:
    static = static_evidence()
    cases = [
        run_case('prefetch_abort', 0x41E0000C, 0x41E196B4, 'prefetch abort, halting\n'),
        run_case('data_abort', 0x41E00010, 0x41E196A0, 'data abort, halting\n'),
    ]
    by_name = {case['name']: case for case in cases}
    checks = {
        'data_vector_and_stub_are_correct': by_name['data_abort']['expected_stub_seen'] is True,
        'prefetch_vector_and_stub_are_correct': by_name['prefetch_abort']['expected_stub_seen'] is True,
        'data_reaches_real_reporter': by_name['data_abort']['reporter_seen'] is True,
        'prefetch_reaches_real_reporter': by_name['prefetch_abort']['reporter_seen'] is True,
        'data_prints_data_abort_string': by_name['data_abort']['expected_string_printed'] is True,
        'prefetch_prints_prefetch_abort_string': by_name['prefetch_abort']['expected_string_printed'] is True,
        'both_reach_terminal_wrapper': all(case['terminal_seen'] for case in cases),
        'both_reach_real_halt_loop': all(case['halt_loop_hits'] >= 2 for case in cases),
        'irq_disable_executes_on_both_paths': all(case['irq_disable_seen'] for case in cases),
        'irq_bit_set_at_halt': all(
            case['cpsr_at_halt'] is not None
            and (int(case['cpsr_at_halt'], 16) & 0x80) != 0
            for case in cases
        ),
        'no_return_to_faulting_context': all(
            case['returned_to_faulting_context'] is False for case in cases
        ),
        'no_invalid_memory_or_emulation_errors': all(not case['invalid'] and case['error'] is None for case in cases),
    }
    report = {
        'verifier': 'verify_lidar_abort_paths.py',
        'classification': 'host-only dynamic abort-path probe with synthetic exception state and leaf stubs; not physical validation',
        'host_only': True,
        'device_operation': 'none',
        'physical_execution_proved': False,
        'physical_abort_observed': False,
        'static_evidence': static,
        'fixture': {
            'abort_sp': hex(ABT_SP), 'saved_spsr': '0x13',
            'fault_pc': hex(FAULT_PC), 'dfsr': '0x101', 'dfar': hex(FAULT_PC),
            'counter_pointer': hex(COUNTER_PTR), 'counter': hex(COUNTER),
            'stubs': [hex(PRINT), hex(DUMP), hex(MODE_DUMP), hex(DFSR_READ), hex(DFAR_READ)],
            'boundary': 'Execution starts at the vector in Abort mode; CPU exception entry, banked-register hardware, DFSR/DFAR, printing, and mode-dump leaves are synthetic.',
        },
        'cases': cases,
        'checks': checks,
        'verdict': 'ABORT_PATHS_PASS__C16_LABEL_CORRECTION__TERMINAL_HALT_CONFIRMED' if all(checks.values()) else 'ABORT_PATHS_FAIL',
        'c16_review': (
            'The historical pre-RCP-98 verify_lidar_abort_stack_eligibility.py labeled vector 0x0c/entry 0x41e192d0/stub 0x41e196b4 as data abort, '
            'but those were the prefetch-abort path. The current script is corrected. The actual data-abort path is vector 0x10/entry 0x41e192ec/veneer 0x41e22070/stub 0x41e196a0. '
            'Both paths converge on reporter 0x41e19474 and terminal halt 0x41e10042 in this fixture.'
        ),
    }
    out = Path(__file__).resolve().parent / 'generated/lidar-abort-path-fidelity.json'
    out.write_text(json.dumps(report, indent=2) + '\n')
    print('CHECKS=' + json.dumps(checks, sort_keys=True))
    for case in cases:
        print('CASE', case['name'], 'reporter', case['reporter_seen'], 'terminal', case['terminal_seen'],
              'halt_hits', case['halt_loop_hits'], 'cpsr', case['cpsr_at_halt'],
              'prints', len(case['prints']), 'invalid', case['invalid'], 'error', case['error'])
        if case['error'] or case['invalid']:
            print('TRACE_TAIL', case['trace'][-30:])
    print('VERDICT=' + report['verdict'])
    print('REPORT=' + str(out))


if __name__ == '__main__':
    main()
