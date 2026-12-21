#!/usr/bin/env python3
"""Close painted fastboot-stack and data-abort transfer eligibility."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

ROOT = Path(__file__).resolve().parent
LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
GEOMETRY = ROOT / 'generated/lidar-bootstrap-hole-sparse-placement.json'
REPORT = ROOT / 'generated/lidar-abort-stack-eligibility.json'
BASE = 0x41E00000
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
FILL_LENGTH = 0xFFFFFFC0


def u32(blob: bytes, address: int) -> int:
    return struct.unpack_from('<I', blob, address - BASE)[0]


def disasm(blob: bytes, start: int, end: int, mode: int):
    md = Cs(CS_ARCH_ARM, mode)
    md.detail = True
    return list(md.disasm(blob[start - BASE:end - BASE], start))


def instruction_map(blob: bytes, start: int, end: int, mode: int):
    return {insn.address: insn for insn in disasm(blob, start, end, mode)}


def direct_target(insn) -> int:
    assert len(insn.operands) == 1 and insn.operands[0].type == ARM_OP_IMM
    return insn.operands[0].imm & ~1


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256
    geometry = json.loads(GEOMETRY.read_text())
    placement = geometry['placement']
    paint_start = int(placement['sparse_return'], 16)
    stack_lo, stack_hi = (int(value, 16) for value in placement['fastboot_stack_range'])
    assert (paint_start, stack_lo, stack_hi) == (0x41E51000, 0x41E5F1EC, 0x41E671EC)
    assert placement['paint_reaches_live_fastboot_stack_ascending'] is True
    assert placement['mt_boot_objects_live_during_flash'] is False

    # The active sparse handler keeps a 0x68-byte frame on the fastboot SVC
    # stack. Its saved LR is current-SP+0x64, but the FILL loop itself uses only
    # registers and does not consume that frame before its impossible full-wrap
    # completion condition.
    assert blob[0x41E1E100 - BASE:0x41E1E106 - BASE] == bytes.fromhex('2de9f04f91b0')
    prologue = instruction_map(blob, 0x41E1E100, 0x41E1E10A, CS_MODE_THUMB)
    assert (prologue[0x41E1E100].mnemonic, prologue[0x41E1E100].op_str) == (
        'push.w', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'
    )
    assert (prologue[0x41E1E104].mnemonic, prologue[0x41E1E104].op_str) == ('sub', 'sp, #0x44')

    fill = instruction_map(blob, 0x41E1E318, 0x41E1E32A, CS_MODE_THUMB)
    expected_fill = {
        0x41E1E318: ('bic', 'r1, r6, #3'),
        0x41E1E31C: ('add.w', 'r3, fp, r1'),
        0x41E1E320: ('cmp', 'sb, r3'),
        0x41E1E322: ('beq', '#0x41e1e32a'),
        0x41E1E324: ('str', 'r8, [sb], #4'),
        0x41E1E328: ('b', '#0x41e1e320'),
    }
    assert {address: (fill[address].mnemonic, fill[address].op_str) for address in expected_fill} == expected_fill
    assert all('sp' not in insn.op_str for insn in fill.values())
    assert all(insn.mnemonic not in {'bl', 'blx', 'bx', 'pop'} for insn in fill.values())

    epilogue = instruction_map(blob, 0x41E1E3B6, 0x41E1E3C2, CS_MODE_THUMB)
    assert (epilogue[0x41E1E3B8].mnemonic, epilogue[0x41E1E3B8].op_str) == ('add', 'sp, #0x44')
    assert (epilogue[0x41E1E3BA].mnemonic, epilogue[0x41E1E3BA].op_str) == (
        'pop.w', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'
    )
    assert (epilogue[0x41E1E3BE].mnemonic, direct_target(epilogue[0x41E1E3BE])) == ('b.w', 0x41E1F20A)

    fill_end = (paint_start + FILL_LENGTH) & 0xFFFFFFFF
    assert fill_end == paint_start - 0x40
    assert stack_lo > paint_start and stack_hi < 0x45000000

    # Hardware enters Abort mode with banked SP/LR. The entry saves registers on
    # sp_abt, not on the painted SVC stack, then reaches the Thumb report path
    # through an ARM interworking veneer. RCP-98 corrected the historical swap:
    # vector 0x0c is prefetch abort; vector 0x10 is data abort.
    vectors = instruction_map(blob, 0x41E00000, 0x41E00020, CS_MODE_ARM)
    assert (vectors[0x41E0000C].mnemonic, direct_target(vectors[0x41E0000C])) == ('b', 0x41E192D0)
    assert (vectors[0x41E00010].mnemonic, direct_target(vectors[0x41E00010])) == ('b', 0x41E192EC)

    def assert_abort_entry(entry: int, veneer: int, self_loop: int) -> None:
        instructions = instruction_map(blob, entry, entry + 0x1C, CS_MODE_ARM)
        expected = {
            entry: ('push', '{r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}'),
            entry + 4: ('sub', 'sp, sp, #0xc'),
            entry + 8: ('mov', 'r0, sp'),
            entry + 0xC: ('mrs', 'r1, spsr'),
            entry + 0x10: ('stm', 'r0, {r1, sp, lr} ^'),
            entry + 0x14: ('b', f'#{veneer:#x}'),
            entry + 0x18: ('b', f'#{self_loop:#x}'),
        }
        assert {
            address: (instructions[address].mnemonic, instructions[address].op_str)
            for address in expected
        } == expected

    assert_abort_entry(0x41E192D0, 0x41E22078, 0x41E192E8)  # prefetch abort
    assert_abort_entry(0x41E192EC, 0x41E22070, 0x41E19304)  # data abort

    for veneer, stub in ((0x41E22078, 0x41E196B4), (0x41E22070, 0x41E196A0)):
        abort_veneer = instruction_map(blob, veneer, veneer + 4, CS_MODE_ARM)
        assert (abort_veneer[veneer].mnemonic, abort_veneer[veneer].op_str) == (
            'ldr', 'pc, [pc, #-4]'
        )
        assert u32(blob, veneer + 4) == (stub | 1)

    def c_string(address: int) -> str:
        offset = address - BASE
        end = blob.find(b'\x00', offset)
        assert end >= 0
        return blob[offset:end].decode('ascii')

    def assert_abort_stub(stub: int, immediate: int, expected_string: str) -> None:
        instructions = instruction_map(blob, stub, stub + 0x10, CS_MODE_THUMB)
        assert (instructions[stub].mnemonic, instructions[stub].op_str) == ('ldr', 'r2, [pc, #0xc]')
        assert (instructions[stub + 2].mnemonic, instructions[stub + 2].op_str) == ('mvn', f'r1, #{immediate}')
        assert (instructions[stub + 6].mnemonic, instructions[stub + 6].op_str) == ('push', '{r3, lr}')
        assert (instructions[stub + 0xA].mnemonic, direct_target(instructions[stub + 0xA])) == ('bl', 0x41E19474)
        add = instructions[stub + 8]
        assert (add.mnemonic, add.op_str) == ('add', 'r2, pc')
        string_address = (u32(blob, stub + 0x10) + add.address + 4) & 0xFFFFFFFF
        assert c_string(string_address) == expected_string

    assert_abort_stub(0x41E196B4, 3, 'prefetch abort, halting\n')
    assert_abort_stub(0x41E196A0, 7, 'data abort, halting\n')

    # The common exception reporter always reaches its terminal tail. It calls
    # the panic wrapper, which disables IRQs and branches to itself forever.
    reporter_tail = instruction_map(blob, 0x41E1962C, 0x41E19638, CS_MODE_THUMB)
    assert (reporter_tail[0x41E19634].mnemonic, direct_target(reporter_tail[0x41E19634])) == ('bl', 0x41E1E7A4)
    terminal = instruction_map(blob, 0x41E1E7A4, 0x41E1E7C0, CS_MODE_THUMB)
    assert (terminal[0x41E1E7B6].mnemonic, direct_target(terminal[0x41E1E7B6])) == ('blx', 0x41E191C4)
    assert (terminal[0x41E1E7BA].mnemonic, direct_target(terminal[0x41E1E7BA])) == ('bl', 0x41E1003C)
    halt = instruction_map(blob, 0x41E1003C, 0x41E10044, CS_MODE_THUMB)
    assert (halt[0x41E1003E].mnemonic, direct_target(halt[0x41E1003E])) == ('blx', 0x41E191C4)
    assert (halt[0x41E10042].mnemonic, direct_target(halt[0x41E10042])) == ('b', 0x41E10042)
    irq_disable = instruction_map(blob, 0x41E191C4, 0x41E191D4, CS_MODE_ARM)
    assert [(insn.mnemonic, insn.op_str) for insn in irq_disable.values()] == [
        ('mrs', 'r0, apsr'),
        ('orr', 'r0, r0, #0x80'),
        ('msr', 'cpsr_c, r0'),
        ('bx', 'lr'),
    ]

    # IRQs cannot expose a live frame to the synchronous paint: IRQ entry pauses
    # this instruction stream, writes a fresh frame, and restores that same frame
    # before the FILL loop can execute another store.
    irq = instruction_map(blob, 0x41E1930C, 0x41E1936C, CS_MODE_ARM)
    assert (irq[0x41E1931C].mnemonic, irq[0x41E1931C].op_str) == ('msr', 'cpsr_c, #0xd3')
    assert (irq[0x41E19320].mnemonic, irq[0x41E19320].op_str) == ('stmdb', 'sp!, {r5}')
    assert (irq[0x41E19324].mnemonic, irq[0x41E19324].op_str) == ('push', '{r0, r1, r2, r3, ip, lr}')
    assert (irq[0x41E19328].mnemonic, irq[0x41E19328].op_str) == ('stmdb', 'sp!, {r6}')
    assert (irq[0x41E19368].mnemonic, irq[0x41E19368].op_str) == ('ldm', 'sp!, {r0, r1, r2, r3, ip, lr, pc} ^')

    report = {
        'evidence_class': 'SHIPPED_LK_BYTES_PLUS_ARM_EXCEPTION_MODE_SEMANTICS',
        'lk_sha256': LK_SHA256,
        'geometry': {
            'paint_start': hex(paint_start),
            'fastboot_stack': [hex(stack_lo), hex(stack_hi)],
            'bytes_to_stack': hex(stack_lo - paint_start),
            'fill_length': hex(FILL_LENGTH),
            'wrapped_completion_address': hex(fill_end),
        },
        'active_sparse_frame': {
            'entry': '0x41e1e100',
            'frame_size': '0x68',
            'saved_lr_offset_from_live_sp': '0x64',
            'fill_loop': ['0x41e1e318', '0x41e1e32a'],
            'fill_loop_stack_accesses': 0,
            'return_epilogue': '0x41e1e3b8',
            'saved_lr_is_painted': True,
            'saved_lr_consumed_before_data_abort': False,
        },
        'irq_frame': {
            'entry': '0x41e1930c',
            'svc_frame_push': ['0x41e19320', '0x41e19328'],
            'svc_frame_restore': '0x41e19368',
            'paint_can_advance_while_frame_is_live': False,
            'reason': (
                'The FILL is the interrupted CPU instruction stream. IRQ entry pauses it, writes '
                'fresh frame words, and restores/pops those words before returning to the next FILL store.'
            ),
        },
        'data_abort': {
            'vector': '0x41e00010',
            'arm_entry': '0x41e192ec',
            'banked_stack': 'sp_abt',
            'veneer': '0x41e22070',
            'thumb_stub': '0x41e196a0',
            'string': 'data abort, halting\n',
            'reporter': '0x41e19474',
            'terminal_wrapper': '0x41e1e7a4',
            'halt': '0x41e10042',
            'uses_painted_svc_stack_for_control': False,
            'returns_to_interrupted_fill': False,
        },
        'prefetch_abort': {
            'vector': '0x41e0000c',
            'arm_entry': '0x41e192d0',
            'banked_stack': 'sp_abt',
            'veneer': '0x41e22078',
            'thumb_stub': '0x41e196b4',
            'string': 'prefetch abort, halting\n',
            'reporter': '0x41e19474',
            'terminal_wrapper': '0x41e1e7a4',
            'halt': '0x41e10042',
            'uses_painted_svc_stack_for_control': False,
            'returns_to_interrupted_fill': False,
        },
        'label_correction': (
            'RCP-98: the historical version of this report labeled the prefetch-abort '
            'path as data abort. Both paths are now pinned independently; the terminal '
            'route verdict is unchanged. See generated/lidar-abort-path-fidelity.json.'
        ),
        'verdict': {
            'live_fastboot_stack_is_painted': True,
            'pre_reset_control_transfer_from_painted_stack': False,
            'data_abort_is_banked_and_terminal': True,
            'lane_closed': True,
            'physical_probe_justified': False,
            'reason': (
                'The paint overwrites a dormant saved LR, but the FILL loop never consumes it. '
                'Transient IRQ frames cannot be painted while live because the paint is the paused '
                'instruction stream. The eventual data abort saves state on banked sp_abt and '
                'terminates after disabling IRQs; it never unwinds through the painted SVC stack.'
            ),
        },
    }
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(f'LIDAR_ABORT_STACK_ELIGIBILITY_VERIFY_PASS report={REPORT}')


if __name__ == '__main__':
    main()
