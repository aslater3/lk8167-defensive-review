#!/usr/bin/env python3
"""Verify the packaged zero-storage-callback oracle with matched host controls.

Run with:
  uv run --with unicorn --with capstone python verify_zero_callback_oracle.py

No device, USB transport, or storage operation is executed.
"""
import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_ALL, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE, UcError
from unicorn.arm_const import (
    UC_ARM_REG_CPSR, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
    UC_ARM_REG_R12,
)

REGISTERS = {
    'r0': UC_ARM_REG_R0, 'r1': UC_ARM_REG_R1, 'r2': UC_ARM_REG_R2,
    'r3': UC_ARM_REG_R3, 'r4': UC_ARM_REG_R4, 'r5': UC_ARM_REG_R5,
    'r6': UC_ARM_REG_R6, 'r7': UC_ARM_REG_R7, 'r8': UC_ARM_REG_R8,
    'r9': UC_ARM_REG_R9, 'r10': UC_ARM_REG_R10, 'r11': UC_ARM_REG_R11,
    'r12': UC_ARM_REG_R12, 'sp': UC_ARM_REG_SP, 'lr': UC_ARM_REG_LR,
    'pc': UC_ARM_REG_PC, 'cpsr': UC_ARM_REG_CPSR,
}


def register_state(uc):
    return {name: hex(uc.reg_read(reg)) for name, reg in REGISTERS.items()}

ROOT = Path(__file__).resolve().parent
OUT = ROOT / 'generated/zero-callback-oracle-verification.json'
MANIFEST_PATH = ROOT / 'generated/zero-callback-oracle-manifest.json'
LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
REGISTER = ROOT / 'RESEARCH-REGISTER.md'
STATUS = ROOT / 'EXEC-PROOF-STATUS.md'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
REGISTER_SHA = 'a4927662d62e2b713b540db549b5b1275a7579de043dd3f538c1cd6ea8320e62'
STATUS_SHA = '837b1a41f51a0d1ac396a21df1cfea0fd1ccc337f356dba6806c2fb5ccf2ef8c'

blob = LK.read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA
assert hashlib.sha256(REGISTER.read_bytes()).hexdigest() == REGISTER_SHA
assert hashlib.sha256(STATUS.read_bytes()).hexdigest() == STATUS_SHA
manifest = json.loads(MANIFEST_PATH.read_text())
manifest_sha = hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest()
assert manifest['lk_sha256'] == LK_SHA
assert manifest['register_pre_sha256'] == REGISTER_SHA
assert manifest['status_pre_sha256'] == STATUS_SHA
assert manifest['source']['sha256'] == hashlib.sha256((ROOT / manifest['source']['path']).read_bytes()).hexdigest()
ARTIFACTS = {}
for name, entry in manifest['artifacts'].items():
    data = (ROOT / entry['path']).read_bytes()
    assert len(data) == entry['length'], name
    assert hashlib.sha256(data).hexdigest() == entry['sha256'], name
    ARTIFACTS[name] = data

BASE = 0x41E00000
MAP_SIZE = 0x80000
DL = 0x44FFF000
STAGE2_OFFSET = 0x60
STAGE2 = DL + STAGE2_OFFSET
V = STAGE2 | 1
ARG = 0x43100000
RETURN_SENTINEL = 0x41E7F000
OUTER_ENTRY = 0x41E1E568
OUTER_ENTRY_SP = 0x41E671B0
SLOT_LR = 0x41E67174
FILL_STORE = 0x41E1E324
ALLOC_RETURN = 0x41E1E200
DIRECT_EPILOGUE = 0x41E1E132
EPI = 0x41E1E3B6
SINK = 0x41E13BFC
G_LIST = 0x41E3C7A0
SENTINEL = G_LIST + 8
G_COUNTER = 0x41E339B0
CTR = 0x41E40000
INITIAL_NODE = 0x41E50FE8
INITIAL_SIZE = 0xE1F8
LEAK_BLOCK = 0x8C
FORGED_NODE = 0x41E51560
FORGED_SIZE = 0x4845415C
FINAL_BLK_SZ = 0x15BF8
FINAL_STORES = FINAL_BLK_SZ // 4
SAFE_SP = 0x45000000
RESPONSE_STATE_PTR = 0x41E3B354
OKAY_HELPER = 0x41E1CF54
RESPONSE_COMMON = 0x41E1CD20
SNPRINTF_WRAPPER = 0x41E1F17C
FORMAT_CORE = 0x41E1EDF0
STRLEN = 0x41E1F480
USB_QUEUE = 0x41E1CCB4
STAGE2_HALT = STAGE2 + 0x1C
ORACLE_MARKER = STAGE2 + 0x24
RESPONSE_HELPER = 0x41E1E7D8
ERROR_HELPER = 0x41E1CDA8
STOCK_ADDRESSES = {OKAY_HELPER, ERROR_HELPER, RESPONSE_HELPER, RESPONSE_COMMON, SNPRINTF_WRAPPER, FORMAT_CORE, STRLEN, USB_QUEUE}
STAGE2_POSITIVE = ARTIFACTS['stage2_positive']
STAGE2_NEGATIVE = ARTIFACTS['stage2_negative']
FINAL_POSITIVE = ARTIFACTS['final_positive']
FINAL_NEGATIVE = ARTIFACTS['final_negative']
EXPECTED_RESPONSE = manifest['geometry']['expected_response'].encode('ascii')
assert manifest['geometry']['stage2_entry'] == hex(STAGE2)
assert manifest['geometry']['stage2_halt'] == hex(STAGE2_HALT)
assert manifest['geometry']['oracle_marker'] == hex(ORACLE_MARKER)
assert manifest['geometry']['safe_sp'] == hex(SAFE_SP)
assert manifest['geometry']['final_fill_stores'] == FINAL_STORES
HELPERS = {
    0x41E139C8: 'partition_index',
    0x41E13A3C: 'partition_offset',
    0x41E13A18: 'partition_region',
    0x41E13A94: 'partition_size',
    0x41E11714: 'timer_sample',
    0x41E1E7C4: 'debug_write',
}


def p32(value):
    return struct.pack('<I', value & 0xFFFFFFFF)


def rd32(uc, address):
    return struct.unpack('<I', bytes(uc.mem_read(address, 4)))[0]


def align_up(value, alignment=0x40):
    return (value + alignment - 1) & ~(alignment - 1)


def leak_image():
    return ARTIFACTS['leak']


def wrap_image():
    return ARTIFACTS['wrap']


def final_image():
    return FINAL_POSITIVE[:STAGE2_OFFSET]


def stage2_bytes(negative=False):
    return STAGE2_NEGATIVE if negative else STAGE2_POSITIVE


def run_sequence(name, leak_count, negative=False, usb_return=False, boundary_at=None, stop_at_response=False):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(BASE, MAP_SIZE, UC_PROT_ALL)
    uc.mem_write(BASE, blob)
    uc.mem_map(DL, 0x1000, UC_PROT_ALL)
    uc.mem_map(ARG, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x10008000, 0x1000, UC_PROT_ALL)  # explicit zeroed timer/MMIO fixture
    uc.mem_write(ARG, b'unlock\0')
    uc.mem_write(RETURN_SENTINEL, b'\x70\x47\x00\xbf')
    uc.mem_write(G_LIST, struct.pack('<IIII', INITIAL_NODE, INITIAL_SIZE, INITIAL_NODE, INITIAL_NODE))
    uc.mem_write(INITIAL_NODE, struct.pack('<III', SENTINEL, SENTINEL, INITIAL_SIZE))
    uc.mem_write(G_COUNTER, p32(CTR))
    uc.mem_write(CTR, p32(1))

    report = {'name': name, 'leak_count': leak_count, 'negative': negative,
              'usb_return_modeled': usb_return, 'boundary_at': boundary_at,
              'stop_at_response': stop_at_response, 'commands': [], 'faults': [], 'errors': []}
    current = None

    def code(uc_, address, size, _ud):
        nonlocal current
        a = address & ~1
        if current is None:
            return
        current['instructions'] += 1
        if current['sp_repaired']:
            sp = uc_.reg_read(UC_ARM_REG_SP)
            current['min_sp'] = sp if current['min_sp'] is None else min(current['min_sp'], sp)
        if a in STOCK_ADDRESSES and a not in current['stock_addresses_executed']:
            current['stock_addresses_executed'].append(a)
        if current['stage2_arrival'] and a in STOCK_ADDRESSES and a not in current['post_stage2_stock_addresses']:
            current['post_stage2_stock_addresses'].append(a)
        if a == FILL_STORE:
            current['fill_stores'] += 1
        elif a == ALLOC_RETURN:
            returned = uc_.reg_read(UC_ARM_REG_R0)
            current['alloc_returns'].append(hex(returned))
            if returned == 0:
                current['allocation_failure'] = True
                current['stop_reason'] = 'allocation_failure'
                uc_.emu_stop()
        elif a == SINK:
            current['sink_calls'] += 1
            current['unexpected_sink'] = True
            current['stop_reason'] = 'unexpected_storage_sink'
            uc_.emu_stop()
        elif a == USB_QUEUE:
            queue_number = len(current['queue_calls']) + 1
            buffer = uc_.reg_read(UC_ARM_REG_R0)
            raw = bytes(uc_.mem_read(buffer, 64))
            current['queue_calls'].append({
                'buffer': hex(buffer), 'length': uc_.reg_read(UC_ARM_REG_R1),
                'bytes': raw.split(b'\0', 1)[0].decode('ascii'),
                'sp': hex(uc_.reg_read(UC_ARM_REG_SP)),
                'response_state': hex(rd32(uc_, RESPONSE_STATE_PTR)),
                'queue_number': queue_number,
                'stage2_arrived': current['stage2_arrival'] is not None,
                'common_epilogues_before': current['common_epilogues'],
                'direct_epilogues_before': current['direct_epilogues'],
            })
            should_stop = stop_at_response or (current['name'], queue_number) == boundary_at
            if usb_return or not should_stop:
                current['usb_modeled_returns'] += 1
                uc_.reg_write(UC_ARM_REG_R0, 0)
                uc_.reg_write(UC_ARM_REG_PC, uc_.reg_read(UC_ARM_REG_LR))
            else:
                current['stop_reason'] = 'usb_queue_boundary'
                uc_.emu_stop()
        elif a in HELPERS:
            helper = HELPERS[a]
            current['helper_calls'].append(helper)
            if helper == 'partition_offset':
                uc_.reg_write(UC_ARM_REG_R0, 0xF00000)
                uc_.reg_write(UC_ARM_REG_R1, 0)
            elif helper == 'partition_size':
                uc_.reg_write(UC_ARM_REG_R0, 0xA00000)
            else:
                uc_.reg_write(UC_ARM_REG_R0, 0)
            uc_.reg_write(UC_ARM_REG_PC, uc_.reg_read(UC_ARM_REG_LR))
        elif a == DIRECT_EPILOGUE:
            current['direct_epilogues'] += 1
        elif a == EPI:
            current['common_epilogues'] += 1
            current['epilogue'] = {'sp': hex(uc_.reg_read(UC_ARM_REG_SP)),
                                   'slot_lr': hex(rd32(uc_, SLOT_LR)),
                                   'fp': hex(uc_.reg_read(UC_ARM_REG_R11))}
        elif a == RETURN_SENTINEL:
            current['returned'] = True
            current['stop_reason'] = 'returned'
            uc_.emu_stop()
        elif a == STAGE2 and not current['stage2_arrival']:
            current['stage2_arrival'] = hex(a)
            current['stage2_entry'] = register_state(uc_)
            current['stage2_stack'] = [
                hex(rd32(uc_, address)) for address in range(0x41E67170, 0x41E671E0, 4)
            ]
        elif a == STAGE2 + 0xA:
            current['sp_repaired'] = True
            current['repaired_sp'] = hex(uc_.reg_read(UC_ARM_REG_SP))
        elif a == STAGE2_HALT:
            current['halt_reached'] += 1
            current['halt_state'] = register_state(uc_)
            current['stop_reason'] = 'deliberate_halt'
            uc_.emu_stop()

    def write(uc_, access, address, size, value, _ud):
        nonlocal current
        if current is None or not current['sp_repaired'] or not (DL <= address < SAFE_SP):
            return
        end = address + size
        current['stack_write_count'] += 1
        current['stack_write_min'] = address if current['stack_write_min'] is None else min(current['stack_write_min'], address)
        current['stack_write_max'] = end if current['stack_write_max'] is None else max(current['stack_write_max'], end)
        if address < STAGE2 + len(stage2_bytes(negative)) or end > SAFE_SP:
            current['stack_overlap_violations'].append({'addr': hex(address), 'size': size})

    def invalid(uc_, access, address, size, value, _ud):
        nonlocal current
        fault = {'access': int(access), 'addr': hex(address), 'size': int(size),
                 'value': hex(value), 'pc': hex(uc_.reg_read(UC_ARM_REG_PC)),
                 'command': None if current is None else current['name']}
        report['faults'].append(fault)
        return False

    uc.hook_add(UC_HOOK_CODE, code)
    uc.hook_add(UC_HOOK_MEM_WRITE, write)
    uc.hook_add(UC_HOOK_MEM_INVALID, invalid)

    commands = [('leak_%02d' % (i + 1), leak_image()) for i in range(leak_count)]
    commands.append(('wrap', wrap_image()))
    commands.append(('final', final_image() + stage2_bytes(negative)))

    for index, (command_name, image) in enumerate(commands):
        if index and not stop_at_response and not report['commands'][-1]['returned']:
            report['errors'].append({
                'command': command_name,
                'error': f"previous command {report['commands'][-1]['name']} did not return",
            })
            break
        uc.mem_write(DL, image)
        current = {'name': command_name, 'image_sha256': hashlib.sha256(image).hexdigest(),
                   'image_length': len(image), 'instructions': 0, 'fill_stores': 0,
                   'sink_calls': 0, 'unexpected_sink': False, 'helper_calls': [],
                   'alloc_returns': [], 'allocation_failure': False,
                   'direct_epilogues': 0, 'common_epilogues': 0, 'epilogue': None,
                   'returned': False, 'stage2_arrival': None, 'stage2_entry': None,
                   'stage2_stack': [], 'pre_final_stack': [], 'sp_repaired': False,
                   'repaired_sp': None, 'min_sp': None, 'stack_write_count': 0,
                   'stack_write_min': None, 'stack_write_max': None,
                   'stack_overlap_violations': [], 'queue_calls': [],
                   'usb_modeled_returns': 0, 'halt_reached': 0, 'halt_state': None,
                   'stock_addresses_executed': [], 'post_stage2_stock_addresses': [],
                   'stop_reason': 'instruction_limit'}
        report['commands'].append(current)
        if command_name == 'final':
            current['pre_final_stack'] = [
                hex(rd32(uc, address)) for address in range(0x41E67170, 0x41E671E0, 4)
            ]
        uc.mem_write(RESPONSE_STATE_PTR, p32(1))
        uc.reg_write(UC_ARM_REG_CPSR, 0x33)
        uc.reg_write(UC_ARM_REG_SP, OUTER_ENTRY_SP)
        uc.reg_write(UC_ARM_REG_LR, RETURN_SENTINEL | 1)
        uc.reg_write(UC_ARM_REG_R0, ARG)
        uc.reg_write(UC_ARM_REG_R1, DL)
        uc.reg_write(UC_ARM_REG_R2, len(image))
        try:
            uc.emu_start(OUTER_ENTRY | 1, BASE + MAP_SIZE, count=2000000)
        except UcError as exc:
            current['stop_reason'] = 'unicorn_error'
            report['errors'].append({'command': command_name,
                                     'error': f'{type(exc).__name__}: {exc}',
                                     'pc': hex(uc.reg_read(UC_ARM_REG_PC))})
        current['final_pc'] = hex(uc.reg_read(UC_ARM_REG_PC))
        current['final_sp'] = hex(uc.reg_read(UC_ARM_REG_SP))
        if command_name.startswith('leak_'):
            expected_node = INITIAL_NODE + (index + 1) * LEAK_BLOCK
            expected_size = INITIAL_SIZE - (index + 1) * LEAK_BLOCK
        elif command_name in ('wrap', 'final'):
            expected_node = INITIAL_NODE + leak_count * LEAK_BLOCK
            expected_size = None
        else:
            expected_node = INITIAL_NODE
            expected_size = None
        current['heap_readback'] = {
            'expected_node': hex(expected_node),
            'g_list': [hex(rd32(uc, G_LIST + 4 * k)) for k in range(4)],
            'node_words': [hex(rd32(uc, expected_node + 4 * k)) for k in range(3)],
            'expected_size': None if expected_size is None else hex(expected_size),
        }
        current = None

    for row in report['commands']:
        row['stock_addresses_executed'] = [hex(a) for a in row['stock_addresses_executed']]
        row['post_stage2_stock_addresses'] = [hex(a) for a in row['post_stage2_stock_addresses']]
        for field in ('min_sp', 'stack_write_min', 'stack_write_max'):
            if row[field] is not None:
                row[field] = hex(row[field])
    report['final_pc'] = hex(uc.reg_read(UC_ARM_REG_PC))
    return report


def command(report, name):
    return next(row for row in report['commands'] if row['name'] == name)


def heap_signature(report):
    return [(row['name'], row['alloc_returns'], row['fill_stores'], row['sink_calls'],
             row['heap_readback']) for row in report['commands']]


assert len(STAGE2_POSITIVE) == len(STAGE2_NEGATIVE) == 0x2C
assert [i for i, pair in enumerate(zip(STAGE2_POSITIVE, STAGE2_NEGATIVE)) if pair[0] != pair[1]] == [0x1A, 0x1B]

positive_boundary = run_sequence(
    'ten_leaks_positive_usb_boundary', 10, negative=False, usb_return=False, boundary_at=('final', 2),
)
positive_return = run_sequence('ten_leaks_positive_modeled_usb_return', 10, negative=False, usb_return=True)
matched_negative = run_sequence('ten_leaks_matched_nop', 10, negative=True, usb_return=True)
nine_leak = run_sequence('nine_leak_mechanism_negative', 9, negative=False, usb_return=True)
early_next = run_sequence(
    'early_next_command_control', 10, negative=False, usb_return=False, stop_at_response=True,
)
cases = [positive_boundary, positive_return, matched_negative, nine_leak, early_next]

positive_leaks = [row for row in positive_boundary['commands'] if row['name'].startswith('leak_')]
positive_wrap = command(positive_boundary, 'wrap')
positive_final = command(positive_boundary, 'final')
return_final = command(positive_return, 'final')
negative_final = command(matched_negative, 'final')
nine_final = command(nine_leak, 'final')
early_wrap = command(early_next, 'wrap')
early_final = command(early_next, 'final')
required_stock = {hex(a) for a in STOCK_ADDRESSES}
post_stage2_stock = {
    hex(a) for a in {OKAY_HELPER, RESPONSE_COMMON, SNPRINTF_WRAPPER, FORMAT_CORE, STRLEN, USB_QUEUE}
}
pre_final_stock = set().union(*(
    set(row['stock_addresses_executed']) for row in positive_boundary['commands'][:-1]
))
payload_end = STAGE2 + len(STAGE2_POSITIVE)
EXPECTED_LEAK_RESPONSE = 'FAILBogus chunk size for chunk type Raw'
EXPECTED_FINAL_SEQUENCE = ['OKAY', EXPECTED_RESPONSE.decode('ascii')]


def response_bytes(row, stage2_arrived=None):
    return [
        call['bytes'] for call in row['queue_calls']
        if stage2_arrived is None or call['stage2_arrived'] == stage2_arrived
    ]


def stack_safe(row):
    return (row['repaired_sp'] == hex(SAFE_SP)
            and row['min_sp'] is not None
            and payload_end <= int(row['min_sp'], 16) <= SAFE_SP
            and not row['stack_overlap_violations'])


checks = {
    'matched_stage2_single_call_site_difference': STAGE2_POSITIVE[:0x1A] == STAGE2_NEGATIVE[:0x1A]
        and STAGE2_POSITIVE[0x1C:] == STAGE2_NEGATIVE[0x1C:],
    'positive_command_count': len(positive_boundary['commands']) == 12
        and len(positive_return['commands']) == 12,
    'positive_leak_alloc_and_fill': all(
        row['alloc_returns'] == [hex(align_up(INITIAL_NODE + i * LEAK_BLOCK + 0xC))]
        and row['fill_stores'] == 0x10 and row['direct_epilogues'] == 1
        for i, row in enumerate(positive_leaks)
    ),
    'positive_leak_heap_transitions': all(
        row['heap_readback']['node_words'] == [hex(SENTINEL), hex(SENTINEL),
                                               hex(INITIAL_SIZE - (i + 1) * LEAK_BLOCK)]
        for i, row in enumerate(positive_leaks)
    ),
    'pre_final_commands_return_after_response': all(
        row['returned'] and row['stop_reason'] == 'returned' and len(row['queue_calls']) == 1
        for row in positive_boundary['commands'][:-1]
    ),
    'pre_final_real_stock_formatter': required_stock.issubset(pre_final_stock)
        and all(response_bytes(row) == [EXPECTED_LEAK_RESPONSE] for row in positive_leaks)
        and response_bytes(positive_wrap) == ['OKAY'],
    'positive_wrap_return': positive_wrap['alloc_returns'] == [hex(0x41E51580)]
        and positive_wrap['returned'],
    'positive_wrap_response_precedes_forging_epilogue': positive_wrap['queue_calls'][0]['common_epilogues_before'] == 0
        and positive_wrap['common_epilogues'] == 1,
    'positive_wrap_forged_node': positive_wrap['heap_readback']['node_words'] == [
        hex(SENTINEL), hex(SENTINEL), hex(FORGED_SIZE)],
    'positive_final_alloc_fill': positive_final['alloc_returns'] == [hex(0x41E51580)]
        and positive_final['fill_stores'] == FINAL_STORES,
    'positive_zero_storage_callbacks': all(row['sink_calls'] == 0 for case in cases for row in case['commands']),
    'positive_epilogue_V': (positive_final['epilogue'] or {}).get('slot_lr') == hex(V),
    'positive_final_response_sequence': all(
        response_bytes(row) == EXPECTED_FINAL_SEQUENCE
        and [call['stage2_arrived'] for call in row['queue_calls']] == [False, True]
        and [call['common_epilogues_before'] for call in row['queue_calls']] == [0, 1]
        for row in (positive_final, return_final)
    ),
    'positive_boundary_response': positive_final['stage2_arrival'] == hex(STAGE2)
        and positive_final['stop_reason'] == 'usb_queue_boundary'
        and response_bytes(positive_final, True) == [EXPECTED_RESPONSE.decode('ascii')]
        and positive_final['queue_calls'][-1]['length'] == len(EXPECTED_RESPONSE)
        and positive_final['queue_calls'][-1]['response_state'] == '0x2'
        and positive_final['halt_reached'] == 0,
    'positive_real_stock_formatter': post_stage2_stock.issubset(
        set(positive_final['post_stage2_stock_addresses'])
    ),
    'positive_modeled_return_halts': return_final['stop_reason'] == 'deliberate_halt'
        and return_final['usb_modeled_returns'] == 2 and return_final['halt_reached'] == 1
        and response_bytes(return_final) == EXPECTED_FINAL_SEQUENCE,
    'positive_stack_writes_bounded': stack_safe(positive_final) and stack_safe(return_final)
        and positive_final['stack_write_count'] > 0 and return_final['stack_write_count'] > 0
        and int(positive_final['stack_write_min'], 16) >= payload_end
        and int(return_final['stack_write_min'], 16) >= payload_end
        and int(positive_final['stack_write_max'], 16) <= SAFE_SP
        and int(return_final['stack_write_max'], 16) <= SAFE_SP,
    'matched_negative_identical_heap_and_fill': heap_signature(matched_negative) == heap_signature(positive_return),
    'matched_negative_halts_without_oracle': negative_final['stage2_arrival'] == hex(STAGE2)
        and response_bytes(negative_final) == ['OKAY']
        and response_bytes(negative_final, True) == []
        and negative_final['halt_reached'] == 1
        and negative_final['stop_reason'] == 'deliberate_halt'
        and hex(RESPONSE_COMMON) not in negative_final['post_stage2_stock_addresses']
        and hex(USB_QUEUE) not in negative_final['post_stage2_stock_addresses']
        and stack_safe(negative_final),
    'nine_leak_final_allocation_fails': nine_final['alloc_returns'] == ['0x0']
        and nine_final['allocation_failure'],
    'nine_leak_no_fill_stage2_or_response': nine_final['fill_stores'] == 0
        and nine_final['stage2_arrival'] is None and nine_final['queue_calls'] == [],
    'early_next_control_skips_wrap_return': early_wrap['stop_reason'] == 'usb_queue_boundary'
        and not early_wrap['returned'] and early_wrap['common_epilogues'] == 0
        and response_bytes(early_wrap) == ['OKAY']
        and early_wrap['heap_readback']['node_words'] != [
            hex(SENTINEL), hex(SENTINEL), hex(FORGED_SIZE)],
    'early_next_control_never_reaches_oracle': early_final['stage2_arrival'] is None
        and early_final['fill_stores'] == FINAL_STORES
        and early_final['common_epilogues'] == 0
        and response_bytes(early_final) == ['OKAY']
        and early_final['stop_reason'] == 'usb_queue_boundary',
    'early_next_control_differs_from_corrected': heap_signature(early_next) != heap_signature(positive_return)
        and early_final['stage2_arrival'] is None
        and return_final['stage2_arrival'] == hex(STAGE2),
    'no_unexpected_storage_or_faults': all(not row['unexpected_sink'] for case in cases for row in case['commands'])
        and all(not case['faults'] for case in cases),
    'no_execution_errors': all(not case['errors'] for case in cases),
}
report = {
    'classification': 'host-only response/command-boundary model with early-next control; not live validation or independent review',
    'host_only': True,
    'device_operation': 'none',
    'physical_execution_proved': False,
    'control_transfer_proved': 'host-emulation-only',
    'command_completion_proved': 'host-emulation-only',
    'live_command_boundary_proved': False,
    'clean_return_proved': False,
    'recovery_after_halt_proved': False,
    'lk_sha256': LK_SHA,
    'register_pre_sha256': REGISTER_SHA,
    'status_pre_sha256': STATUS_SHA,
    'artifacts': {
        'leak': {'length': len(leak_image()), 'sha256': hashlib.sha256(leak_image()).hexdigest()},
        'wrap': {'length': len(wrap_image()), 'sha256': hashlib.sha256(wrap_image()).hexdigest()},
        'stage2_positive': {'length': len(STAGE2_POSITIVE), 'sha256': hashlib.sha256(STAGE2_POSITIVE).hexdigest()},
        'stage2_negative': {'length': len(STAGE2_NEGATIVE), 'sha256': hashlib.sha256(STAGE2_NEGATIVE).hexdigest()},
        'final_positive': {'length': len(final_image() + stage2_bytes(False)),
                           'sha256': hashlib.sha256(final_image() + stage2_bytes(False)).hexdigest()},
        'final_negative': {'length': len(final_image() + stage2_bytes(True)),
                           'sha256': hashlib.sha256(final_image() + stage2_bytes(True)).hexdigest()},
    },
    'oracle': {
        'entry': hex(STAGE2), 'halt': hex(STAGE2_HALT), 'marker': hex(ORACLE_MARKER),
        'safe_sp': hex(SAFE_SP), 'stack_direction': 'down into 0x44fff000..0x45000000',
        'expected_response': EXPECTED_RESPONSE.decode('ascii'),
        'expected_final_response_sequence': EXPECTED_FINAL_SEQUENCE,
        'continuation': 'deliberate infinite-loop halt; clean return and physical recovery are not proved',
    },
    'fixture': {
        'initial_node': hex(INITIAL_NODE), 'initial_size': hex(INITIAL_SIZE),
        'outer_entry': hex(OUTER_ENTRY), 'outer_entry_sp': hex(OUTER_ENTRY_SP),
        'partition_helpers': 'hooked with existing synthetic unlock geometry',
        'response_helpers': 'real stock response/formatter path executes for every command',
        'other_return_only_hooks': 'timer_sample 0x41e11714 and debug_write 0x41e1e7c4; no response helper is stubbed',
        'response_state': 'reset to 1 before each modeled outer-handler invocation; stock response common transitions it to 2',
        'usb_queue': 'positive_boundary stops at final queue 2; positive_return models r0=0 returns; early_next stops at every first response',
        'timer_mmio': '0x10008000 page mapped zero for outer-handler timer sampling at 0x41e115b8/0x41e11620',
        'storage': 'any sink call stops the run and fails the check; none is modeled as succeeding',
    },
    'observation_boundaries': {
        'positive_boundary': 'model pre-final USB returns through parser return; stop at final second queue (stage-2 oracle)',
        'positive_return': 'model every USB-queue return; final emits stock OKAY then OKAYRCP96 before deliberate halt',
        'matched_negative': 'same sequence with blx r3 replaced by nop; stock OKAY only and no post-stage-2 queue call',
        'nine_leak_negative': 'stop at sparse allocation return 0x41e1e200 when memalign returns NULL',
        'early_next': 'stop every command at its first USB queue and start the next without parser return; discriminates the old runner boundary',
    },
    'live_runner_required_behavior': (
        'Do not treat a pre-final response as device completion; require a validated completion mechanism. '
        'Read the exact final sequence OKAY then OKAYRCP96 within one bounded deadline.'
    ),
    'cases': cases,
    'checks': checks,
    'verdict': 'ZERO_CALLBACK_ORACLE_BOUNDARY_MODEL_PASS' if all(checks.values()) else 'ZERO_CALLBACK_ORACLE_NOT_ESTABLISHED',
}
OUT.write_text(json.dumps(report, indent=2) + '\n')
print('CHECKS=' + json.dumps(checks, sort_keys=True))
for case in cases:
    row = command(case, 'final')
    print('CASE', case['name'], 'faults', case['faults'], 'errors', case['errors'])
    print(' FINAL', json.dumps({k: row[k] for k in (
        'alloc_returns', 'fill_stores', 'sink_calls', 'stage2_arrival', 'repaired_sp',
        'min_sp', 'stack_write_count', 'stack_write_min', 'stack_write_max',
        'stack_overlap_violations', 'queue_calls', 'usb_modeled_returns',
        'halt_reached', 'stock_addresses_executed', 'post_stage2_stock_addresses',
        'stop_reason', 'final_pc', 'final_sp')}, sort_keys=True))
print('VERDICT=' + report['verdict'])
print('REPORT=' + str(OUT))
