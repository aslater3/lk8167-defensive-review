#!/usr/bin/env python3
"""Guard the zero-callback host chain against ARMv7-A alignment violations.

Run with:
  uv run --with unicorn --with capstone python verify_lidar_zero_callback_alignment.py

No device, USB transport, or storage operation is executed. The historical
zero-callback verifier and report are left unchanged.
"""
import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_ALL, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ, UcError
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
OUT = ROOT / 'generated/zero-callback-real-usb.json'
MANIFEST_PATH = ROOT / 'generated/zero-callback-oracle-manifest.json'
LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'

blob = LK.read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA
manifest = json.loads(MANIFEST_PATH.read_text())
manifest_sha = hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest()
assert manifest['lk_sha256'] == LK_SHA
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


def run_sequence(name, leak_count, negative=False, usb_return=False, boundary_at=None, stop_at_response=False, early_final_at_wrap=False, inject_reset_at_wrap=False, real_usb_queue=False, transport_fault=None):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(BASE, MAP_SIZE, UC_PROT_ALL)
    uc.mem_write(BASE, blob)
    uc.mem_map(DL, 0x1000, UC_PROT_ALL)
    uc.mem_map(ARG, 0x1000, UC_PROT_ALL)
    uc.mem_map(0x10008000, 0x1000, UC_PROT_ALL)  # explicit zeroed timer/MMIO fixture
    uc.mem_map(0x10007000, 0x1000, UC_PROT_ALL)  # WDT register model; writes are recorded
    uc.mem_write(0x41E3B350, p32(0x41E40000))  # real queue request pointer fixture
    uc.mem_write(0x41E3B34C, p32(0))          # real queue write context fixture
    uc.mem_write(0x41E47048, p32(0))          # real queue completion status fixture
    uc.mem_write(0x10007000, p32(1))
    uc.mem_write(ARG, b'unlock\0')
    uc.mem_write(RETURN_SENTINEL, b'\x70\x47\x00\xbf')
    uc.mem_write(G_LIST, struct.pack('<IIII', INITIAL_NODE, INITIAL_SIZE, INITIAL_NODE, INITIAL_NODE))
    uc.mem_write(INITIAL_NODE, struct.pack('<III', SENTINEL, SENTINEL, INITIAL_SIZE))
    uc.mem_write(G_COUNTER, p32(CTR))
    uc.mem_write(CTR, p32(1))

    report = {'name': name, 'leak_count': leak_count, 'negative': negative,
              'usb_return_modeled': usb_return, 'boundary_at': boundary_at,
              'stop_at_response': stop_at_response, 'commands': [], 'faults': [], 'errors': [],
              'early_final_at_wrap': early_final_at_wrap, 'inject_reset_at_wrap': inject_reset_at_wrap,
              'events': [], 'mmio_writes': [], 'alignment_events': [], 'real_usb_queue': real_usb_queue}
    current = None

    def fault_matches(kind):
        return (
            transport_fault is not None
            and current is not None
            and transport_fault.get('command') == current['name']
            and transport_fault.get('queue', 1) == len(current['queue_calls'])
            and transport_fault.get('type') == kind
        )

    def code(uc_, address, size, _ud):
        nonlocal current
        a = address & ~1
        if current is None:
            return
        current['instructions'] += 1
        current['trace_tail'].append(a)
        if len(current['trace_tail']) > 256:
            current['trace_tail'].pop(0)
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
            if current['name'] == 'wrap' and queue_number == 1 and early_final_at_wrap:
                report['events'].append({'event': 'final_download_request_arrived', 'at': 'wrap_okay_queue',
                                         'common_epilogues_before': current['common_epilogues']})
                if inject_reset_at_wrap:
                    report['events'].append({'event': 'external_reset_injected', 'at': 'wrap_okay_queue', 'modeled': True})
                    current['stop_reason'] = 'external_reset_injected'
                    uc_.emu_stop()
                    return
            should_stop = stop_at_response or (current['name'], queue_number) == boundary_at
            if real_usb_queue:
                current['real_queue_entries'] += 1
            elif usb_return or not should_stop:
                current['usb_modeled_returns'] += 1
                uc_.reg_write(UC_ARM_REG_R0, 0)
                uc_.reg_write(UC_ARM_REG_PC, uc_.reg_read(UC_ARM_REG_LR))
            else:
                current['stop_reason'] = 'usb_queue_boundary'
                uc_.emu_stop()
        elif a == 0x41E13030 and real_usb_queue:
            request = uc_.reg_read(UC_ARM_REG_R1)
            length = rd32(uc_, request + 4)
            current['real_usb_writes'].append({
                'request': hex(request), 'buffer': hex(rd32(uc_, request)),
                'length': length, 'callback': hex(rd32(uc_, request + 8)),
            })
            if fault_matches('write_error'):
                report['events'].append({
                    'event': 'transport_write_error_injected',
                    'command': current['name'],
                    'queue_number': len(current['queue_calls']),
                    'modeled': True,
                })
                uc_.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF)
                uc_.reg_write(UC_ARM_REG_PC, uc_.reg_read(UC_ARM_REG_LR))
                return
            uc_.mem_write(request + 4, p32(length))
            uc_.reg_write(UC_ARM_REG_R0, 0)
            uc_.reg_write(UC_ARM_REG_PC, uc_.reg_read(UC_ARM_REG_LR))
        elif a == 0x41E19E44 and real_usb_queue:
            current['real_event_waits'].append(hex(uc_.reg_read(UC_ARM_REG_R0)))
            event_status = -1 if fault_matches('event_error') else 0
            if event_status:
                report['events'].append({
                    'event': 'transport_event_error_injected',
                    'command': current['name'],
                    'queue_number': len(current['queue_calls']),
                    'modeled': True,
                })
            uc_.mem_write(0x41E47048, p32(event_status))
            uc_.reg_write(UC_ARM_REG_R0, 0)
            uc_.reg_write(UC_ARM_REG_PC, uc_.reg_read(UC_ARM_REG_LR))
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
            if current['name'] == 'wrap' and early_final_at_wrap:
                report['events'].append({'event': 'wrap_returned_with_final_request_pending',
                                         'common_epilogues': current['common_epilogues']})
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
        if current is not None and 0x10007000 <= address < 0x10009000:
            report['mmio_writes'].append({
                'command': current['name'], 'address': hex(address), 'size': size,
                'value': hex(value), 'pc': hex(uc_.reg_read(UC_ARM_REG_PC)),
            })
            if address == 0x10007014 and size == 4 and value == 0x1209:
                report['events'].append({'event': 'swrst_write_observed', 'command': current['name']})
                current['stop_reason'] = 'swrst_write_observed'
                uc_.emu_stop()
                return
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

    def alignment_audit(uc_, access, address, size, value, _ud):
        nonlocal current
        alignment = {2: 2, 4: 4, 8: 8}.get(size)
        if alignment is not None and (address & (alignment - 1)):
            if len(report['alignment_events']) < 200:
                report['alignment_events'].append({
                    'command': None if current is None else current['name'],
                    'access': int(access), 'address': hex(address), 'size': int(size),
                    'value': hex(value), 'pc': hex(uc_.reg_read(UC_ARM_REG_PC)),
                    'required_alignment': alignment,
                })
            if current is not None:
                current['stop_reason'] = 'alignment_fault'
            report.setdefault('alignment_faults', []).append({
                'command': None if current is None else current['name'],
                'address': hex(address), 'size': int(size),
                'pc': hex(uc_.reg_read(UC_ARM_REG_PC)),
            })
            uc_.emu_stop()

    uc.hook_add(UC_HOOK_CODE, code)
    uc.hook_add(UC_HOOK_MEM_WRITE, write)
    uc.hook_add(UC_HOOK_MEM_INVALID, invalid)
    uc.hook_add(UC_HOOK_MEM_READ, alignment_audit)
    uc.hook_add(UC_HOOK_MEM_WRITE, alignment_audit)

    commands = [('leak_%02d' % (i + 1), leak_image()) for i in range(leak_count)]
    commands.append(('wrap', wrap_image()))
    commands.append(('final', final_image() + stage2_bytes(negative)))

    for index, (command_name, image) in enumerate(commands):
        if index and not stop_at_response and not report['commands'][-1]['returned']:
            if inject_reset_at_wrap and report['commands'][-1]['stop_reason'] == 'external_reset_injected':
                report['events'].append({'event': 'final_download_not_answered_after_injected_reset',
                                         'command': command_name, 'modeled': True})
                break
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
                   'trace_tail': [], 'stop_reason': 'instruction_limit', 'real_queue_entries': 0, 'real_usb_writes': [], 'real_event_waits': []}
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
        if transport_fault is not None:
            current['response_state_after'] = hex(rd32(uc, RESPONSE_STATE_PTR))
        current = None

    for row in report['commands']:
        row['stock_addresses_executed'] = [hex(a) for a in row['stock_addresses_executed']]
        row['post_stage2_stock_addresses'] = [hex(a) for a in row['post_stage2_stock_addresses']]
        row['trace_tail'] = [hex(a) for a in row['trace_tail']]
        for field in ('min_sp', 'stack_write_min', 'stack_write_max'):
            if row[field] is not None:
                row[field] = hex(row[field])
    report['final_pc'] = hex(uc.reg_read(UC_ARM_REG_PC))
    return report



def command(report, name):
    return next(row for row in report['commands'] if row['name'] == name)


def response_signature(report):
    """Compare semantic effects, excluding the expected queue instruction-count delta."""
    return [
        (row['name'], row['alloc_returns'], row['fill_stores'],
         row['common_epilogues'], row['returned'], row['stage2_arrival'],
         row['stop_reason'],
         [(call['buffer'], call['length'], call['bytes'], call['sp'],
           call['response_state'], call['common_epilogues_before'],
           call['direct_epilogues_before']) for call in row['queue_calls']],
         row['heap_readback'])
        for row in report['commands']
    ]


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


from verify_lidar_x3_alignment import unaligned_ldr_positive_control


def main():
    baseline = run_sequence('baseline_stubbed_queue', 10, usb_return=True)
    real = run_sequence('real_queue', 10, usb_return=True, real_usb_queue=True)
    early_real = run_sequence('early_request_real_queue', 10, usb_return=True,
                              early_final_at_wrap=True, real_usb_queue=True)
    positive_control = unaligned_ldr_positive_control()
    real_final = command(real, 'final')
    early_final = command(early_real, 'final')
    checks = {
        'real_queue_reaches_same_stage2_and_halts': real_final['stage2_arrival'] == hex(STAGE2)
            and real_final['stop_reason'] == 'deliberate_halt',
        'early_real_queue_reaches_same_stage2_and_halts': early_final['stage2_arrival'] == hex(STAGE2)
            and early_final['stop_reason'] == 'deliberate_halt',
        'real_queue_preserves_response_sequence': response_signature(real) == response_signature(baseline),
        'real_queue_preserves_heap_and_fill_effects': all(
            a['heap_readback'] == b['heap_readback'] and a['fill_stores'] == b['fill_stores']
            for a, b in zip(real['commands'], baseline['commands'])),
        'real_queue_executes_write_and_wait_for_every_response': all(
            len(row['real_usb_writes']) == len(row['queue_calls'])
            and len(row['real_event_waits']) == len(row['queue_calls'])
            for row in real['commands']),
        'real_queue_uses_pinned_event': all(
            event == hex(0x41E3C380) for row in real['commands'] for event in row['real_event_waits']),
        'zero_storage_sink_calls': all(row['sink_calls'] == 0 for case in (baseline, real, early_real)
                                        for row in case['commands']),
        'no_alignment_events_or_faults': all(not case['alignment_events'] and not case.get('alignment_faults')
                                              for case in (baseline, real, early_real)),
        'no_unexpected_emulation_faults_or_errors': all(not case['faults'] and not case['errors']
                                                         for case in (baseline, real, early_real)),
        'positive_control_detects_odd_word_read': bool(positive_control['odd_word_events']),
    }
    verdict = ('ZERO_CALLBACK_REAL_USB_QUEUE_PASS__TRANSPORT_STILL_SYNTHETIC'
               if all(checks.values()) else 'ZERO_CALLBACK_REAL_USB_QUEUE_FAIL')
    report = {
        'verifier': 'verify_lidar_zero_callback_real_usb.py',
        'classification': 'host-only guarded chain with real pinned USB queue and synthetic transport completion; not hardware validation',
        'host_only': True, 'device_operation': 'none', 'physical_execution_proved': False,
        'control_transfer_proved': 'host-emulation-only',
        'lk_sha256': LK_SHA,
        'baseline_verifier_sha256': sha256_file(ROOT / 'verify_lidar_zero_callback_alignment.py'),
        'baseline_report_sha256': sha256_file(ROOT / 'generated/zero-callback-alignment-audit.json'),
        'fixture': {
            'request_pointer': '0x41e3b350', 'request': '0x41e40000',
            'write_context_pointer': '0x41e3b34c', 'completion_status': '0x41e47048',
            'event': '0x41e3c380',
            'transport_boundary': '0x41e13030 write and 0x41e19e44 event_wait are hooked; queue 0x41e1ccb4 executes real pinned instructions',
            'runtime_provenance': 'hand-seeded BSS/request/completion state; no exact-unit runtime snapshot',
        },
        'cases': {
            case['name']: {
                'commands': [{'name': row['name'], 'stop_reason': row['stop_reason'],
                              'stage2_arrival': row['stage2_arrival'], 'fill_stores': row['fill_stores'],
                              'queue_calls': len(row['queue_calls']),
                              'real_usb_writes': len(row['real_usb_writes']),
                              'real_event_waits': len(row['real_event_waits']),
                              'real_queue_entries': row['real_queue_entries']} for row in case['commands']],
                'alignment_events': case['alignment_events'], 'faults': case['faults'], 'errors': case['errors'],
            } for case in (baseline, real, early_real)
        },
        'positive_control': positive_control,
        'checks': checks, 'verdict': verdict,
        'boundary': 'Real queue logic is covered, but USB controller/PHY/DMA/interrupt/enumeration and physical completion timing remain unmodeled; the larger heap/frame fixture remains hand-seeded.',
    }
    OUT.write_text(json.dumps(report, indent=2) + '\n')
    print('CHECKS=' + json.dumps(checks, sort_keys=True))
    for name, case in report['cases'].items():
        print('CASE', name, case['commands'][-1])
    print('VERDICT=' + verdict)
    print('REPORT=' + str(OUT))


if __name__ == '__main__':
    main()
