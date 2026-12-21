#!/usr/bin/env python3
"""Guard the RCP-95 real-sink host fixture against alignment violations.

Run with:
  uv run --with unicorn --with capstone python verify_lidar_real_sink_alignment.py

No device, USB transport, or storage operation is executed. This derivative
retains the explicit RCP-95 fixture and does not validate live hardware state.
"""
import hashlib
import json
import struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_ALL, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UcError
from unicorn.arm_const import (
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
)

ROOT = Path(__file__).resolve().parent
LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
OUT = ROOT / 'generated/real-sink-alignment-audit.json'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
V20_SHA = '41d96818154397a0519067c0a918e97a7005d275899b8d1ee4ad71ad75873c54'

blob = LK.read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA
assert hashlib.sha256((ROOT / 'generated/lidar-postfill-path-emulation-v20.json').read_bytes()).hexdigest() == V20_SHA

BASE = 0x41E00000
MAP_SIZE = 0x80000
S = 0x41E51560
Z = 0x4845415C
R = 0x41E51580
MAGIC = 0x48454150
BLK_SZ = 0x15BF8
EXTENT = 0x15C4C
H = 0x41E671AC
REMAINING = 0x4843E510
FILL_END = 0x41E67178
V = 0x44FFF001
SPARSE_SP = 0x41E67110
DL = 0x44FFF000
CTR = 0x41E40000
MEMBER = DL + 0x200
CHUNK = DL + 0x300
G_COUNTER = 0x41E339B0
HEAD = 0x41E3C7A8
B = 0x41E3AF48
ARRAY = 0x41E3AF68
G = 0x41E3B170
G_FALLBACK = 0x41E3B16C
HOST = 0x41E3ADA0
CARD = 0x41E3A508
CONTROLLER = 0x41E3B000
RETAINED = 0x43000000
DYNAMIC = 0x43001000
USER_SECTORS = 0xE90000
DERIVED_LBA = 0xA27FF8
DERIVED_LBA_HIGH = 0x227FF8
OFFSET64 = (V << 32) | V
assert (OFFSET64 >> 9) & 0xFFFFFFFF == DERIVED_LBA
assert (OFFSET64 >> 9) >> 32 == DERIVED_LBA_HIGH
assert DERIVED_LBA < USER_SECTORS

FP = UC_ARM_REG_R11
SL = UC_ARM_REG_R10
SB = UC_ARM_REG_R9
FILL_STORE_ADDR = 0x41E1E324
EPI = 0x41E1E3B6
SINK = 0x41E13BFC
SINK_RETURN = 0x41E13C18
SINK_AFTER_RETURN = 0x41E13C1A
BYTE_WRITER = 0x41E18904
BYTE_WRITER_RETURN = 0x41E18B94
SECTOR_WRAPPER = 0x41E17A12
DISPATCHER = 0x41E16E30
CAPACITY_REJECT = 0x41E16F42
CAPACITY_REJECT_RETURN = 0x41E16F44
CONTROLLER_CALL_SITE = 0x41E16EF2
CONTROLLER_WRITER = 0x41E15708
READ_WRAPPER = 0x41E179EA
BOUNCE_ALLOC = 0x41E188B4
DIV = 0x41E21B54
HELPERS = {
    0x41E1E7D8: 'resp_helper_41e1e7d8',
    0x41E1CDA8: 'err_helper_41e1cda8',
    0x41E1CF54: 'okay_helper_41e1cf54',
}
SLOT_FP = 0x41E67170
SLOT_LR = 0x41E67174
EXPECTED_STORES = (FILL_END - R) // 4
START = 0x41E1E308


def p32(value):
    return struct.pack('<I', value & 0xFFFFFFFF)


def rd32(uc, addr):
    return struct.unpack('<I', bytes(uc.mem_read(addr, 4)))[0]


def u32(addr):
    return struct.unpack_from('<I', blob, addr - BASE)[0]


def s32(addr):
    return struct.unpack_from('<i', blob, addr - BASE)[0]


def add_pc(addr, prior):
    return (prior + addr + 4) & 0xFFFFFFFF


# Shipped-byte fixture controls.
assert add_pc(0x41E163B6, s32(0x41E163C0)) == HOST
assert add_pc(0x41E163CA, s32(0x41E163D4)) == CARD
assert add_pc(0x41E18E10, s32(0x41E18E6C)) == 0x41E18905
assert add_pc(0x41E18E28, s32(0x41E18E74)) == G
assert u32(0x41E33908) == 0x41E17A3B
assert u32(0x41E33944) == 0x41E17A13
assert u32(0x41E33A5C) == 0x41E179EB
assert u32(0x41E33B74) == 0x41E15709


def build(u, capacity, blockdev):
    u.mem_map(BASE, MAP_SIZE, UC_PROT_ALL)
    u.mem_write(BASE, blob)
    u.mem_map(DL, 0x1000, UC_PROT_ALL)
    u.mem_write(DL, bytes.fromhex('00bf') * 2048)
    u.mem_map(RETAINED, 0x1000, UC_PROT_ALL)
    u.mem_map(DYNAMIC, 0x20000, UC_PROT_ALL)

    mh = bytearray(0x20)
    struct.pack_into('<H', mh, 0x0A, 0x0004)
    struct.pack_into('<I', mh, 0x0C, BLK_SZ)
    struct.pack_into('<I', mh, 0x10, 1)
    u.mem_write(MEMBER, bytes(mh))
    u.mem_write(CHUNK, p32(V))
    u.mem_write(SPARSE_SP + 0x10, struct.pack('<II', 0x01900000, 0))
    u.mem_write(SPARSE_SP + 0x28, p32(0x41E40100))
    u.mem_write(SPARSE_SP + 0x2C, p32(0x41E40100))
    u.mem_write(SPARSE_SP + 0x30, p32(0))
    u.mem_write(SPARSE_SP + 0x34, p32(0))

    # RCP-45 allocator/epilogue fixture.
    u.mem_write(R - 0x0C, struct.pack('<III', MAGIC, S, EXTENT))
    u.mem_write(S, struct.pack('<III', 0, 0, Z))
    u.mem_write(H, struct.pack('<III', HEAD, HEAD, REMAINING))
    u.mem_write(HEAD, struct.pack('<III', H, H, 0))
    u.mem_write(G_COUNTER, p32(CTR))
    u.mem_write(CTR, p32(1))

    # Stock initialized block-device state below the fill range.
    u.mem_write(G, p32(B))
    u.mem_write(G_FALLBACK, p32(RETAINED))
    u.mem_write(B + 0x00, p32(1))
    u.mem_write(B + 0x04, p32(0))
    u.mem_write(B + 0x08, p32(ARRAY if blockdev else 0))
    u.mem_write(B + 0x0C, p32(0))
    u.mem_write(B + 0x10, p32(0x41E18BA9))
    u.mem_write(B + 0x14, p32(0x41E18905))
    u.mem_write(B + 0x18, p32(0x41E17A3B))
    u.mem_write(ARRAY + 0x04, p32(0))
    u.mem_write(ARRAY + 0x10, p32(USER_SECTORS))
    u.mem_write(ARRAY + 0x14, p32(0x200))
    u.mem_write(ARRAY + 0x18, bytes([9, 1, 2, 8]))
    u.mem_write(ARRAY + 0x64, p32(0x41E179EB))
    u.mem_write(ARRAY + 0x68, p32(0x41E17A13))

    # Explicit runtime-state fixture; no live card capture is claimed.
    u.mem_write(HOST + 0x10, p32(0x80))
    u.mem_write(HOST + 0x40, p32(0x200))
    u.mem_write(CARD + 0x00, p32(CONTROLLER))
    u.mem_write(CARD + 0x04, p32(capacity))
    u.mem_write(CARD + 0x1C, p32(0))
    u.mem_write(CARD + 0x20, p32(0))
    u.mem_write(CARD + 0xFF, b'\x00')
    u.mem_write(CONTROLLER + 0x40, p32(0))
    u.mem_write(CONTROLLER + 0x7C, p32(0x41E15709))


def run_variant(name, capacity, blockdev=True, controller_error=1):
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    build(u, capacity, blockdev)
    st = {
        'name': name, 'capacity': hex(capacity), 'blockdev': blockdev,
        'controller_error': controller_error, 'n': 0, 'fill_stores': 0,
        'epi': None, 'hit': None, 'calls': [], 'tail': [], 'events': [],
        'read_calls': [], 'bounce_allocs': [], 'controller_calls': [], 'alignment_events': [],
        'capacity_rejections': [], 'byte_writer_returns': [], 'sink_returns': [],
        'sink_after_returns': [], 'response_calls': [], 'faults': [], 'error': None,
    }

    def event(addr, **kwargs):
        st['events'].append({'addr': hex(addr), **kwargs})

    def hook_code(uc, addr, size, _ud):
        a = addr & ~1
        st['n'] += 1
        if a == FILL_STORE_ADDR:
            st['fill_stores'] += 1
        st['tail'].append(a)
        if len(st['tail']) > 100:
            st['tail'].pop(0)
        if a == EPI and st['epi'] is None:
            st['epi'] = {
                'n': st['n'], 'fp_reg': hex(uc.reg_read(FP)),
                'sp': hex(uc.reg_read(UC_ARM_REG_SP)),
                'lr_reg': hex(uc.reg_read(UC_ARM_REG_LR)),
                'slot_fp': hex(rd32(uc, SLOT_FP)), 'slot_lr': hex(rd32(uc, SLOT_LR)),
                'H_words': [hex(rd32(uc, H + 4 * k)) for k in range(3)],
            }
            event(a, **st['epi'])
        if DL <= a < DL + 0x1000:
            st['hit'] = a
            event(a, stop='download')
            uc.emu_stop()
            return
        if a == SINK:
            spv = uc.reg_read(UC_ARM_REG_SP)
            call = {
                'callee': 'sink_41e13bfc', 'n': st['n'],
                'r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'r1': hex(uc.reg_read(UC_ARM_REG_R1)),
                'r2': hex(uc.reg_read(UC_ARM_REG_R2)), 'r3': hex(uc.reg_read(UC_ARM_REG_R3)),
                'lr': hex(uc.reg_read(UC_ARM_REG_LR)), 'arg_sp': hex(rd32(uc, spv)),
                'arg_sp8': hex(rd32(uc, spv + 8)), 'arg_sp12': hex(rd32(uc, spv + 12)),
            }
            st['calls'].append(call)
            event(a, **call)
        elif a == BYTE_WRITER:
            event(a, r0=hex(uc.reg_read(UC_ARM_REG_R0)), r1=hex(uc.reg_read(UC_ARM_REG_R1)),
                  r2=hex(uc.reg_read(UC_ARM_REG_R2)), r3=hex(uc.reg_read(UC_ARM_REG_R3)))
        elif a == SECTOR_WRAPPER:
            event(a, r0=hex(uc.reg_read(UC_ARM_REG_R0)), r1=hex(uc.reg_read(UC_ARM_REG_R1)),
                  r2=hex(uc.reg_read(UC_ARM_REG_R2)), r3=hex(uc.reg_read(UC_ARM_REG_R3)))
        elif a == DISPATCHER:
            event(a, r0=hex(uc.reg_read(UC_ARM_REG_R0)), r1=hex(uc.reg_read(UC_ARM_REG_R1)),
                  r2=hex(uc.reg_read(UC_ARM_REG_R2)), r3=hex(uc.reg_read(UC_ARM_REG_R3)))
        elif a == CAPACITY_REJECT:
            st['capacity_rejections'].append({'pre_r0': hex(uc.reg_read(UC_ARM_REG_R0))})
            event(a, pre_r0=hex(uc.reg_read(UC_ARM_REG_R0)))
        elif a == CAPACITY_REJECT_RETURN:
            st['capacity_rejections'][-1]['return_r0'] = hex(uc.reg_read(UC_ARM_REG_R0))
            event(a, return_r0=hex(uc.reg_read(UC_ARM_REG_R0)))
        elif a == CONTROLLER_CALL_SITE:
            event(a, target=hex(uc.reg_read(UC_ARM_REG_R6)),
                  r0=hex(uc.reg_read(UC_ARM_REG_R0)), r1=hex(uc.reg_read(UC_ARM_REG_R1)),
                  r2=hex(uc.reg_read(UC_ARM_REG_R2)), r3=hex(uc.reg_read(UC_ARM_REG_R3)))
        elif a == CONTROLLER_WRITER:
            call = {'r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'r1': hex(uc.reg_read(UC_ARM_REG_R1)),
                    'r2': hex(uc.reg_read(UC_ARM_REG_R2)), 'r3': hex(uc.reg_read(UC_ARM_REG_R3)),
                    'lr': hex(uc.reg_read(UC_ARM_REG_LR))}
            st['controller_calls'].append(call)
            event(a, **call)
            uc.reg_write(UC_ARM_REG_R0, controller_error)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == READ_WRAPPER:
            call = {'r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'r1': hex(uc.reg_read(UC_ARM_REG_R1)),
                    'r2': hex(uc.reg_read(UC_ARM_REG_R2)), 'r3': hex(uc.reg_read(UC_ARM_REG_R3)),
                    'lr': hex(uc.reg_read(UC_ARM_REG_LR))}
            st['read_calls'].append(call)
            event(a, **call)
            uc.reg_write(UC_ARM_REG_R0, 1)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == BOUNCE_ALLOC:
            call = {'out_ptr': hex(uc.reg_read(UC_ARM_REG_R0)), 'count': hex(uc.reg_read(UC_ARM_REG_R1)),
                    'block_size': hex(uc.reg_read(UC_ARM_REG_R2)), 'lr': hex(uc.reg_read(UC_ARM_REG_LR))}
            st['bounce_allocs'].append(call)
            event(a, **call)
            uc.mem_write(uc.reg_read(UC_ARM_REG_R0), p32(DYNAMIC))
            uc.reg_write(UC_ARM_REG_R0, DYNAMIC)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == BYTE_WRITER_RETURN:
            st['byte_writer_returns'].append(hex(uc.reg_read(UC_ARM_REG_R0)))
            event(a, r0=hex(uc.reg_read(UC_ARM_REG_R0)))
        elif a == SINK_RETURN:
            call = {'r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'r1': hex(uc.reg_read(UC_ARM_REG_R1))}
            st['sink_returns'].append(call)
            event(a, **call)
        elif a == SINK_AFTER_RETURN:
            call = {'r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'r1': hex(uc.reg_read(UC_ARM_REG_R1))}
            st['sink_after_returns'].append(call)
            event(a, **call)
        elif a in HELPERS:
            lr = uc.reg_read(UC_ARM_REG_LR)
            call = {'callee': HELPERS[a], 'n': st['n'], 'r0': hex(uc.reg_read(UC_ARM_REG_R0)),
                    'r1': hex(uc.reg_read(UC_ARM_REG_R1)), 'r2': hex(uc.reg_read(UC_ARM_REG_R2)),
                    'lr': hex(lr)}
            st['calls'].append(call)
            if a == 0x41E1E7D8:
                st['response_calls'].append(call)
            event(a, **call)
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, lr)
        elif a == DIV:
            call = {'callee': 'division_41e21b54', 'n': st['n'], 'r0': hex(uc.reg_read(UC_ARM_REG_R0)),
                    'r1': hex(uc.reg_read(UC_ARM_REG_R1)), 'lr': hex(uc.reg_read(UC_ARM_REG_LR)),
                    'note': 'emulated for real, not skipped'}
            st['calls'].append(call)
            event(a, **call)

    def hook_bad(uc, access, addr, size, value, _ud):
        st['faults'].append({'access': int(access), 'addr': hex(addr), 'size': int(size), 'value': hex(value)})
        return False

    def alignment_audit(uc, access, addr, size, value, _ud):
        alignment = {2: 2, 4: 4, 8: 8}.get(size)
        if alignment is not None and (addr & (alignment - 1)):
            if len(st['alignment_events']) < 200:
                st['alignment_events'].append({'access': int(access), 'addr': hex(addr),
                    'size': int(size), 'value': hex(value), 'pc': hex(uc.reg_read(UC_ARM_REG_PC)),
                    'required_alignment': alignment})
            st.setdefault('alignment_faults', []).append({
                'address': hex(addr), 'size': int(size), 'pc': hex(uc.reg_read(UC_ARM_REG_PC))})
            uc.emu_stop()

    u.hook_add(UC_HOOK_CODE, hook_code)
    u.hook_add(UC_HOOK_MEM_INVALID, hook_bad)
    u.hook_add(UC_HOOK_MEM_READ, alignment_audit)
    u.hook_add(UC_HOOK_MEM_WRITE, alignment_audit)
    u.reg_write(UC_ARM_REG_SP, SPARSE_SP)
    u.reg_write(FP, R)
    u.reg_write(UC_ARM_REG_R4, MEMBER)
    u.reg_write(UC_ARM_REG_R5, 0)
    u.reg_write(UC_ARM_REG_R7, CHUNK)
    u.reg_write(SB, 0)
    for rq in [UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R6, UC_ARM_REG_R8]:
        u.reg_write(rq, 0)
    u.reg_write(UC_ARM_REG_R0, 0)
    u.reg_write(SL, BLK_SZ)
    try:
        u.emu_start(START | 1, BASE + MAP_SIZE, count=500000)
    except UcError as exc:
        st['error'] = f'{type(exc).__name__}: {exc}'
    st['instructions'] = st['n']
    st['expected_fill_stores'] = EXPECTED_STORES
    st['epilogue_reached'] = st['epi'] is not None
    st['hit_download'] = st['hit'] is not None
    st['hit_addr'] = hex(st['hit']) if st['hit'] is not None else None
    st['final_pc'] = hex(u.reg_read(UC_ARM_REG_PC))
    st['final_sp'] = hex(u.reg_read(UC_ARM_REG_SP))
    st['final_lr'] = hex(u.reg_read(UC_ARM_REG_LR))
    st['final_r0'] = hex(u.reg_read(UC_ARM_REG_R0))
    st['final_r1'] = hex(u.reg_read(UC_ARM_REG_R1))
    st['trace_tail'] = [hex(x) for x in st['tail']]
    return st




from verify_lidar_x3_alignment import unaligned_ldr_positive_control

variants = [
    run_variant('attested_capacity', USER_SECTORS),
    run_variant('no_blockdev_negative', USER_SECTORS, blockdev=False),
]
positive_control = unaligned_ldr_positive_control()
summary = {}
for variant in variants:
    summary[variant['name']] = {
        'alignment_event_count': len(variant['alignment_events']),
        'alignment_events': variant['alignment_events'],
        'alignment_faults': variant.get('alignment_faults', []),
        'instructions': variant['instructions'], 'fill_stores': variant['fill_stores'],
        'epilogue_reached': variant['epilogue_reached'], 'hit_download': variant['hit_download'],
        'hit_addr': variant['hit_addr'], 'final_pc': variant['final_pc'],
        'faults': variant['faults'], 'error': variant['error'],
        'sink_calls': variant['calls'],
    }

checks = {
    'real_fill_store_count_all_variants': all(v['fill_stores'] == EXPECTED_STORES for v in variants),
    'all_reach_epilogue_and_download': all(v['epilogue_reached'] and v['hit_download'] for v in variants),
    'real_sink_called': all(any(call.get('callee') == 'sink_41e13bfc' for call in v['calls']) for v in variants),
    'no_alignment_events_or_faults': all(not v['alignment_events'] and not v.get('alignment_faults') for v in variants),
    'no_unexpected_faults_or_errors': all(not v['faults'] and v['error'] is None for v in variants),
    'positive_control_detects_odd_word_read': bool(positive_control['odd_word_events']),
}
verdict = 'REAL_SINK_ALIGNMENT_GUARD_PASS' if all(checks.values()) else 'REAL_SINK_ALIGNMENT_GUARD_FAIL'
report = {
    'verifier': 'verify_lidar_real_sink_alignment.py',
    'classification': 'host-only guarded alignment audit of the RCP-95 real-sink fixture; not hardware validation',
    'host_only': True, 'device_operation': 'none', 'physical_execution_proved': False,
    'control_transfer_proved': 'host-emulation-only', 'lk_sha256': LK_SHA,
    'baseline_report_sha256_reference': '6e26c257f003d92e3142407f30d8c06d308fe316a6f0156c2f077497687f29af',
    'baseline_report_availability': 'historical RCP-95 report referenced by hash; not required for this derivative run',
    'sctlr_alignment_model': 'ARMv7-A Table A3-2; pinned LK startup sets SCTLR.A=1; word LDR/STR and all LDM forms fault when their alignment check fails',
    'guard_scope': 'Stops on unaligned 2/4/8-byte data accesses during emulated execution; byte accesses, instruction fetch, MMU, and physical exception entry are not modeled',
    'fixture_boundary': 'RCP-95 explicit allocator/helper/read/controller fixture retained; live card/controller state and hardware acceptance are not established',
    'cases': summary, 'positive_control': positive_control,
    'checks': checks, 'verdict': verdict,
    'x1_boundary': 'The real-sink host chain survives this guard under its explicit fixture; this does not validate live reachability or physical execution',
}
OUT.write_text(json.dumps(report, indent=2) + '\n')
print('CHECKS=' + json.dumps(checks, sort_keys=True))
for name, case in summary.items():
    print('CASE', name, 'alignment_events', case['alignment_event_count'],
          'epi', case['epilogue_reached'], 'hit', case['hit_addr'], 'error', case['error'])
print('VERDICT=' + verdict)
print('REPORT=' + str(OUT))
