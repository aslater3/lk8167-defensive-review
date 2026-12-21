
import hashlib, json, struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_ALL, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UcError
from unicorn.arm_const import (UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
    UC_ARM_REG_R10, UC_ARM_REG_R11)

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'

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
OUT = 'generated/lidar-postfill-path-emulation-v20.json'

FP = UC_ARM_REG_R11
SL = UC_ARM_REG_R10
SB = UC_ARM_REG_R9

FILL_STORE_ADDR = 0x41E1E324
EPI = 0x41E1E3B6
SINK = 0x41E13BFC
DIV = 0x41E21B54
HELPERS = {0x41E1E7D8: 'resp_helper_41e1e7d8', 0x41E1CDA8: 'err_helper_41e1cda8', 0x41E1CF54: 'okay_helper_41e1cf54'}
SLOT_FP = 0x41E67170
SLOT_LR = 0x41E67174
EXPECTED_STORES = (FILL_END - R) // 4

def rd32(uc, addr):
    return struct.unpack('<I', bytes(uc.mem_read(addr, 4)))[0]

def build(u, postfill):
    u.mem_map(BASE, MAP_SIZE, UC_PROT_ALL)
    u.mem_write(BASE, blob)
    u.mem_map(DL, 0x1000, UC_PROT_ALL)
    u.mem_write(DL, bytes.fromhex('00bf') * 128)
    mh = bytearray(0x20)
    struct.pack_into('<H', mh, 0x0A, 0x0004)
    struct.pack_into('<I', mh, 0x0C, BLK_SZ)
    struct.pack_into('<I', mh, 0x10, 1)
    u.mem_write(MEMBER, bytes(mh))
    u.mem_write(CHUNK, struct.pack('<I', V))
    u.mem_write(SPARSE_SP + 0x10, struct.pack('<II', 0x01900000, 0))
    u.mem_write(SPARSE_SP + 0x28, struct.pack('<I', 0x41E40100))
    u.mem_write(SPARSE_SP + 0x2C, struct.pack('<I', 0x41E40100))
    u.mem_write(SPARSE_SP + 0x30, struct.pack('<I', 0))
    u.mem_write(SPARSE_SP + 0x34, struct.pack('<I', 0))
    u.mem_write(R - 0x0C, struct.pack('<III', MAGIC, S, EXTENT))
    u.mem_write(S, struct.pack('<III', 0, 0, Z))
    u.mem_write(H, struct.pack('<III', HEAD, HEAD, REMAINING))
    u.mem_write(HEAD, struct.pack('<III', H, H, 0))
    u.mem_write(G_COUNTER, struct.pack('<I', CTR))
    u.mem_write(CTR, struct.pack('<I', 1))
    if postfill:
        word = struct.pack('<I', V)
        chunk = word * 1024
        a = R
        while a < FILL_END:
            n = min(len(chunk), FILL_END - a)
            u.mem_write(a, chunk[:n])
            a += n

def run_variant(start, postfill, sink_ret, stop_at_epi, cap):
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    build(u, postfill)
    st = {'n': 0, 'fill_stores': 0, 'epi': None, 'hit': None, 'calls': [], 'tail': []}
    faults = []
    def hook_code(uc, addr, size, _ud):
        a = addr & ~1
        st['n'] += 1
        if a == FILL_STORE_ADDR:
            st['fill_stores'] += 1
        st['tail'].append(a)
        if len(st['tail']) > 80:
            st['tail'].pop(0)
        if a == EPI and st['epi'] is None:
            st['epi'] = {'n': st['n'], 'fp_reg': hex(uc.reg_read(FP)), 'sp': hex(uc.reg_read(UC_ARM_REG_SP)), 'lr_reg': hex(uc.reg_read(UC_ARM_REG_LR)), 'slot_fp': hex(rd32(uc, SLOT_FP)), 'slot_lr': hex(rd32(uc, SLOT_LR)), 'H_words': [hex(rd32(uc, H + 4 * k)) for k in range(3)]}
            if stop_at_epi:
                uc.emu_stop()
                return
        if DL <= a < DL + 0x1000:
            st['hit'] = a
            uc.emu_stop()
            return
        if a == SINK:
            lr = uc.reg_read(UC_ARM_REG_LR)
            spv = uc.reg_read(UC_ARM_REG_SP)
            st['calls'].append({'callee': 'sink_41e13bfc', 'n': st['n'], 'r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'r1': hex(uc.reg_read(UC_ARM_REG_R1)), 'r2': hex(uc.reg_read(UC_ARM_REG_R2)), 'r3': hex(uc.reg_read(UC_ARM_REG_R3)), 'lr': hex(lr), 'arg_sp': hex(rd32(uc, spv)), 'arg_sp8': hex(rd32(uc, spv + 8)), 'arg_sp12': hex(rd32(uc, spv + 12))})
            uc.reg_write(UC_ARM_REG_R0, sink_ret[0])
            uc.reg_write(UC_ARM_REG_R1, sink_ret[1])
            uc.reg_write(UC_ARM_REG_PC, lr)
            return
        if a in HELPERS:
            lr = uc.reg_read(UC_ARM_REG_LR)
            st['calls'].append({'callee': HELPERS[a], 'n': st['n'], 'r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'r1': hex(uc.reg_read(UC_ARM_REG_R1)), 'r2': hex(uc.reg_read(UC_ARM_REG_R2)), 'lr': hex(lr)})
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, lr)
            return
        if a == DIV:
            st['calls'].append({'callee': 'division_41e21b54', 'n': st['n'], 'r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'r1': hex(uc.reg_read(UC_ARM_REG_R1)), 'lr': hex(uc.reg_read(UC_ARM_REG_LR)), 'note': 'emulated for real, not skipped'})
    def hook_bad(uc, access, addr, size, value, _ud):
        faults.append({'access': int(access), 'addr': hex(addr), 'size': int(size), 'value': hex(value)})
        return False
    u.hook_add(UC_HOOK_CODE, hook_code)
    u.hook_add(UC_HOOK_MEM_INVALID, hook_bad)
    u.reg_write(UC_ARM_REG_SP, SPARSE_SP)
    u.reg_write(FP, R)
    u.reg_write(UC_ARM_REG_R4, MEMBER)
    u.reg_write(UC_ARM_REG_R5, 0)
    u.reg_write(UC_ARM_REG_R7, CHUNK)
    u.reg_write(SB, 0)
    for rq in [UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R6, UC_ARM_REG_R8]:
        u.reg_write(rq, 0)
    if start == 0x41E1E32A:
        u.reg_write(UC_ARM_REG_R0, 1)
        u.reg_write(SL, 0)
    else:
        u.reg_write(UC_ARM_REG_R0, 0)
        u.reg_write(SL, BLK_SZ)
    err = None
    try:
        u.emu_start(start | 1, BASE + MAP_SIZE, count=cap)
    except UcError as e:
        err = type(e).__name__ + ': ' + str(e)
    return {'start': hex(start), 'postfill_state': postfill, 'sink_modeled_return': [hex(sink_ret[0]), hex(sink_ret[1])], 'stop_at_epilogue': stop_at_epi, 'instructions': st['n'], 'fill_stores': st['fill_stores'], 'expected_fill_stores': EXPECTED_STORES, 'epilogue_reached': st['epi'] is not None, 'epilogue_state': st['epi'], 'hit_download': st['hit'] is not None, 'hit_addr': (hex(st['hit']) if st['hit'] is not None else None), 'error': err, 'faults': faults[:20], 'final_pc': hex(u.reg_read(UC_ARM_REG_PC)), 'final_sp': hex(u.reg_read(UC_ARM_REG_SP)), 'final_lr': hex(u.reg_read(UC_ARM_REG_LR)), 'callee_calls': st['calls'], 'trace_tail': [hex(x) for x in st['tail']]}

results = {}
results['A_gatefail_epistop'] = run_variant(0x41E1E308, False, (0, 0), True, 2000000)
results['A_gatefail_fullchain'] = run_variant(0x41E1E308, False, (0, 0), False, 500000)
results['B_gatefail_epistop'] = run_variant(0x41E1E32A, True, (0, 0), True, 2000000)
results['B_gatepass'] = run_variant(0x41E1E32A, True, (BLK_SZ, 0), False, 200000)

a1 = results['A_gatefail_epistop']
a2 = results['A_gatefail_fullchain']
b1 = results['B_gatefail_epistop']
b2 = results['B_gatepass']
epi_ok = bool(a1['epilogue_reached'] and b1['epilogue_reached'])
lr_v = bool((a1['epilogue_state'] or {}).get('slot_lr') == hex(V))
chain = bool(a2['hit_download'])
fill_ok = bool(a1['fill_stores'] == EXPECTED_STORES)
parts = []
parts.append('FILL_STORES_MATCH' if fill_ok else 'FILL_STORES_MISMATCH')
parts.append('POSTFILL_REACHES_EPILOGUE_LR_V' if (epi_ok and lr_v) else 'POSTFILL_EPILOGUE_NOT_CONFIRMED')
parts.append('END_TO_END_PC_V' if chain else 'END_TO_END_NOT_CONFIRMED')
verdict = ' | '.join(parts)

report = {'verifier': 'emulate_postfill_path_v20.py', 'checkpoint': 'RCP-45', 'host_only': True, 'lk_sha256_pinned': LK_SHA, 'device_operation': 'none attempted or authorized', 'physical_execution_proved': False, 'control_transfer_proved_host_emulation': bool(chain and epi_ok and lr_v), 'extends': 'RCP-41 epilogue-start emulation to a continuous run from the fill-handler entry 0x41e1e308 under the RCP-44 route map', 'model': {'R': hex(R), 'BLK_SZ': hex(BLK_SZ), 'FILL_END': hex(FILL_END), 'V': hex(V), 'H': hex(H), 'SPARSE_SP': hex(SPARSE_SP), 'MEMBER': hex(MEMBER), 'CHUNK': hex(CHUNK), 'G_COUNTER': hex(G_COUNTER), 'HEAD': hex(HEAD), 'CTR': hex(CTR), 'start_points': ['0x41e1e308 validated FILL-chunk path entry (chunk-header validation 0x41e1e2f8..0x41e1e306 not emulated)', '0x41e1e32a fill-loop exit'], 'assumptions_I': ['sink 0x41e13bfc hooked with modeled 64-bit return (gate-fail r0:r1=0:0, gate-pass r0:r1=blk_sz:0); real sink behavior with r0=V UNVERIFIED', 'helpers 0x41e1e7d8 / 0x41e1cda8 / 0x41e1cf54 hooked-skipped with r0=0 (fastboot response and hardware state absent from host model)', 'register contract from RCP-44 route map: fp=R, r4=modeled member header (blk_sz at +0xc, total_blks=1 at +0x10), r7=modeled chunk cursor holding fill word V, sl=blk_sz, r5=0', 'counter global *(0x41e339b0) overwritten with modeled CTR=0x41e40000 value 1 per RCP-41', 'partition-size gate units OPEN; total_blks=1 modeled', 'division callee 0x41e21b54 emulated for real in variant A']}, 'results': results, 'verdict': verdict}
with open(OUT, 'w') as f:
    json.dump(report, f, indent=2)

for k in ['A_gatefail_epistop', 'A_gatefail_fullchain', 'B_gatefail_epistop', 'B_gatepass']:
    r = results[k]
    print('VARIANT %s: instrs=%d fill_stores=%d epi=%s hit=%s hit_addr=%s err=%s' % (k, r['instructions'], r['fill_stores'], r['epilogue_reached'], r['hit_download'], r['hit_addr'], r['error']))
    print('  final_pc=%s final_lr=%s faults=%d' % (r['final_pc'], r['final_lr'], len(r['faults'])))
    if r['epilogue_state']:
        print('  epi_state=%s' % json.dumps(r['epilogue_state']))
    print('  calls=%s' % json.dumps(r['callee_calls']))
    print('  tail=%s' % ' '.join(r['trace_tail'][-20:]))
print('VERDICT=' + verdict)
print('EMU_V20_DONE')
