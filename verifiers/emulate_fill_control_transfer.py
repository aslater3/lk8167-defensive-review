
import hashlib, json, struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_ALL, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UcError
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_FP, UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'

BASE = 0x41E00000
MAP_SIZE = 0x80000
S = 0x41E51560
Z = 0x4845415C
R = 0x41E51580
SENTINEL = 0x41E3C7A8
MAGIC = 0x48454150
BLK_SZ = 0x15BF8
Q = (BLK_SZ + 0x3F) & ~0x3F
EXTENT = ((Q + 0x0C + 3) & ~3) + 0x40
H = S + EXTENT
REMAINING = (Z - EXTENT) & 0xFFFFFFFF
FILL_END = R + (BLK_SZ & ~3)
V = 0x44FFF001
SPARSE_SP = 0x41E67110
EPI = 0x41E1E3B6
DL = 0x44FFF000
OUT = 'generated/lidar-fill-control-transfer-emulation.json'

assert Q == 0x15C00, hex(Q)
assert EXTENT == 0x15C4C, hex(EXTENT)
assert H == 0x41E671AC, hex(H)
assert REMAINING == 0x4843E510, hex(REMAINING)
assert FILL_END == 0x41E67178, hex(FILL_END)

lit_off = struct.unpack('<I', blob[0x41E1EAE4-BASE:0x41E1EAE8-BASE])[0]
GLOBAL = (lit_off + 0x41E1EAB4) & 0xFFFFFFFF
global_in_lk = BASE <= GLOBAL < BASE + 0x4706C
global_mapped = BASE <= GLOBAL < BASE + MAP_SIZE

results = {}
for variant, counter in [('counter0', 0), ('counter1', 1)]:
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    u.mem_map(BASE, MAP_SIZE, UC_PROT_ALL)
    u.mem_write(BASE, blob)
    u.mem_map(DL, 0x1000, UC_PROT_ALL)
    u.mem_write(DL, bytes.fromhex('00bf00bffee7'))
    word = struct.pack('<I', V)
    chunk = word * 1024
    a = R
    while a < FILL_END:
        n = min(len(chunk), FILL_END - a)
        u.mem_write(a, chunk[:n])
        a += n
    u.mem_write(R - 0x0C, struct.pack('<III', MAGIC, S, EXTENT))
    u.mem_write(S, struct.pack('<III', SENTINEL, SENTINEL, Z))
    u.mem_write(H, struct.pack('<III', SENTINEL, SENTINEL, REMAINING))
    if global_mapped:
        u.mem_write(GLOBAL, struct.pack('<I', counter))
    st = {'n': 0, 'hit': None, 'trace': []}
    faults = []
    def hook_code(uc, addr, size, _ud, st=st):
        st['n'] += 1
        if len(st['trace']) < 20000:
            st['trace'].append(addr)
        if DL <= addr < DL + 0x1000:
            st['hit'] = addr
            uc.emu_stop()
    def hook_bad(uc, access, addr, size, value, _ud, faults=faults):
        faults.append({'access': int(access), 'addr': hex(addr), 'size': int(size), 'value': hex(value)})
        return False
    u.hook_add(UC_HOOK_CODE, hook_code)
    u.hook_add(UC_HOOK_MEM_INVALID, hook_bad)
    u.reg_write(UC_ARM_REG_SP, SPARSE_SP)
    u.reg_write(UC_ARM_REG_FP, R)
    for reg in [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10]:
        u.reg_write(reg, 0)
    err = None
    try:
        u.emu_start(EPI | 1, BASE + MAP_SIZE, count=500000)
    except UcError as e:
        err = type(e).__name__ + ': ' + str(e)
    pc = u.reg_read(UC_ARM_REG_PC)
    spv = u.reg_read(UC_ARM_REG_SP)
    lr = u.reg_read(UC_ARM_REG_LR)
    tr = st['trace']
    milestones = {'epilogue': 0x41E1E3B6, 'thunk_1f20a': 0x41E1F20A, 'free_wrapper': 0x41E1EAA8, 'init_191c4': 0x41E191C4, 'free_int_9a8': 0x41E1E9A8, 'free_int_91c': 0x41E1E91C, 'exit_ad8': 0x41E1EAD8, 'exit_ae0': 0x41E1EAE0, 'tail_22058': 0x41E22058}
    ms = {}
    for k, x in milestones.items():
        idx = None
        for i, aa in enumerate(tr):
            if x <= aa < x + 0x40:
                idx = i
                break
        ms[k] = idx
    results[variant] = {'counter_value': counter, 'global_addr': hex(GLOBAL), 'global_in_lk_range': global_in_lk, 'global_mapped': global_mapped, 'instructions': st['n'], 'hit_download': st['hit'] is not None, 'hit_addr': (hex(st['hit']) if st['hit'] is not None else None), 'error': err, 'faults': faults[:20], 'final_pc': hex(pc), 'final_sp': hex(spv), 'final_lr': hex(lr), 'milestones_first_index': ms, 'trace_tail': [hex(x) for x in tr[-40:]]}

hits = [r['hit_download'] for r in results.values()]
if all(hits):
    verdict = 'CONTROL_TRANSFER_TO_V_PROVED'
elif any(hits):
    verdict = 'CONTROL_TRANSFER_TO_V_PARTIAL'
else:
    verdict = 'NO_CONTROL_TRANSFER'
report = {'verifier': 'emulate_fill_control_transfer.py', 'checkpoint': 'RCP-40', 'host_only': True, 'lk_sha256_pinned': LK_SHA, 'device_operation': 'none attempted or authorized', 'physical_execution_proved': False, 'model': {'S': hex(S), 'Z': hex(Z), 'R': hex(R), 'BLK_SZ': hex(BLK_SZ), 'Q': hex(Q), 'EXTENT': hex(EXTENT), 'H': hex(H), 'REMAINING': hex(REMAINING), 'FILL_END': hex(FILL_END), 'V': hex(V), 'SPARSE_SP': hex(SPARSE_SP), 'EPI': hex(EPI), 'GLOBAL': hex(GLOBAL), 'assumptions_I': ['emulation starts at the sparse epilogue with post-fill memory state; the post-fill path from fill-loop exit to epilogue is NOT emulated in this step', 'live r11 (fp) holds the memalign return R at epilogue entry', 'forged-node link fields hold the SENTINEL value and BSS at SENTINEL is zero per the RCP-38 split-write model', 'stack/heap words beyond the modeled ones are zeros', 'free-wrapper counter global initialized per variant']}, 'results': results, 'verdict': verdict, 'control_transfer_proved_host_emulation': verdict == 'CONTROL_TRANSFER_TO_V_PROVED'}
with open(OUT, 'w') as f:
    json.dump(report, f, indent=2)
print('GLOBAL=%#x in_lk=%s mapped=%s' % (GLOBAL, global_in_lk, global_mapped))
for k in ['counter0', 'counter1']:
    r = results[k]
    print('VARIANT %s: instrs=%d hit=%s hit_addr=%s err=%s' % (k, r['instructions'], r['hit_download'], r['hit_addr'], r['error']))
    print('  final_pc=%s final_sp=%s final_lr=%s faults=%d' % (r['final_pc'], r['final_sp'], r['final_lr'], len(r['faults'])))
    print('  milestones=%s' % json.dumps(r['milestones_first_index']))
    print('  trace_tail=%s' % ' '.join(r['trace_tail'][-25:]))
print('VERDICT=' + verdict)
print('EMU_DONE')
