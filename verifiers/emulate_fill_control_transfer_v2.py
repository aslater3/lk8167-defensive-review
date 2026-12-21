
import hashlib, json, struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_ALL, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UcError
from unicorn.arm_const import (UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_LR,
                               UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                               UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                               UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11)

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
CTR = 0x41E40000
OUT = 'generated/lidar-fill-control-transfer-emulation-v2.json'

def thumb_pc(a):
    return (a + 4) & ~2

def lit_at(addr):
    return struct.unpack('<I', blob[addr - BASE:addr - BASE + 4])[0]

G_COUNTER = (lit_at(0x41E1EAE4) + thumb_pc(0x41E1EAB0)) & 0xFFFFFFFF
G_LIST = (lit_at(0x41E1E9A0) + thumb_pc(0x41E1E920)) & 0xFFFFFFFF
HEAD = (G_LIST + 8) & 0xFFFFFFFF
G_MERGE_ALIGNED = (lit_at(0x41E1E9A4) + thumb_pc(0x41E1E952) + 8) & 0xFFFFFFFF
G_MERGE_RAW = (lit_at(0x41E1E9A4) + (0x41E1E952 + 4) + 8) & 0xFFFFFFFF

assert Q == 0x15C00, hex(Q)
assert EXTENT == 0x15C4C, hex(EXTENT)
assert H == 0x41E671AC, hex(H)
assert REMAINING == 0x4843E510, hex(REMAINING)
assert FILL_END == 0x41E67178, hex(FILL_END)

head_in_map = BASE <= HEAD < BASE + MAP_SIZE
counter_in_map = BASE <= G_COUNTER < BASE + MAP_SIZE

cross = {
    'G_COUNTER': hex(G_COUNTER),
    'G_LIST': hex(G_LIST),
    'HEAD': hex(HEAD),
    'G_MERGE_aligned_pc_base': hex(G_MERGE_ALIGNED),
    'G_MERGE_raw_pc_base': hex(G_MERGE_RAW),
    'HEAD_equals_SENTINEL': HEAD == SENTINEL,
    'G_MERGE_aligned_equals_HEAD': G_MERGE_ALIGNED == HEAD,
    'G_MERGE_raw_equals_HEAD': G_MERGE_RAW == HEAD,
    'G_COUNTER_in_file_image': BASE <= G_COUNTER < BASE + len(blob),
    'HEAD_in_map': head_in_map,
    'G_COUNTER_in_map': counter_in_map,
}

results = {}
for variant, counter in [('counter0', 0), ('counter1', 1), ('counter2', 2)]:
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    u.mem_map(BASE, MAP_SIZE, UC_PROT_ALL)
    u.mem_write(BASE, blob)
    u.mem_map(DL, 0x1000, UC_PROT_ALL)
    u.mem_write(DL, bytes.fromhex('00bf00bf00bf00bf'))
    word = struct.pack('<I', V)
    chunk = word * 1024
    a = R
    while a < FILL_END:
        n = min(len(chunk), FILL_END - a)
        u.mem_write(a, chunk[:n])
        a += n
    u.mem_write(R - 0x0C, struct.pack('<III', MAGIC, S, EXTENT))
    u.mem_write(S, struct.pack('<III', 0, 0, Z))
    u.mem_write(H, struct.pack('<III', HEAD, HEAD, REMAINING))
    if head_in_map:
        u.mem_write(HEAD, struct.pack('<III', H, H, 0))
    if counter_in_map:
        u.mem_write(G_COUNTER, struct.pack('<I', CTR))
        u.mem_write(CTR, struct.pack('<I', counter))
    st = {'n': 0, 'hit': None, 'trace': []}
    faults = []
    def hook_code(uc, addr, size, _ud, st=st):
        st['n'] += 1
        if len(st['trace']) < 50000:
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
    u.reg_write(UC_ARM_REG_R11, R)
    for rq in [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
               UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
               UC_ARM_REG_R10]:
        u.reg_write(rq, 0)
    err = None
    try:
        u.emu_start(EPI | 1, BASE + MAP_SIZE, count=2000000)
    except UcError as e:
        err = type(e).__name__ + ': ' + str(e)
    pc = u.reg_read(UC_ARM_REG_PC)
    spv = u.reg_read(UC_ARM_REG_SP)
    lr = u.reg_read(UC_ARM_REG_LR)
    tr = st['trace']
    milestones = {'epilogue': 0x41E1E3B6, 'thunk_1f20a': 0x41E1F20A, 'free_wrapper': 0x41E1EAA8,
                  'init_191c4': 0x41E191C4, 'setsize_9a8': 0x41E1E9A8, 'insert_91c': 0x41E1E91C,
                  'merge_94e': 0x41E1E94E, 'exit_ad8': 0x41E1EAD8, 'exit_ae0_pop_pc': 0x41E1EAE0,
                  'tail_22058': 0x41E22058}
    ms = {}
    for k, x in milestones.items():
        idx = None
        for i, aa in enumerate(tr):
            if x <= aa < x + 0x40:
                idx = i
                break
        ms[k] = idx
    post = {}
    try:
        post['S_size_after'] = hex(struct.unpack('<I', bytes(u.mem_read(S + 8, 4)))[0])
        post['S_next_after'] = hex(struct.unpack('<I', bytes(u.mem_read(S + 4, 4)))[0])
        post['head_prev_after'] = hex(struct.unpack('<I', bytes(u.mem_read(HEAD, 4)))[0])
        post['head_next_after'] = hex(struct.unpack('<I', bytes(u.mem_read(HEAD + 4, 4)))[0])
        post['counter_after'] = hex(struct.unpack('<I', bytes(u.mem_read(CTR, 4)))[0])
        post['H_prev_after'] = hex(struct.unpack('<I', bytes(u.mem_read(H, 4)))[0])
        post['H_next_after'] = hex(struct.unpack('<I', bytes(u.mem_read(H + 4, 4)))[0])
    except Exception as e:
        post['readback_error'] = str(e)
    results[variant] = {'counter_value': counter, 'instructions': st['n'],
                        'hit_download': st['hit'] is not None,
                        'hit_addr': (hex(st['hit']) if st['hit'] is not None else None),
                        'error': err, 'faults': faults[:20],
                        'final_pc': hex(pc), 'final_sp': hex(spv), 'final_lr': hex(lr),
                        'milestones_first_index': ms,
                        'trace_tail': [hex(x) for x in tr[-40:]],
                        'post_state': post}

hits = {k: r['hit_download'] for k, r in results.items()}
if all(hits.values()):
    verdict = 'CONTROL_TRANSFER_TO_V_PROVED_ALL_VARIANTS'
elif hits.get('counter1') and hits.get('counter2'):
    verdict = 'CONTROL_TRANSFER_TO_V_PROVED_NONZERO_COUNTER'
elif any(hits.values()):
    verdict = 'CONTROL_TRANSFER_TO_V_PARTIAL'
else:
    verdict = 'NO_CONTROL_TRANSFER'

report = {
    'verifier': 'emulate_fill_control_transfer_v2.py',
    'checkpoint': 'RCP-41',
    'host_only': True,
    'lk_sha256_pinned': LK_SHA,
    'device_operation': 'none attempted or authorized',
    'physical_execution_proved': False,
    'corrects': 'RCP-40 v1 model error: the free-wrapper global holds a POINTER to a counter struct; v1 wrote the raw counter value there, so ldr r2,[r3] dereferenced 0/1 and faulted at 0x41e1eab4',
    'global_cross_checks': cross,
    'model': {'S': hex(S), 'Z': hex(Z), 'R': hex(R), 'BLK_SZ': hex(BLK_SZ), 'Q': hex(Q),
              'EXTENT': hex(EXTENT), 'H': hex(H), 'REMAINING': hex(REMAINING),
              'FILL_END': hex(FILL_END), 'V': hex(V), 'SPARSE_SP': hex(SPARSE_SP),
              'EPI': hex(EPI), 'G_COUNTER': hex(G_COUNTER), 'G_LIST': hex(G_LIST),
              'HEAD': hex(HEAD), 'CTR': hex(CTR),
              'node_layout_I': 'free-list node = {prev@+0, next@+4, size@+8}; head sentinel node at G_LIST+8; first node = *(G_LIST+0xc); derived from the insert/walk/coalesce instruction pattern at 0x41e1e91c..0x41e1e980',
              'pc_read_note_I': 'Thumb PC-read bit1 ambiguity (add r4,pc at 0x41e1e952, addr+4=0x41e1e956 has bit1 set) affects only the G_MERGE cross-check; G_COUNTER and G_LIST bases are 4-aligned and unambiguous; the emulated code computes its own compare value under Unicorn PC semantics',
              'assumptions_I': [
                  'emulation starts AT the sparse epilogue with post-fill memory state; the post-fill path from fill-loop exit to the epilogue is NOT emulated',
                  'live r11 (fp) holds the memalign return R at epilogue entry (v16 scan: only writer of fp in the sparse window is mov fp,r0 at 0x41e1e200)',
                  'post-split free list modeled as head node at HEAD with sole remainder node H (links HEAD/HEAD, size REMAINING); allocated node S links zeroed per the malloc-side zeroing at 0x41e1ea14..0x41e1ea1a',
                  'counter struct modeled at CTR (mapped zero region beyond the file image); real device location unknown',
                  'stack/heap words beyond the modeled ones are zeros']},
    'results': results,
    'verdict': verdict,
    'control_transfer_proved_host_emulation': verdict.startswith('CONTROL_TRANSFER_TO_V_PROVED')}
with open(OUT, 'w') as f:
    json.dump(report, f, indent=2)
print('CROSS ' + json.dumps(cross))
for k in ['counter0', 'counter1', 'counter2']:
    r = results[k]
    print('VARIANT %s: instrs=%d hit=%s hit_addr=%s err=%s' % (k, r['instructions'], r['hit_download'], r['hit_addr'], r['error']))
    print('  final_pc=%s final_sp=%s final_lr=%s faults=%d' % (r['final_pc'], r['final_sp'], r['final_lr'], len(r['faults'])))
    print('  milestones=%s' % json.dumps(r['milestones_first_index']))
    print('  post=%s' % json.dumps(r['post_state']))
    print('  trace_tail=%s' % ' '.join(r['trace_tail'][-25:]))
print('VERDICT=' + verdict)
print('EMU_V2_DONE')
