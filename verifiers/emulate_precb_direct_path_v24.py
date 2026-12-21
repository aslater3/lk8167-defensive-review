
import hashlib, json, struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UcError
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
REPORT = './generated/lidar-precb-direct-path-emulation-v24.json'
DUMP = '<cache>/scratch/v24-precb-direct-path-disas.txt'
NL = chr(10)

blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000
MAP_SIZE = 0x80000
DL = 0x44FFF000
DL_END = 0x45000000
R = 0x41E51580
BLK_SZ = 0x15BF8
FILL_END = R + (BLK_SZ & ~3)
assert FILL_END == 0x41E67178, 'FILL_END drift'
SPARSE_SP = 0x41E67110
SINK = 0x41E13BFC
PRECB = 0x41E18E84
BLX_SITE = 0x41E18E98
CALLER_R0_SLOT = 0x41E67138
assert R <= CALLER_R0_SLOT < FILL_END, 'caller r0 slot not in fill range'
RET_GLOBAL = 0x41E3B170
SINK_LOOP_BL = 0x41E1E34E
LR_RETURN = SINK_LOOP_BL + 5
GX = 0x44FFF0C0

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

def disas_range(start, end):
    rows = []
    a = start
    while a < end:
        code = blob[a - BASE:a - BASE + (end - a)]
        ins = list(md.disasm(code, a, count=1))
        if ins:
            i = ins[0]
            rows.append((i.address, i.mnemonic, i.op_str, i.bytes.hex()))
            a += i.size
        else:
            b2 = blob[a - BASE:a - BASE + 2]
            rows.append((a, '.hword', '0x' + b2.hex(), b2.hex()))
            a += 2
    return rows

def p32(v):
    return struct.pack('<I', v)

PINS = [
    (0x41E13BFE, 'mov', 'r4, r0'),
    (0x41E13C06, 'bl', '#0x41e18e84'),
    (0x41E18E8A, 'ldr', 'r3, [r4]'),
    (0x41E18E92, 'ldr', 'r1, [r3, #0xc]'),
    (0x41E18E96, 'ldr', 'r0, [r3, #4]'),
    (0x41E18E98, 'blx', 'r1'),
    (0x41E18E9A, 'ldr', 'r0, [r4]'),
    (0x41E18E9C, 'movs', 'r4, #1'),
    (0x41E18E9E, 'str', 'r4, [r0]'),
    (0x41E18EAA, 'pop', '{r4, pc}'),
]
pin_rows = []
pins_ok = 0
for a, m, op in PINS:
    ins = list(md.disasm(blob[a - BASE:a - BASE + 8], a, count=1))
    got = (ins[0].mnemonic + ' ' + ins[0].op_str) if ins else None
    ok = bool(ins) and ins[0].mnemonic == m and ins[0].op_str.replace(' ', '').lower() == op.replace(' ', '').lower()
    pin_rows.append({'addr': hex(a), 'expect': m + ' ' + op, 'got': got, 'ok': ok})
    if ok:
        pins_ok += 1
lit = struct.unpack('<I', blob[0x41E18EB0 - BASE:0x41E18EB0 - BASE + 4])[0]
lit_ok = (lit == 0x222C8)

entry_rows = disas_range(SINK, 0x41E13C08)
precb_rows = disas_range(PRECB, 0x41E18EB4)
dump_lines = []
dump_lines.append('=== SINK ENTRY 0x41e13bfc..0x41e13c08 verbatim [O] ===')
for a, m, op, b in entry_rows:
    dump_lines.append('0x%08x  %-8s %-40s %s' % (a, m, op, b))
dump_lines.append('')
dump_lines.append('=== PRE-CALLBACK 0x41e18e84..0x41e18eb4 verbatim [O] ===')
for a, m, op, b in precb_rows:
    dump_lines.append('0x%08x  %-8s %-40s %s' % (a, m, op, b))
dump_lines.append('')
dump_lines.append('=== PINS ===')
for p in pin_rows:
    dump_lines.append(json.dumps(p))
dump_lines.append('literal@0x41e18eb0=0x%x ok=%s' % (lit, lit_ok))
Path(DUMP).write_text(NL.join(dump_lines) + NL)

def run_variant(name, V, struct_words, target, arm_target=False, count_limit=50000, stop_on_dl_hit=True, stop_addrs=None, watch_addr=None, extra_writes=None):
    stop_addrs = stop_addrs or set()
    extra_writes = extra_writes or {}
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(BASE, MAP_SIZE)
    uc.mem_write(BASE, blob)
    n = (FILL_END - R) // 4
    uc.mem_write(R, p32(V) * n)
    uc.mem_map(DL, 0x1000)
    if arm_target:
        sled = bytes.fromhex('0000a0e1') * 1024
    else:
        sled = bytes.fromhex('00bf') * 2048
    uc.mem_write(DL, sled[:0x1000])
    for a, v in struct_words.items():
        uc.mem_write(a, p32(v))
    for a, w in extra_writes.items():
        uc.mem_write(a, w)
    uc.reg_write(UC_ARM_REG_R0, V)
    uc.reg_write(UC_ARM_REG_SP, SPARSE_SP)
    uc.reg_write(UC_ARM_REG_LR, LR_RETURN)
    state = {'name': name, 'V': hex(V), 'target': hex(target), 'instrs': 0, 'precb_reached': False, 'blx_site_reached': False, 'hit': None, 'fault': None, 'stop': None, 'err': None}
    def hook_code(uc, addr, size, user):
        state['instrs'] += 1
        if addr == PRECB:
            state['precb_reached'] = True
        if addr == BLX_SITE:
            state['blx_site_reached'] = True
        if DL <= addr < DL_END and state['hit'] is None:
            state['hit'] = {'addr': hex(addr), 'r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'r1': hex(uc.reg_read(UC_ARM_REG_R1)), 'r3': hex(uc.reg_read(UC_ARM_REG_R3)), 'r4': hex(uc.reg_read(UC_ARM_REG_R4)), 'cpsr': hex(uc.reg_read(UC_ARM_REG_CPSR)), 'thumb': bool(uc.reg_read(UC_ARM_REG_CPSR) & 0x20)}
            if stop_on_dl_hit:
                uc.emu_stop()
                return
        if addr in stop_addrs:
            st = {'addr': hex(addr), 'r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'r1': hex(uc.reg_read(UC_ARM_REG_R1)), 'r3': hex(uc.reg_read(UC_ARM_REG_R3)), 'r4': hex(uc.reg_read(UC_ARM_REG_R4))}
            if watch_addr is not None:
                st['watch_addr'] = hex(watch_addr)
                st['watch_value'] = hex(struct.unpack('<I', bytes(uc.mem_read(watch_addr, 4)))[0])
            state['stop'] = st
            uc.emu_stop()
    def hook_invalid(uc, access, addr, size, value, user):
        state['fault'] = {'access': access, 'addr': hex(addr), 'size': size}
        return False
    uc.hook_add(UC_HOOK_CODE, hook_code)
    uc.hook_add(UC_HOOK_MEM_INVALID, hook_invalid)
    try:
        uc.emu_start(SINK | 1, BASE + MAP_SIZE, count=count_limit)
    except UcError as e:
        state['err'] = str(e)
    state['final_pc'] = hex(uc.reg_read(UC_ARM_REG_PC))
    return state

variants = []
V_A = 0x44FFF040
P2_A = 0x44FFF080
T_A = 0x44FFF500
variants.append(run_variant('A_thumb_target', V_A, {V_A: P2_A, P2_A + 4: 0x41414141, P2_A + 0xC: (T_A | 1)}, T_A))
V_A2 = 0x44FFF040
P2_A2 = 0x44FFF080
T_A2 = 0x44FFF600
variants.append(run_variant('A2_arm_target', V_A2, {V_A2: P2_A2, P2_A2 + 4: 0x42424242, P2_A2 + 0xC: T_A2}, T_A2, arm_target=True))
V_B = 0x44FFF040
variants.append(run_variant('B_guard_null_return', V_B, {V_B: 0}, 0, count_limit=20000, stop_on_dl_hit=False, stop_addrs={0x41E13C14}))
V_C = 0x44FFF040
P2_C = 0x44FFF0A0
variants.append(run_variant('C_flagstore', V_C, {V_C: P2_C, P2_C + 4: 0x43434343, P2_C + 0xC: (GX | 1)}, GX, stop_on_dl_hit=False, stop_addrs={0x41E18EA0}, watch_addr=P2_C, extra_writes={GX: bytes.fromhex('7047')}))

hit_A = variants[0]['hit']
hit_A2 = variants[1]['hit']
stop_C = variants[3]['stop']
flagstore_ok = bool(stop_C) and stop_C.get('watch_value') == '0x1'
proved_pc = (
    pins_ok == len(PINS) and lit_ok
    and hit_A is not None and hit_A.get('addr') == hex(T_A) and hit_A.get('thumb') is True
    and hit_A.get('r3') == hex(P2_A) and hit_A.get('r1') == hex(T_A | 1)
    and variants[0]['precb_reached'] and variants[0]['blx_site_reached']
    and hit_A2 is not None and hit_A2.get('addr') == hex(T_A2) and hit_A2.get('thumb') is False
)
if pins_ok != len(PINS) or not lit_ok:
    verdict = 'PIN_FAIL_DO_NOT_CLAIM'
elif proved_pc:
    verdict = 'PRECB_DIRECT_PC_CONTROL_PROVED_HOST_MODEL'
else:
    verdict = 'PRECB_DIRECT_PATH_NOT_PROVED_HOST_MODEL'

report = {
    'lk_sha256_pinned': LK_SHA,
    'host_only': True,
    'device_operation': 'none attempted or authorized',
    'physical_execution_proved': False,
    'control_transfer_proved': 'host-emulation-only',
    'focused_verification': True,
    'premises_I': [
        'post-fill r0=V at the sink call: caller pin ldr r0,[sp,#0x28] slot 0x41e67138 inside FILL range [0x41e51580,0x41e67178) (RCP-47) plus RCP-45 fill state',
        'sink entry sp modeled as 0x41e67110 (RCP-48 model)',
        'initial lr modeled as 0x41e1e353 (return into sink loop after bl 0x41e1e34e)',
        'fill range pre-written with V by host arithmetic (fill stores verified in RCP-39/RCP-45)',
        'stack/heap words outside the fill range zero-modeled; BSS zero-modeled so pre-callback return global 0x41e3b170 reads as 0 (hardware value unknown)',
    ],
    'pins_ok': pins_ok,
    'pins_total': len(PINS),
    'pin_rows': pin_rows,
    'literal_0x41e18eb0': hex(lit),
    'literal_ok': lit_ok,
    'flagstore_observed': flagstore_ok,
    'variants': variants,
    'verdict': verdict,
}
Path(REPORT).write_text(json.dumps(report, indent=2))
print('PINS_OK=%d OF %d LIT_OK=%s' % (pins_ok, len(PINS), lit_ok))
for v in variants:
    print('VARIANT %s V=%s target=%s precb_reached=%s blx_site_reached=%s hit=%s stop=%s fault=%s instrs=%d final_pc=%s err=%s' % (v['name'], v['V'], v['target'], v['precb_reached'], v['blx_site_reached'], json.dumps(v['hit']), json.dumps(v['stop']), json.dumps(v['fault']), v['instrs'], v['final_pc'], v['err']))
print('FLAGSTORE_OBSERVED=' + str(flagstore_ok))
print('VERDICT=' + verdict)
print('EMU_V24_DONE')
