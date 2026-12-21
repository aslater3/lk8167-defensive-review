
import hashlib, json, struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UcError
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
REPORT = './generated/lidar-slot-trace-emulation-v26.json'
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
G = 0x41E3B170
V = 0x44FFF040
LR_RETURN = 0x41E1E353
P2 = 0x44FFF080
STUB = 0x44FFF700
STUB2 = 0x44FFF710
T = 0x44FFF500
ARG = 0xDEADBEEF

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

def disas_range(start, end):
    rows = []
    a = start
    while a < end:
        ins = list(md.disasm(blob[a - BASE:a - BASE + (end - a)], a, count=1))
        if ins:
            i = ins[0]
            rows.append('0x%08x %s %s' % (i.address, i.mnemonic, i.op_str))
            a += i.size
        else:
            rows.append('0x%08x .hword 0x%s' % (a, blob[a - BASE:a - BASE + 2].hex()))
            a += 2
    return rows

def p32(v):
    return struct.pack('<I', v)

sink_head_verbatim = disas_range(SINK, 0x41E13C44)
precb_verbatim = disas_range(PRECB, 0x41E18EC0)

def run(name, g_value=None, fake=None, stubs=None, max_dl_hits=99, stop_at_f1_pop=False):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(BASE, MAP_SIZE)
    uc.mem_write(BASE, blob)
    n = (FILL_END - R) // 4
    uc.mem_write(R, p32(V) * n)
    uc.mem_map(DL, 0x1000)
    uc.mem_write(DL, bytes.fromhex('00bf') * 2048)
    if stubs:
        for a, b in stubs.items():
            uc.mem_write(a, b)
    if g_value is not None:
        uc.mem_write(G, p32(g_value))
    if fake:
        for a, w in fake.items():
            uc.mem_write(a, p32(w))
    uc.reg_write(UC_ARM_REG_R0, V)
    uc.reg_write(UC_ARM_REG_SP, SPARSE_SP)
    uc.reg_write(UC_ARM_REG_LR, LR_RETURN)
    st = {'name': name, 'instrs': 0, 'events': [], 'dl_hits': [], 'fault': None, 'err': None}
    def hook_code(uc, addr, size, user):
        st['instrs'] += 1
        if addr == 0x41E13BFE:
            sp = uc.reg_read(UC_ARM_REG_SP)
            w = struct.unpack('<8I', bytes(uc.mem_read(sp, 32)))
            st['events'].append({'at': 'sink_after_push', 'sp': hex(sp), 'pushed': [hex(x) for x in w], 'saved_lr_slot': hex(sp + 28), 'saved_lr': hex(w[7]), 'slot_in_fill': bool(R <= sp + 28 < FILL_END), 'saved_lr_eq_V': bool(w[7] == V)})
        if addr == 0x41E18E86:
            sp = uc.reg_read(UC_ARM_REG_SP)
            w = struct.unpack('<2I', bytes(uc.mem_read(sp, 8)))
            st['events'].append({'at': 'precb_after_push', 'sp': hex(sp), 'saved_r4': hex(w[0]), 'saved_lr_slot': hex(sp + 4), 'saved_lr': hex(w[1]), 'slot_in_fill': bool(R <= sp + 4 < FILL_END), 'saved_lr_eq_V': bool(w[1] == V)})
        if addr == 0x41E18EAA:
            sp = uc.reg_read(UC_ARM_REG_SP)
            w = struct.unpack('<2I', bytes(uc.mem_read(sp, 8)))
            st['events'].append({'at': 'precb_pop', 'sp': hex(sp), 'popped_r4': hex(w[0]), 'popped_pc': hex(w[1])})
        if addr == 0x41E13C1C:
            sp = uc.reg_read(UC_ARM_REG_SP)
            w = struct.unpack('<5I', bytes(uc.mem_read(sp, 20)))
            st['events'].append({'at': 'f1_pop', 'sp': hex(sp), 'popped': [hex(x) for x in w], 'pc_slot': hex(sp + 16), 'pc_slot_in_fill': bool(R <= sp + 16 < FILL_END), 'popped_pc': hex(w[4]), 'popped_pc_eq_V': bool(w[4] == V)})
            if stop_at_f1_pop:
                uc.emu_stop()
                return
        if DL <= addr < DL_END:
            st['dl_hits'].append({'addr': hex(addr), 'r0': hex(uc.reg_read(UC_ARM_REG_R0)), 'r1': hex(uc.reg_read(UC_ARM_REG_R1)), 'r4': hex(uc.reg_read(UC_ARM_REG_R4)), 'cpsr': hex(uc.reg_read(UC_ARM_REG_CPSR))})
            if len(st['dl_hits']) >= max_dl_hits:
                uc.emu_stop()
                return
    def hook_invalid(uc, access, addr, size, value, user):
        st['fault'] = {'access': access, 'addr': hex(addr), 'size': size}
        return False
    uc.hook_add(UC_HOOK_CODE, hook_code)
    uc.hook_add(UC_HOOK_MEM_INVALID, hook_invalid)
    try:
        uc.emu_start(SINK | 1, BASE + MAP_SIZE, count=100000)
    except UcError as e:
        st['err'] = str(e)
    st['final_pc'] = hex(uc.reg_read(UC_ARM_REG_PC))
    if fake:
        fa = {}
        for a in sorted(fake):
            try:
                fa[hex(a)] = hex(struct.unpack('<I', bytes(uc.mem_read(a, 4)))[0])
            except Exception:
                fa[hex(a)] = 'unreadable'
        st['fake_after'] = fa
    return st

variants = []
variants.append(run('T1_G0_slot_trace'))
fake2 = {P2: 0, P2 + 4: ARG, P2 + 0xC: (STUB | 1), P2 + 0x14: (T | 1)}
variants.append(run('T2_G_controlled_pc_via_sink_blx', g_value=P2, fake=fake2, stubs={STUB: bytes.fromhex('7047')}, max_dl_hits=2))
fake2b = {P2: 0, P2 + 4: ARG, P2 + 0xC: (STUB | 1), P2 + 0x14: (STUB2 | 1)}
variants.append(run('T2b_G_controlled_f1_pop_trace', g_value=P2, fake=fake2b, stubs={STUB: bytes.fromhex('7047'), STUB2: bytes.fromhex('7047')}, stop_at_f1_pop=True))
fake3 = {P2: 1, P2 + 4: ARG, P2 + 0xC: (STUB | 1), P2 + 0x14: (T | 1)}
variants.append(run('T3_G_controlled_flag_set', g_value=P2, fake=fake3, stubs={STUB: bytes.fromhex('7047')}, max_dl_hits=1))

t1, t2, t2b, t3 = variants

def ev(v, at):
    for e in v['events']:
        if e['at'] == at:
            return e
    return None

sink_push_ev = ev(t1, 'sink_after_push')
precb_push_ev = ev(t1, 'precb_after_push')
precb_pop_ev = ev(t1, 'precb_pop')
f1_pop_ev = ev(t2b, 'f1_pop')
contradiction_resolved = bool(sink_push_ev and precb_push_ev and precb_pop_ev and sink_push_ev.get('slot_in_fill') and not sink_push_ev.get('saved_lr_eq_V') and precb_push_ev.get('slot_in_fill') and not precb_push_ev.get('saved_lr_eq_V') and precb_pop_ev.get('popped_pc') in ('0x41e13c0a', '0x41e13c0b'))
f1_pop_negative = bool(f1_pop_ev and f1_pop_ev.get('pc_slot_in_fill') and not f1_pop_ev.get('popped_pc_eq_V'))
t2_hits = t2['dl_hits']
precb_blx_control = bool(len(t2_hits) >= 1 and t2_hits[0]['addr'] == hex(STUB) and t2_hits[0]['r0'] == hex(ARG))
sink_blx_control = bool(len(t2_hits) >= 2 and t2_hits[1]['addr'] == hex(T))
flag_store_ok = bool((t2.get('fake_after') or {}).get(hex(P2)) == '0x1')
t3_hits = t3['dl_hits']
flag_skip_ok = bool(len(t3_hits) >= 1 and t3_hits[0]['addr'] == hex(T))
g_conditional = precb_blx_control and sink_blx_control and flag_store_ok and flag_skip_ok
parts = []
parts.append('PUSH_AFTER_FILL_OVERWRITE_CONFIRMED' if contradiction_resolved else 'PUSH_AFTER_FILL_OVERWRITE_NOT_CONFIRMED')
parts.append('F1_POP_NEGATIVE' if f1_pop_negative else 'F1_POP_NOT_NEGATIVE')
parts.append('PC_CONTROL_CONDITIONAL_ON_G_CONTROL_PROVED_HOST_MODEL' if g_conditional else 'G_CONDITIONAL_PC_CONTROL_NOT_PROVED')
verdict = ' | '.join(parts)

report = {
 'lk_sha256_pinned': LK_SHA,
 'host_only': True,
 'device_operation': 'none attempted or authorized',
 'physical_execution_proved': False,
 'control_transfer_proved': 'host-emulation-only',
 'focused_verification': True,
 'premises_I': [
  'post-fill r0=V at the sink call (caller pin ldr r0,[sp,#0x28] slot 0x41e67138 inside FILL range [0x41e51580,0x41e67178), RCP-47 + RCP-45 fill state)',
  'sink entry sp modeled as 0x41e67110; initial lr modeled as 0x41e1e353 (return into the sink loop after bl 0x41e1e34e)',
  'fill range pre-written with V by host arithmetic before emu_start (fill stores verified RCP-39/RCP-45); pushes during emulation model post-fill frame establishment',
  'BSS zero-modeled except where a variant explicitly writes G=0x41e3b170; the hardware value of *(G) is UNKNOWN',
  'download buffer 0x44fff000..0x45000000 mapped with a Thumb NOP sled plus variant-specific fake struct and stub words'
 ],
 'constants': {'R': hex(R), 'FILL_END': hex(FILL_END), 'SPARSE_SP': hex(SPARSE_SP), 'SINK': hex(SINK), 'PRECB': hex(PRECB), 'G': hex(G), 'V': hex(V), 'LR_RETURN': hex(LR_RETURN), 'P2': hex(P2), 'STUB': hex(STUB), 'STUB2': hex(STUB2), 'T': hex(T), 'ARG': hex(ARG)},
 'sink_head_verbatim': sink_head_verbatim,
 'precb_verbatim': precb_verbatim,
 'variants': variants,
 'checks': {'contradiction_resolved': contradiction_resolved, 'f1_pop_negative': f1_pop_negative, 'precb_blx_control': precb_blx_control, 'sink_blx_control': sink_blx_control, 'flag_store_ok': flag_store_ok, 'flag_skip_ok': flag_skip_ok, 'g_conditional': g_conditional},
 'verdict': verdict
}
Path(REPORT).write_text(json.dumps(report, indent=2))
print('SINK_HEAD=' + json.dumps(sink_head_verbatim))
print('PRECB=' + json.dumps(precb_verbatim))
for v in variants:
    print('VARIANT %s instrs=%d dl_hits=%s fault=%s err=%s final_pc=%s fake_after=%s events=%s' % (v['name'], v['instrs'], json.dumps(v['dl_hits']), json.dumps(v['fault']), v['err'], v['final_pc'], json.dumps(v.get('fake_after')), json.dumps(v['events'])))
print('CHECKS=' + json.dumps(report['checks']))
print('VERDICT=' + verdict)
print('EMU_V26_DONE')
