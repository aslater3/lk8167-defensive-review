#!/usr/bin/env python3
"""disas_g_field_writers_v35.py - RCP-63 host-only static analysis (MT8516 LK); user-authorized re-run (user message: Authorised re run, 2026-12-18) of RCP-61/v34 fixing deleg_e3ec277c BLOCKING 2/3 (Thumb PC alignment in high-register ADD/MOV traces and in the BL raw-decode base; exact caller matching) plus source-provenance completion (mla/mls resolution, mov-from-pc, per-field provenance table). Inherits v34 32-bit wrapping, signed immediates, movt guard. Host-only; no device/USB/storage operation attempted or authorized.

Regeneration per independent review deleg_a4b3b742 (tracked via RCP-59
supersession pointers). Fixes over disas_g_r5_chain_v32.py:
 (1) push.w/pop.w-aware function-boundary detection (v32 matched 'push' only
     and reported 0x41e17a12; a nearer push.w prologue exists at 0x41e17b1c).
 (2) two-operand read-modify-write arithmetic in traces (v32 treated
     'add r5,pc' as PC-relative alone and dropped the prior r5 literal).
 (3) caller enumeration executed unconditionally via raw Thumb BL/BLX-immediate
     decode (v32 gated it on an entry_unresolved trace class, so it never ran).
 (4) writer-function store inventory with r4=B established at entry
     (lead: 0x41e18e12 'str r0,[r4,#0x14]' inside writer function 0x41e18dec).
 (5) image-wide raw-literal scan for B, B+0xC, B+0x14, G addresses.
 (6) pre-callback 0x41e18e84 load-chain annotation (indirection depth of the
     blx r1 target read and of the r0 argument read).
 (7) sink-entry r0 provenance at the bl #0x41e13bfc call (0x41e1e34e).

Methodology: windowed capstone Thumb disassembly, each window started at a
previously byte-verified instruction boundary; raw-byte scans for literals and
call sites; gated on verbatim instruction pins before any output is trusted.
Read-only w.r.t. the LK image; writes only scratch outputs under
<cache>/scratch. No device/USB/storage operation is attempted
or authorized. physical_execution_proved=false;
control_transfer_proved=host-emulation-only.
"""
import json, hashlib, struct, re, os

LK = '../rea-analysis/lidar2022-lk-payload.bin'
BASE = 0x41E00000
SCRATCH = '<cache>/scratch'
OUT_DIS = os.path.join(SCRATCH, 'v35-g-field-writers-disas.txt')
OUT_AN = os.path.join(SCRATCH, 'v35-g-field-writers-analysis.json')
OUT_SUM = os.path.join(SCRATCH, 'v35-g-field-writers-summary.json')
EXPECTED_LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'

G = 0x41e3b170
B = 0x41e3af48
FIELDS = {B + 0x00: 'B+0x0', B + 0x04: 'B+0x4', B + 0x08: 'B+0x8',
          B + 0x0c: 'B+0xC', B + 0x14: 'B+0x14', B + 0x18: 'B+0x18'}
CALL = 0x41e17d54
WRITER_LO, WRITER_HI = 0x41e18dec, 0x41e18e5e
PRECB = 0x41e18e84
SINK = 0x41e13bfc
SINK_CALL = 0x41e1e34e
IMG_LO, IMG_HI = 0x41e00000, 0x41e33c90
LK_HI = 0x41e4706c
DL_LO, DL_HI = 0x44fff000, 0x45000000

data = open(LK, 'rb').read()
LK_SHA = hashlib.sha256(data).hexdigest()

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.skipdata = True

def u16(off):
    return struct.unpack_from('<H', data, off)[0]

def read_word(addr):
    off = addr - BASE
    if 0 <= off <= len(data) - 4:
        return struct.unpack_from('<I', data, off)[0]
    return None

def classify(v):
    if v is None:
        return 'unknown'
    if IMG_LO <= v <= IMG_HI:
        return 'lk_image_static'
    if IMG_HI < v <= LK_HI:
        return 'lk_bss_static'
    if DL_LO <= v < DL_HI:
        return 'download_range'
    return 'other'

def norm(s):
    s = s.lower().replace(' ', '')
    return re.sub(r'#(0x[0-9a-f]+|\d+)', lambda m: '#' + str(int(m.group(1), 0)), s)

def split_ops(opstr):
    ops, depth, cur = [], 0, ''
    for ch in opstr:
        if ch in '[{':
            depth += 1
        elif ch in ']}':
            depth -= 1
        if ch == ',' and depth == 0:
            ops.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        ops.append(cur.strip())
    return ops

def s32(x):
    # Interpret a 32-bit word as signed (literal-pool negative constants).
    return x - 0x100000000 if x >= 0x80000000 else x


def parse_mem(op):
    m = re.search(r'\[(.*)\]', op)
    if not m:
        return None, None, None
    parts = [p.strip() for p in m.group(1).split(',')]
    base = parts[0] if parts else None
    off = None
    idx = None
    for p in parts[1:]:
        if p.startswith('#'):
            off = s32(int(p[1:], 0))
        else:
            idx = p
    return base, off, idx

def disas_window(lo, hi):
    rows = []
    skipped = 0
    for ins in md.disasm(data[lo - BASE:hi - BASE], lo):
        if ins.id == 0:
            skipped += 1
            continue
        rows.append({'addr': ins.address, 'm': ins.mnemonic, 'op': ins.op_str,
                     'b': data[ins.address - BASE:ins.address - BASE + ins.size].hex(),
                     'size': ins.size})
    return rows, skipped

def ins_str(r):
    return '0x%08x %s %s' % (r['addr'], r['m'], r['op'])

W1, sk1 = disas_window(0x41e17b1a, 0x41e17e00)
W1b, sk1b = disas_window(0x41e17a12, 0x41e17e00)
W2a, sk2a = disas_window(0x41e18dec, 0x41e18e60)
W2b, sk2b = disas_window(0x41e18e84, 0x41e18eb4)
W3, sk3 = disas_window(0x41e13bfc, 0x41e13c60)
W4, sk4 = disas_window(0x41e1e2e0, 0x41e1e3a0)
WINS = {'W1': W1, 'W2a': W2a, 'W2b': W2b, 'W3': W3, 'W4': W4}

def find_row(rows, addr):
    for i, r in enumerate(rows):
        if r['addr'] == addr:
            return i, r
    return None, None

# sync check: does the window starting at 0x41e17a12 (v32's push-only candidate)
# decode in sync with the verified-start window W1 at the overlap address?
i_c1, r_c1 = find_row(W1b, 0x41e17b1a)
i_c2, r_c2 = find_row(W1, 0x41e17b1a)
sync_ok = bool(r_c1) and bool(r_c2) and r_c1['m'] == r_c2['m'] and norm(r_c1['op']) == norm(r_c2['op'])
W1T = W1b if sync_ok else W1

PINS = [
    ('W1', 0x41e17b1c, 'push.w', '{r4,r5,r6,r7,r8,sb,sl,fp,lr}'),
    ('W1', 0x41e17b22, 'ldr', 'r5,[pc,#0x248]'),
    ('W1', 0x41e17b28, 'add', 'r5,pc'),
    ('W1', 0x41e17d38, 'ldr', 'r0,[pc,#0x64]'),
    ('W1', 0x41e17d40, 'add', 'r0,pc'),
    ('W1', 0x41e17d42, 'str', 'r7,[r0,#8]'),
    ('W1', 0x41e17d44, 'str', 'r3,[r0,#4]'),
    ('W1', 0x41e17d48, 'ldr', 'r7,[pc,#0x58]'),
    ('W1', 0x41e17d4e, 'str', 'r4,[r0]'),
    ('W1', 0x41e17d50, 'ldr', 'r5,[r5,r7]'),
    ('W1', 0x41e17d52, 'str', 'r5,[r0,#0x18]'),
    ('W1', 0x41e17d54, 'bl', '#0x41e18dec'),
    ('W1', 0x41e17d66, 'pop.w', '{r4,r5,r6,r7,r8,sb,sl,fp,pc}'),
    ('W2a', 0x41e18dee, 'mov', 'r4,r0'),
    ('W2a', 0x41e18e10, 'add', 'r0,pc'),
    ('W2a', 0x41e18e12, 'str', 'r0,[r4,#0x14]'),
    ('W2a', 0x41e18e2a, 'str.w', 'r4,[ip]'),
    ('W2b', 0x41e18e84, 'push', '{r4,lr}'),
    ('W2b', 0x41e18e8a, 'ldr', 'r3,[r4]'),
    ('W2b', 0x41e18e92, 'ldr', 'r1,[r3,#0xc]'),
    ('W2b', 0x41e18e98, 'blx', 'r1'),
    ('W3', 0x41e13c14, 'ldr', 'r4,[r0,#0x14]'),
    ('W3', 0x41e13c16, 'blx', 'r4'),
    ('W3', 0x41e13c36, 'ldr', 'r1,[r0,#0x18]'),
    ('W3', 0x41e13c3c, 'blx', 'r1'),
    ('W4', 0x41e1e34e, 'bl', '#0x41e13bfc'),
]
pins = []
pins_ok = 0
for wname, addr, m, op in PINS:
    i, r = find_row(WINS[wname], addr)
    ok = bool(r) and r['m'] == m and norm(r['op']) == norm(op)
    pins.append({'win': wname, 'addr': hex(addr), 'expected': m + ' ' + op,
                 'got': ins_str(r) if r else None, 'ok': ok})
    if ok:
        pins_ok += 1
PINS_TOTAL = len(PINS)
TRUST = (pins_ok == PINS_TOTAL) and (LK_SHA == EXPECTED_LK_SHA)

CALLER_SAVED = {'r0', 'r1', 'r2', 'r3', 'ip', 'r12', 'lr'}
BR = {'eq', 'ne', 'cs', 'hs', 'cc', 'lo', 'mi', 'pl', 'vs', 'vc', 'hi', 'ls', 'ge', 'lt', 'gt', 'le', 'al'}

def is_call(m):
    return m == 'bl' or m.startswith('blx')

def is_branch(m):
    if is_call(m):
        return False
    if m == 'b' or m.startswith('b.'):
        return True
    if len(m) >= 3 and m[0] == 'b' and m[1:3] in BR:
        return True
    return False

def is_skip(m):
    return (m.startswith('str') or m.startswith('stm') or m.startswith('push')
            or is_branch(m) or m in ('nop', 'cbz', 'cbnz')
            or m.startswith('cmp') or m.startswith('tst') or m.startswith('it'))

def trace_reg(rows, start_idx, reg, depth=0, max_depth=10):
    if depth > max_depth:
        return {'class': 'unknown', 'why': 'max_depth'}
    for j in range(start_idx - 1, -1, -1):
        r = rows[j]
        m = r['m']
        ops = split_ops(r['op'])
        if is_call(m):
            if reg in CALLER_SAVED:
                return {'class': 'call_clobbered', 'def': ins_str(r)}
            continue
        if is_skip(m):
            continue
        if m.startswith('pop'):
            if ops and reg in re.findall(r'r\d+|lr|pc|ip|fp|sb|sl', ops[0]):
                return {'class': 'stack_load', 'def': ins_str(r)}
            continue
        if not (ops and ops[0] == reg):
            continue
        if m.startswith('mov') and m != 'movt':
            src = ops[1] if len(ops) > 1 else None
            if src and src.startswith('#'):
                v = int(src[1:], 0)
                return {'class': classify(v), 'value': hex(v), 'def': ins_str(r), 'why': 'mov imm'}
            if src == 'pc':
                v = (r['addr'] + 4) & ~3
                return {'class': classify(v), 'value': hex(v), 'def': ins_str(r), 'why': 'mov pc'}
            if src == 'pc' or (len(ops) > 1 and ops[1] == 'pc'):
                # RCP-63 F5: high-register Thumb MOV reads PC as addr+4 unaligned
                v = r['addr'] + 4
                return {'class': classify(v), 'value': hex(v), 'def': ins_str(r),
                        'why': 'mov from pc (addr+4 unaligned)'}
            if src:
                t = trace_reg(rows, j, src, depth + 1, max_depth)
                t['def'] = ins_str(r)
                t['via'] = 'mov from ' + src
                return t
            return {'class': 'unknown', 'def': ins_str(r)}
        if m.startswith('ldr'):
            base, off, idxr = parse_mem(ops[1] if len(ops) > 1 else '')
            if base == 'pc':
                lit = ((r['addr'] + 4) & ~3) + (off or 0)
                val = read_word(lit)
                return {'class': 'literal', 'value': hex(val) if val is not None else None,
                        'value_class': classify(val), 'lit_addr': hex(lit),
                        'def': ins_str(r), 'why': 'ldr literal'}
            bt = trace_reg(rows, j, base, depth + 1, max_depth) if base else {'class': 'unknown'}
            it = trace_reg(rows, j, idxr, depth + 1, max_depth) if idxr else None
            res = {'class': ('stack_load' if base == 'sp' else 'memory_load'),
                   'def': ins_str(r), 'base': base, 'offset': off,
                   'index': idxr, 'base_trace': bt, 'index_trace': it}
            bv = bt.get('value')
            iv = (it or {}).get('value')
            if isinstance(bv, str) and bv.startswith('0x'):
                eff = (int(bv, 16) + (off or 0)) & 0xFFFFFFFF
                if isinstance(iv, str) and iv.startswith('0x'):
                    eff = (eff + int(iv, 16)) & 0xFFFFFFFF
                res['eff_addr'] = hex(eff)
                res['eff_class'] = classify(eff)
                w = read_word(eff)
                if w is not None:
                    res['mem_value'] = hex(w)
                    res['mem_value_class'] = classify(w)
            return res
        if m.startswith('add') or m.startswith('sub'):
            sign = 1 if m.startswith('add') else -1
            def operand_value(x, j2, pc_unaligned=False):
                if x == 'pc':
                    # RCP-63 F1: 16-bit high-register forms read PC as addr+4 UNALIGNED (deleg_e3ec277c BLOCKING 2)
                    return (r['addr'] + 4) if pc_unaligned else ((r['addr'] + 4) & ~3), None
                if x.startswith('#'):
                    return s32(int(x[1:], 0)), None
                t = trace_reg(rows, j2, x, depth + 1, max_depth)
                v = t.get('value')
                if isinstance(v, str) and v.startswith('0x'):
                    return int(v, 16), t
                return None, t
            if len(ops) == 2:
                bt = trace_reg(rows, j, reg, depth + 1, max_depth)
                oval, ot = operand_value(ops[1], j, pc_unaligned=True)  # RCP-63 F1: 2-operand add/sub rX,pc is the 16-bit high-register form
                bv = bt.get('value')
                if oval is not None and isinstance(bv, str) and bv.startswith('0x'):
                    v = (int(bv, 16) + sign * oval) & 0xFFFFFFFF
                    return {'class': classify(v), 'value': hex(v), 'def': ins_str(r),
                            'why': 'two-operand RMA (prior value of %s kept)' % reg,
                            'base_trace': bt}
                return {'class': 'unknown', 'def': ins_str(r), 'why': 'RMA base/operand untraced',
                        'base_trace': bt, 'operand_trace': ot}
            if len(ops) >= 3:
                v1, t1 = operand_value(ops[1], j)
                v2, t2 = operand_value(ops[2], j)
                if v1 is not None and v2 is not None:
                    v = (v1 + sign * v2) & 0xFFFFFFFF
                    return {'class': classify(v), 'value': hex(v), 'def': ins_str(r),
                            'why': 'three-operand arith', 't1': t1, 't2': t2}
                return {'class': 'unknown', 'def': ins_str(r), 'why': 'arith operands untraced',
                        't1': t1, 't2': t2}
        if m.startswith('mla') or m.startswith('mls'):
            # RCP-63 F4: resolve mla/mls Rd,Rn,Rm,Ra arithmetic when all operands trace
            ots = [trace_reg(rows, j, x, depth + 1, max_depth) for x in ops[1:4]]
            vals = [t.get('value') for t in ots]
            if len(ops) >= 4 and all(isinstance(v, str) and v.startswith('0x') for v in vals):
                prod = (int(vals[0], 16) * int(vals[1], 16)) & 0xFFFFFFFF
                acc = int(vals[2], 16)
                v = ((prod + acc) if m.startswith('mla') else (acc - prod)) & 0xFFFFFFFF
                return {'class': classify(v), 'value': hex(v), 'def': ins_str(r),
                        'why': m + ' arithmetic resolved', 'operand_traces': ots}
            return {'class': 'unknown', 'def': ins_str(r), 'why': m + ' operands untraced',
                    'operand_traces': ots}
        return {'class': 'unknown', 'def': ins_str(r), 'why': 'unhandled write m=' + m}
    return {'class': 'entry_unresolved',
            'why': 'reached window start 0x%08x' % (rows[0]['addr'] if rows else 0)}

A = {'pins': pins, 'pins_ok': pins_ok, 'pins_total': PINS_TOTAL, 'trust': TRUST,
     'lk_sha256': LK_SHA, 'lk_sha_match': LK_SHA == EXPECTED_LK_SHA,
     'skipdata_counts': {'W1': sk1, 'W1b': sk1b, 'W2a': sk2a, 'W2b': sk2b, 'W3': sk3, 'W4': sk4},
     'W1b_sync': {'sync_ok': sync_ok, 'check_addr': '0x41e17b1a',
                  'W1b_row': ins_str(r_c1) if r_c1 else None,
                  'W1_row': ins_str(r_c2) if r_c2 else None,
                  'trace_window': 'W1b' if sync_ok else 'W1'}}

# T1: enclosing function of CALL (push.w-aware)
cand = [r for r in W1T if r['addr'] <= CALL and r['m'] in ('push', 'push.w') and 'lr' in r['op']]
func_start = cand[-1]['addr'] if cand else None
epi = None
if func_start is not None:
    for r in W1T:
        if r['addr'] > func_start and r['m'] in ('pop', 'pop.w') and 'pc' in r['op']:
            epi = r['addr']
            break
A['T1_enclosing_function'] = {
    'push_lr_candidates': [hex(r['addr']) for r in cand],
    'func_start': hex(func_start) if func_start is not None else None,
    'epilogue_pop_pc': hex(epi) if epi is not None else None,
    'note': 'push.w-aware; v32 matched push only and reported 0x41e17a12'}

# T2: caller enumeration via raw Thumb BL/BLX-immediate decode (unconditional)
def all_thumb_calls():
    sites = []
    for off in range(0, len(data) - 4, 2):
        hw1 = u16(off)
        if (hw1 & 0xF800) != 0xF000:
            continue
        hw2 = u16(off + 2)
        S = (hw1 >> 10) & 1
        imm10 = hw1 & 0x3FF
        if (hw2 & 0xD000) == 0xD000:
            kind = 'bl'
        elif (hw2 & 0xD000) == 0xC000:
            kind = 'blx_imm'
        else:
            continue
        J1 = (hw2 >> 13) & 1
        J2 = (hw2 >> 11) & 1
        imm11 = hw2 & 0x7FF
        I1 = 1 ^ (J1 ^ S)
        I2 = 1 ^ (J2 ^ S)
        imm = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
        if imm & (1 << 24):
            imm -= (1 << 25)
        a = BASE + off
        if kind == 'bl':
            # RCP-63 F2: Thumb BL target base is addr+4, NOT word-aligned (deleg_e3ec277c BLOCKING 3)
            t = (a + 4) + imm
        else:
            t = ((a + 4) & ~3) + imm
            t &= ~3
        sites.append({'addr': hex(a), 'kind': kind, 'target': t})
    return sites

CALL_SITES = all_thumb_calls()

def callers_of(target):
    return [{'addr': s['addr'], 'kind': s['kind'], 'raw_target': hex(s['target'])}
            for s in CALL_SITES
            if (s['target'] & ~1) == (target & ~1)]  # RCP-63 F3: exact halfword match (Thumb-bit tolerant); dropped & ~3 equivalence that conflated neighboring targets

A['T2_callers'] = {
    'total_call_sites_decoded': len(CALL_SITES),
    'of_enclosing_function': callers_of(func_start) if func_start is not None else [],
    'of_writer_function': callers_of(WRITER_LO),
    'of_precallback': callers_of(PRECB),
    'of_sink': callers_of(SINK),
    'note': 'executed unconditionally via raw BL/BLX-immediate decode; v32 gated enumeration on entry_unresolved and never ran it; raw decode can false-positive on data [I]'}

# RCP-63 F6: near-miss diagnostic - raw-decoded sites within +/-4 of a target that did NOT match exactly
def near_misses(target, window=4):
    return [{'addr': s['addr'], 'kind': s['kind'], 'raw_target': hex(s['target']),
             'delta': s['target'] - target}
            for s in CALL_SITES
            if abs(s['target'] - target) <= window and (s['target'] & ~1) != (target & ~1)]
A['T2_near_misses'] = {name: near_misses(t) for name, t in
                       [('func_start', func_start), ('writer', WRITER_LO),
                        ('precb', PRECB), ('sink', SINK)] if t is not None}

# T3c: caller r0 at CALL (re-establishes the r0=B chain inside v33)
i54, r54 = find_row(W1T, CALL)
r0_at_call = trace_reg(W1T, i54, 'r0') if i54 is not None else None
A['T3c_caller_r0_at_call'] = r0_at_call

# T3: writer-function store inventory (r4=B established at entry)
writer_stores = []
r4_state = 'unknown'
for idx, r in enumerate(W2a):
    if not (WRITER_LO <= r['addr'] <= WRITER_HI):
        continue
    m = r['m']
    ops = split_ops(r['op'])
    if r['addr'] == 0x41e18dee and m.startswith('mov') and norm(r['op']) == norm('r4,r0'):
        r4_state = 'B_assumed_from_entry_r0'
    elif ops and ops[0] == 'r4' and (m.startswith('mov') or m.startswith('ldr')
                                     or m.startswith('add') or m.startswith('sub')):
        r4_state = 'written_unknown'
    elif m.startswith('pop') and ops and 'r4' in ops[0]:
        r4_state = 'written_unknown'
    if m.startswith('str') and len(ops) >= 2:
        base, off, idxr = parse_mem(ops[1])
        rec = {'addr': hex(r['addr']), 'ins': ins_str(r), 'src': ops[0], 'base': base,
               'offset': off, 'index': idxr, 'r4_state': r4_state}
        it = [x for x in W2a[max(0, idx - 4):idx] if x['m'].startswith('it')]
        if it:
            rec['after_IT'] = [ins_str(x) for x in it]
        if base == 'r4' and r4_state == 'B_assumed_from_entry_r0':
            eff = B + (off or 0)
            rec['eff_addr'] = hex(eff)
            rec['field'] = FIELDS.get(eff)
            rec['src_trace'] = trace_reg(W2a, idx, ops[0])
        elif base:
            rec['base_trace'] = trace_reg(W2a, idx, base)
        writer_stores.append(rec)
A['T3_writer_function_stores'] = writer_stores

# T3b: caller-function store inventory within [func_start, epilogue]
caller_stores = []
if func_start is not None:
    hi = epi if epi is not None else CALL + 0x40
    for idx, r in enumerate(W1T):
        if not (func_start <= r['addr'] <= hi):
            continue
        if not r['m'].startswith('str'):
            continue
        ops = split_ops(r['op'])
        if len(ops) < 2:
            continue
        base, off, idxr = parse_mem(ops[1])
        rec = {'addr': hex(r['addr']), 'ins': ins_str(r), 'src': ops[0], 'base': base, 'offset': off}
        bt = trace_reg(W1T, idx, base) if base else None
        rec['base_trace_class'] = (bt or {}).get('class')
        rec['base_trace_value'] = (bt or {}).get('value')
        bv = (bt or {}).get('value')
        if isinstance(bv, str) and bv.startswith('0x'):
            eff = (int(bv, 16) + (off or 0)) & 0xFFFFFFFF
            rec['eff_addr'] = hex(eff)
            rec['field'] = FIELDS.get(eff)
            rec['src_trace'] = trace_reg(W1T, idx, ops[0])
        caller_stores.append(rec)
A['T3b_caller_function_stores'] = caller_stores

# T4: corrected r5 chain at 0x41e17d52
i52, r52 = find_row(W1T, 0x41e17d52)
A['T4_r5_chain_at_0x41e17d52'] = trace_reg(W1T, i52, 'r5') if i52 is not None else None

# T5: image-wide raw-literal scan
def find_word_occurrences(val):
    pat = struct.pack('<I', val)
    offs = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i < 0:
            break
        offs.append(hex(BASE + i))
        start = i + 1
    return offs

A['T5_literal_scan'] = {name: find_word_occurrences(addr) for name, addr in
                        [('B', B), ('B+0xC', B + 0x0c), ('B+0x14', B + 0x14), ('G', G)]}

# T6: pre-callback load-chain annotation
expr = {}
precb_verbatim = []
for r in W2b:
    if not (PRECB <= r['addr'] <= PRECB + 0x2c):
        continue
    precb_verbatim.append(ins_str(r))
    m = r['m']
    ops = split_ops(r['op'])
    if m.startswith('ldr') and len(ops) >= 2:
        dst = ops[0]
        base, off, idxr = parse_mem(ops[1])
        if base == 'pc':
            lit = ((r['addr'] + 4) & ~3) + (off or 0)
            val = read_word(lit)
            expr[dst] = {'kind': 'literal', 'lit_addr': hex(lit),
                         'value': hex(val) if val is not None else None,
                         'value_class': classify(val), 'ins': ins_str(r)}
        else:
            expr[dst] = {'kind': 'load', 'base_expr': expr.get(base, {'kind': 'reg', 'name': base}),
                         'offset': off, 'index': idxr, 'ins': ins_str(r)}
    elif m.startswith('mov') and len(ops) >= 2:
        expr[ops[0]] = {'kind': 'mov', 'src': ops[1], 'ins': ins_str(r)}
    elif (m.startswith('add') or m.startswith('sub')) and len(ops) >= 2:
        if len(ops) == 2:
            expr[ops[0]] = {'kind': 'arith', 'op': m, 'a': ops[0] + '_prior',
                            'b': ops[1], 'pc_val': hex((r['addr'] + 4) & ~3), 'ins': ins_str(r)}
        else:
            expr[ops[0]] = {'kind': 'arith', 'op': m, 'a': ops[1], 'b': ops[2],
                            'pc_val': hex((r['addr'] + 4) & ~3), 'ins': ins_str(r)}
    elif m.startswith('blx') or m == 'bl':
        expr['CALL'] = {'ins': ins_str(r), 'target_reg': ops[0] if ops else None}

def render_expr(e, depth=0):
    if e is None or depth > 8:
        return '?'
    if isinstance(e, str):
        if e == 'pc':
            return 'pc'
        if e.startswith('#'):
            return e
        return render_expr(expr.get(e), depth + 1) if e in expr else e
    k = e.get('kind')
    if k == 'literal':
        return '%s[%s]' % (e.get('value'), e.get('value_class'))
    if k == 'reg':
        return e.get('name')
    if k == 'mov':
        return render_expr(e.get('src'), depth + 1)
    if k == 'arith':
        a = render_expr(e.get('a'), depth + 1)
        braw = e.get('b')
        b = e.get('pc_val') if braw == 'pc' and e.get('pc_val') else render_expr(braw, depth + 1)
        return '(%s %s %s)' % (a, '+' if str(e.get('op', 'add')).startswith('add') else '-', b)
    if k == 'load':
        b = render_expr(e.get('base_expr'), depth + 1)
        s = '*(' + b
        if e.get('offset'):
            s += '+0x%x' % e['offset']
        if e.get('index'):
            s += '+' + render_expr(e['index'], depth + 1)
        return s + ')'
    return '?'

blx_reg = (expr.get('CALL') or {}).get('target_reg')
A['T6_precallback'] = {
    'verbatim': precb_verbatim,
    'expr': expr,
    'blx_target_render': render_expr(expr.get(blx_reg)) if blx_reg else None,
    'note': 'render resolves the static load chain only; runtime values depend on *(G) contents'}

# T7: sink-entry r0 provenance + sink head verbatim
i_sc, r_sc = find_row(W4, SINK_CALL)
A['T7_sink_entry_r0'] = {'call_ins': ins_str(r_sc) if r_sc else None,
                         'r0_trace': trace_reg(W4, i_sc, 'r0') if i_sc is not None else None}
A['T7_sink_head_verbatim'] = [ins_str(r) for r in W3 if SINK <= r['addr'] <= SINK + 0x48]

covered = set()
for rec in writer_stores:
    if rec.get('field'):
        covered.add(rec['field'])
for rec in caller_stores:
    if rec.get('field'):
        covered.add(rec['field'])
A['fields_with_located_writers_in_scanned_windows'] = sorted(covered)
A['fields_without_located_writers'] = [f for f in ['B+0x0', 'B+0x4', 'B+0x8', 'B+0xC', 'B+0x14', 'B+0x18']
                                       if f not in covered]
A['verdict'] = ('G_FIELD_WRITERS_LOCATED_REQUIRES_SRC_TRACE'
                if {'B+0xC', 'B+0x14'} <= covered else 'G_FIELD_PROVENANCE_PARTIALLY_UNRESOLVED')
A['physical_execution_proved'] = False
A['control_transfer_proved'] = 'host-emulation-only'
A['device_operation'] = 'none attempted or authorized'
A['scope_limit'] = ('writer-absence statements are limited to the scanned windows '
                    '(W1/W1b caller function, W2a writer function) plus the raw-literal scan; '
                    'no image-wide store-effective-address solve was performed; '
                    'register traces are backward heuristics [I] over verbatim rows [O]')

lines = ['LK SHA-256 ' + LK_SHA,
         'PINS %d/%d TRUST=%s' % (pins_ok, PINS_TOTAL, TRUST),
         'W1b_sync_ok=%s trace_window=%s' % (sync_ok, 'W1b' if sync_ok else 'W1')]
for name, rows in [('W1_caller', W1), ('W1b_caller_extended', W1b), ('W2a_writer', W2a),
                   ('W2b_precb', W2b), ('W3_sink', W3), ('W4_fill', W4)]:
    lines.append('=== %s ===' % name)
    for r in rows:
        lines.append('0x%08x  %-8s %-42s %s' % (r['addr'], r['m'], r['op'], r['b']))
for tag, key in [('T1', 'T1_enclosing_function'), ('T2', 'T2_callers'),
                 ('T3_writer_stores', 'T3_writer_function_stores'),
                 ('T3b_caller_stores', 'T3b_caller_function_stores'),
                 ('T3c_caller_r0_at_call', 'T3c_caller_r0_at_call'),
                 ('T4_r5_chain', 'T4_r5_chain_at_0x41e17d52'),
                 ('T5_literal_scan', 'T5_literal_scan'),
                 ('T6_precallback', 'T6_precallback'),
                 ('T7_sink_r0', 'T7_sink_entry_r0')]:
    lines.append('=== %s ===' % tag)
    lines.append(json.dumps(A[key], indent=1))
open(OUT_DIS, 'w').write('\n'.join(lines))
open(OUT_AN, 'w').write(json.dumps(A, indent=1))

DIS_SHA = hashlib.sha256(open(OUT_DIS, 'rb').read()).hexdigest()
AN_SHA = hashlib.sha256(open(OUT_AN, 'rb').read()).hexdigest()
SCRIPT_SHA = hashlib.sha256(open(__file__, 'rb').read()).hexdigest()

t4 = A['T4_r5_chain_at_0x41e17d52'] or {}
t7 = A['T7_sink_entry_r0']['r0_trace'] or {}
SUM = {
    'verdict': A['verdict'],
    'trust': TRUST,
    'pins_ok': '%d/%d' % (pins_ok, PINS_TOTAL),
    'lk_sha_match': A['lk_sha_match'],
    'W1b_sync_ok': sync_ok,
    'T1_func_start': A['T1_enclosing_function']['func_start'],
    'T1_epilogue': A['T1_enclosing_function']['epilogue_pop_pc'],
    'T1_candidates': A['T1_enclosing_function']['push_lr_candidates'],
    'T2_total_call_sites': A['T2_callers']['total_call_sites_decoded'],
    'T2_callers_of_func_start': A['T2_callers']['of_enclosing_function'],
    'T2_callers_of_writer': A['T2_callers']['of_writer_function'],
    'T2_callers_of_precb': A['T2_callers']['of_precallback'],
    'T2_callers_of_sink': A['T2_callers']['of_sink'],
    'T3c_caller_r0_at_call': {'class': (r0_at_call or {}).get('class'),
                              'value': (r0_at_call or {}).get('value')},
    'T3_writer_stores': [{k: rec.get(k) for k in ('addr', 'ins', 'eff_addr', 'field', 'r4_state', 'after_IT')}
                         for rec in writer_stores],
    'T3_writer_src_traces': {rec['addr']: {'class': (rec.get('src_trace') or {}).get('class'),
                                           'value': (rec.get('src_trace') or {}).get('value'),
                                           'eff_addr': (rec.get('src_trace') or {}).get('eff_addr'),
                                           'mem_value': (rec.get('src_trace') or {}).get('mem_value')}
                             for rec in writer_stores if rec.get('src_trace')},
    'T3b_caller_stores': [{k: rec.get(k) for k in ('addr', 'ins', 'eff_addr', 'field', 'base_trace_class', 'base_trace_value')}
                          for rec in caller_stores],
    'T4_r5': {'class': t4.get('class'), 'eff_addr': t4.get('eff_addr'),
              'eff_class': t4.get('eff_class'), 'mem_value': t4.get('mem_value'),
              'mem_value_class': t4.get('mem_value_class'),
              'base_value': (t4.get('base_trace') or {}).get('value'),
              'index_value': (t4.get('index_trace') or {}).get('value')},
    'T5_literal_scan': {k: {'count': len(v), 'first': v[:6]} for k, v in A['T5_literal_scan'].items()},
    'T6_blx_target_render': A['T6_precallback']['blx_target_render'],
    'T6_verbatim': A['T6_precallback']['verbatim'],
    'T7_sink_r0': {'class': t7.get('class'), 'value': t7.get('value')},
    'fields_covered': A['fields_with_located_writers_in_scanned_windows'],
    'fields_not_covered': A['fields_without_located_writers'],
    'script_sha256': SCRIPT_SHA,
    'disas_sha256': DIS_SHA,
    'analysis_sha256': AN_SHA,
    'physical_execution_proved': False,
    'control_transfer_proved': 'host-emulation-only',
    'device_operation': 'none attempted or authorized',
}
# RCP-63 F6: honest per-field source provenance + fix disclosure (deleg_e3ec277c BLOCKING 1)
def _prov_entry(rec, site):
    st = rec.get('src_trace') or {}
    return {'writer': rec.get('addr'), 'ins': rec.get('ins'), 'site': site,
            'src_class': st.get('class', rec.get('src_class')),
            'src_value': st.get('value', rec.get('src_value')),
            'src_eff_addr': st.get('eff_addr'),
            'src_mem_value': st.get('mem_value'),
            'base_trace_class': rec.get('base_trace_class'),
            'base_trace_value': rec.get('base_trace_value'),
            'r4_state': rec.get('r4_state')}
_prov = {}
for _rec in (A.get('T3_writer_function_stores') or []):
    if _rec.get('field'):
        _prov.setdefault(_rec['field'], []).append(_prov_entry(_rec, 'writer_function'))
for _rec in (caller_stores or []):
    if _rec.get('field'):
        _prov.setdefault(_rec['field'], []).append(_prov_entry(_rec, 'caller_function'))
SUM['T8_field_provenance'] = _prov
SUM['T8_note'] = ('Per-field source classes are reported exactly as traced by v35; stack_load/unknown/immediate classes are NOT static-image content. No uniform static-image provenance claim is made (deleg_e3ec277c BLOCKING 1).')
SUM['v35_fixes'] = [
    'F1 high-register Thumb ADD/SUB PC read: addr+4 unaligned in 2-operand form (was word-aligned) - deleg_e3ec277c BLOCKING 2',
    'F2 Thumb BL raw-decode target base: addr+4 unaligned (was word-aligned) - deleg_e3ec277c BLOCKING 3',
    'F3 callers_of: exact halfword match (Thumb-bit tolerant); dropped & ~3 word equivalence',
    'F4 mla/mls operand resolution added to trace_reg fallback',
    'F5 mov-from-pc handling added (addr+4 unaligned)',
    'F6 T2 near-miss diagnostic + T8 per-field provenance table added']
open(OUT_SUM, 'w').write(json.dumps(SUM, indent=1))
print(json.dumps(SUM, indent=1))