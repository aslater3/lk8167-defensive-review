#!/usr/bin/env python3
# disas_g_field_writers_v37.py - forward-dataflow image-wide store-EA solve
# for the B+0xC (0x41e3af54) writer (MT8516 LK). Host-only; no device I/O.
#
# Successor to v36 (RCP-66; verdict SUPERSEDED by RCP-67 after positive-control
# failure: v36 backward tracing read 2-op 'add rD, pc' as rD = pc, discarding
# the accumulator operand, and could not see entry-argument facts). v37
# simulates FORWARD from every direct-call-target function entry with
# established seeds. A positive control MUST relocate every known writer
# before any B+0xC negative is recorded; instruction pins and independent
# literal+pc arithmetic must also pass.
import hashlib, json, re, struct
from collections import deque
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

LK = '../rea-analysis/lidar2022-lk-payload.bin'
BASE = 0x41E00000
EXPECTED_LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
IMG_LO, IMG_HI = 0x41e00000, 0x41e33c90
G = 0x41e3b170
B = 0x41e3af48
TARGET = B + 0xC
SCRATCH = '<cache>/scratch'
OUT_TXT = SCRATCH + '/v37-g-field-writers-disas.txt'
OUT_JSON = SCRATCH + '/v37-g-field-writers-analysis.json'
OUT_SUM = SCRATCH + '/v37-g-field-writers-summary.json'
NL = chr(10)

FIELDS = {B + o: 'B+0x%02X' % o for o in (0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18)}
WATCH = dict(FIELDS)
WATCH[G] = 'G'

raw = open(LK, 'rb').read()
lk_sha = hashlib.sha256(raw).hexdigest()
LK_OK = (lk_sha == EXPECTED_LK_SHA)

def read_word(addr):
    off = addr - BASE
    if 0 <= off <= len(raw) - 4:
        return struct.unpack_from('<I', raw, off)[0]
    return None

def in_image(a):
    return IMG_LO <= a < IMG_HI

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
md.skipdata = True

rows = []
odd_rows = 0
a = IMG_LO
while a < IMG_HI - 1:
    off = a - BASE
    ins = None
    for i in md.disasm(raw[off:off + 4], a, count=1):
        ins = i
        break
    if ins is None or ins.size < 2:
        a += 2
        continue
    if a % 2:
        odd_rows += 1
    rows.append({'addr': a, 'm': ins.mnemonic, 'op': ins.op_str, 'size': ins.size})
    a += ins.size

row_index = {}
for i, r in enumerate(rows):
    if r['addr'] % 2 == 0:
        row_index.setdefault(r['addr'], i)

def row_at(addr):
    if addr % 2:
        return None
    i = row_index.get(addr)
    return rows[i] if i is not None else None

def ins_str(r):
    return '0x%08x: %s %s' % (r['addr'], r['m'], r['op'])

REGS = ['r0','r1','r2','r3','r4','r5','r6','r7','r8','r9','r10','r11','r12','lr']
ALLREGS = REGS + ['sp']
ALIAS = {'sb':'r9','sl':'r10','fp':'r11','ip':'r12'}
CONDS = {'eq','ne','cs','hs','cc','lo','mi','pl','vs','vc','hi','ls','ge','lt','gt','le','al'}

def nreg(x):
    x = x.strip()
    return ALIAS.get(x, x)

def split_ops(opstr):
    out, cur, depth = [], '', 0
    for ch in opstr:
        if ch == '[':
            depth += 1
        elif ch == ']':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out

MEM_RE = re.compile(r'^\[([a-z0-9]+)(?:,\s*([^\]]+))?\]!?$')

def parse_mem(op):
    m = MEM_RE.match(op.strip())
    if not m:
        return None
    base = nreg(m.group(1))
    inner = (m.group(2) or '').strip()
    imm = 0
    reg_off = None
    if inner:
        if inner.startswith('#'):
            try:
                imm = int(inner[1:], 0)
            except ValueError:
                return None
        else:
            reg_off = nreg(inner)
    return {'base': base, 'imm': imm, 'reg_off': reg_off, 'wb': op.strip().endswith('!]')}

def is_cond_branch(bm):
    if bm in ('cbz', 'cbnz'):
        return True
    return bm.startswith('b') and len(bm) > 1 and bm[1:] in CONDS

def branch_target(r, ops):
    for o in reversed(ops):
        if o.startswith('#'):
            try:
                tv = int(o[1:], 0)
            except ValueError:
                return None
            if in_image(tv):
                return tv
            if 0 < tv < 0x1000000:
                t = (r['addr'] + 4 + tv) & 0xFFFFFFFF
                return t if in_image(t) else None
            return None
    return None

def arith(bm, x, y):
    if isinstance(x, int) and isinstance(y, int):
        if bm.startswith('add') or bm.startswith('adc'):
            return (x + y) & 0xFFFFFFFF
        if bm.startswith('sub') or bm.startswith('sbc'):
            return (x - y) & 0xFFFFFFFF
        if bm.startswith('rsb'):
            return (y - x) & 0xFFFFFFFF
        return 'unk'
    if x == 'stack' or y == 'stack':
        return 'stack'
    return 'unk'

def shift_op(bm, x, y):
    if isinstance(x, int) and isinstance(y, int):
        s = y & 31
        if bm.startswith('lsl'):
            return (x << s) & 0xFFFFFFFF
        if bm.startswith('lsr'):
            return (x >> s) & 0xFFFFFFFF
        if bm.startswith('asr'):
            v = x - 0x100000000 if x & 0x80000000 else x
            return (v >> s) & 0xFFFFFFFF
        if bm.startswith('ror'):
            return ((x >> s) | (x << (32 - s))) & 0xFFFFFFFF if s else x
    return 'unk'

def logic_op(bm, vals):
    if not all(isinstance(v, int) for v in vals):
        return 'unk'
    if bm in ('rev16', 'revsh'):
        return 'unk'
    if bm.startswith('and'):
        return vals[0] & vals[1]
    if bm.startswith('orr'):
        return vals[0] | vals[1]
    if bm.startswith('eor'):
        return vals[0] ^ vals[1]
    if bm.startswith('bic'):
        return vals[0] & (~vals[1] & 0xFFFFFFFF)
    if bm.startswith('orn'):
        return vals[0] | (~vals[1] & 0xFFFFFFFF)
    if bm.startswith('mvn'):
        return (~vals[0]) & 0xFFFFFFFF
    if bm.startswith('neg'):
        return (-vals[0]) & 0xFFFFFFFF
    if bm.startswith('clz'):
        v = vals[0]
        return 32 if v == 0 else 32 - v.bit_length()
    if bm.startswith('rev'):
        return int.from_bytes(vals[0].to_bytes(4, 'little'), 'big')
    if bm.startswith('uxtb'):
        return vals[0] & 0xFF
    if bm.startswith('uxth'):
        return vals[0] & 0xFFFF
    if bm.startswith('sxtb'):
        v = vals[0] & 0xFF
        return (v | 0xFFFFFF00) if v & 0x80 else v
    if bm.startswith('sxth'):
        v = vals[0] & 0xFFFF
        return (v | 0xFFFF0000) if v & 0x8000 else v
    return 'unk'

def simulate(entry, seeds, probes, hits, load_hits, calls, max_steps=6000, window=0x800, max_states=4):
    st0 = {r: 'unk' for r in ALLREGS}
    st0['sp'] = 'stack'
    for k, v in seeds.items():
        k = nreg(k)
        if k in st0:
            st0[k] = v
    overlay = {G: B}
    state_at = {entry: [st0]}
    wl = deque([(entry, st0)])
    steps = 0
    capped = False
    probe_count = {}
    while wl:
        if steps >= max_steps:
            capped = True
            break
        addr, st = wl.popleft()
        steps += 1
        if not (entry <= addr < entry + window):
            continue
        r = row_at(addr)
        if r is None:
            continue
        if addr in probes:
            c = probe_count.get(addr, 0)
            if c < 8:
                probe_count[addr] = c + 1
                probes[addr].append({'entry': entry, 'state': {reg: st.get(reg) for reg in ('r0','r1','r2','r3','r4','r5','r6','r7','r12','lr')}})
        m = r['m']
        op = r['op'] or ''
        ops = split_ops(op) if op else []
        bm = m.split('.')[0]
        aligned = m.endswith('.w')
        nxt = addr + r['size']
        nst = dict(st)
        succ = [nxt]

        def getv(x):
            x = x.strip()
            if x.startswith('#'):
                try:
                    return int(x[1:], 0) & 0xFFFFFFFF
                except ValueError:
                    return 'unk'
            if x == 'pc':
                return ((r['addr'] + 4) & ~3) if aligned else (r['addr'] + 4)
            if x == 'sp':
                return 'stack'
            return st.get(nreg(x), 'unk')

        def sreg(reg, val):
            reg = nreg(reg)
            if reg in nst:
                nst[reg] = val

        def ea_of(pm):
            base = pm['base']
            if base == 'pc':
                return ((r['addr'] + 4) & ~3) + pm['imm']
            if base == 'sp':
                return None
            bv = st.get(base, 'unk')
            if not isinstance(bv, int):
                return None
            off = pm['imm']
            if pm['reg_off']:
                rv = st.get(pm['reg_off'], 'unk')
                if not isinstance(rv, int):
                    return None
                off += rv
            return (bv + off) & 0xFFFFFFFF

        def do_load(rd, pm):
            ea = ea_of(pm)
            if pm['base'] == 'pc':
                v = read_word(ea) if ea is not None else None
                sreg(rd, v if v is not None else 'unk')
                return
            if ea is None:
                sreg(rd, 'stack' if (pm['base'] == 'sp' or st.get(pm['base']) == 'stack') else 'unk')
                return
            if ea in WATCH:
                load_hits.append({'addr': addr, 'ea': ea, 'field': WATCH[ea], 'entry': entry})
            if ea in overlay:
                sreg(rd, overlay[ea])
            elif ea == G:
                sreg(rd, B)
            elif in_image(ea):
                v = read_word(ea)
                sreg(rd, v if v is not None else 'unk')
            else:
                sreg(rd, 'unk')

        def do_store(src, pm, width=4):
            ea = ea_of(pm)
            if ea is None:
                return
            srcn = nreg(src)
            sv = st.get(srcn, 'unk') if srcn in ALLREGS else getv(src)
            if ea in WATCH:
                hits.append({'addr': addr, 'ea': ea, 'field': WATCH[ea], 'entry': entry,
                             'stored': sv, 'width': width, 'ins': ins_str(r)})
            if isinstance(sv, int):
                overlay[ea] = sv
            else:
                overlay.pop(ea, None)

        def apply_wb(pm, extra=None):
            bv = st.get(pm['base'], 'unk')
            if isinstance(bv, int):
                delta = pm['imm'] if extra is None else extra
                nst[pm['base']] = (bv + delta) & 0xFFFFFFFF

        if m.startswith('.') or bm == 'udf':
            succ = []
        elif bm in ('nop','wfi','wfe','sev','yield','dsb','dmb','isb','clrex','cpsid','cpsie','bkpt'):
            pass
        elif re.fullmatch(r'it[te]*', bm):
            pass
        elif bm in ('cmp','cmn','tst','teq'):
            pass
        elif bm == 'push':
            pass
        elif bm == 'pop':
            regs = [nreg(x) for x in ','.join(ops).strip('{}').split(',') if x.strip()]
            ret = False
            for x in regs:
                if x == 'pc':
                    ret = True
                elif x in nst:
                    nst[x] = 'stack'
            if ret:
                succ = []
        elif bm in ('mov','movs'):
            if len(ops) >= 2:
                sreg(ops[0], getv(ops[1]))
        elif bm == 'movw':
            if len(ops) >= 2 and ops[1].startswith('#'):
                try:
                    sreg(ops[0], int(ops[1][1:], 0) & 0xFFFF)
                except ValueError:
                    sreg(ops[0], 'unk')
            else:
                sreg(ops[0], 'unk')
        elif bm == 'movt':
            if len(ops) >= 2 and ops[1].startswith('#'):
                cur = st.get(nreg(ops[0]), 'unk')
                try:
                    imm = int(ops[1][1:], 0) & 0xFFFF
                except ValueError:
                    imm = None
                if isinstance(cur, int) and imm is not None:
                    sreg(ops[0], (cur & 0xFFFF) | (imm << 16))
                else:
                    sreg(ops[0], 'unk')
            else:
                sreg(ops[0], 'unk')
        elif bm in ('add','adds','sub','subs','rsb','rsbs','adc','adcs','sbc','sbcs'):
            if len(ops) == 2:
                sreg(ops[0], arith(bm, st.get(nreg(ops[0]), 'unk'), getv(ops[1])))
            elif len(ops) >= 3:
                sreg(ops[0], arith(bm, getv(ops[1]), getv(ops[2])))
        elif bm in ('lsl','lsls','lsr','lsrs','asr','asrs','ror','rors'):
            if len(ops) == 2:
                sreg(ops[0], shift_op(bm, st.get(nreg(ops[0]), 'unk'), getv(ops[1])))
            elif len(ops) >= 3:
                sreg(ops[0], shift_op(bm, getv(ops[1]), getv(ops[2])))
        elif bm in ('and','ands','orr','orrs','eor','eors','bic','bics','orn','orns'):
            if len(ops) == 2:
                sreg(ops[0], logic_op(bm, [st.get(nreg(ops[0]), 'unk'), getv(ops[1])]))
            elif len(ops) >= 3:
                sreg(ops[0], logic_op(bm, [getv(ops[1]), getv(ops[2])]))
        elif bm in ('mvn','mvns','neg','negs','clz','rev','uxtb','uxth','sxtb','sxth'):
            if len(ops) >= 2:
                sreg(ops[0], logic_op(bm, [getv(ops[1])]))
        elif bm in ('mla','mls'):
            if len(ops) >= 4:
                vs = [getv(x) for x in ops[1:4]]
                if all(isinstance(v, int) for v in vs):
                    prod = (vs[0] * vs[1]) & 0xFFFFFFFF
                    sreg(ops[0], (prod + vs[2]) & 0xFFFFFFFF if bm == 'mla' else (vs[2] - prod) & 0xFFFFFFFF)
                else:
                    sreg(ops[0], 'unk')
            else:
                sreg(ops[0], 'unk')
        elif bm in ('ldr','ldrb','ldrh','ldrsb','ldrsh'):
            if len(ops) >= 2:
                pm = parse_mem(ops[1])
                if pm:
                    do_load(ops[0], pm)
                    if pm.get('wb'):
                        apply_wb(pm)
                    if len(ops) > 2 and ops[2].startswith('#'):
                        try:
                            apply_wb(pm, int(ops[2][1:], 0))
                        except ValueError:
                            pass
                else:
                    sreg(ops[0], 'unk')
        elif bm == 'ldrd':
            if len(ops) >= 3:
                pm = parse_mem(ops[2])
                if pm:
                    do_load(ops[0], pm)
                    pm2 = dict(pm)
                    pm2['imm'] = pm['imm'] + 4
                    do_load(ops[1], pm2)
                else:
                    sreg(ops[0], 'unk')
                    sreg(ops[1], 'unk')
        elif bm in ('str','strb','strh'):
            if len(ops) >= 2:
                pm = parse_mem(ops[1])
                if pm:
                    do_store(ops[0], pm, 4 if bm == 'str' else (2 if bm == 'strh' else 1))
                    if pm.get('wb'):
                        apply_wb(pm)
                    if len(ops) > 2 and ops[2].startswith('#'):
                        try:
                            apply_wb(pm, int(ops[2][1:], 0))
                        except ValueError:
                            pass
        elif bm == 'strd':
            if len(ops) >= 3:
                pm = parse_mem(ops[2])
                if pm:
                    do_store(ops[0], pm, 4)
                    pm2 = dict(pm)
                    pm2['imm'] = pm['imm'] + 4
                    do_store(ops[1], pm2, 4)
        elif bm.startswith('stm'):
            if ops:
                base = nreg(ops[0].rstrip('!'))
                wb = ops[0].endswith('!')
                regs = []
                if len(ops) > 1:
                    regs = [nreg(x) for x in ','.join(ops[1:]).strip('{}').split(',') if x.strip()]
                bv = st.get(base, 'unk')
                if isinstance(bv, int):
                    n = len(regs)
                    start = (bv - 4 * n) if 'db' in bm else bv
                    for i2, x in enumerate(regs):
                        e = (start + 4 * i2) & 0xFFFFFFFF
                        sv = st.get(x, 'unk')
                        if e in WATCH:
                            hits.append({'addr': addr, 'ea': e, 'field': WATCH[e], 'entry': entry,
                                         'stored': sv, 'width': 4, 'ins': ins_str(r)})
                        if isinstance(sv, int):
                            overlay[e] = sv
                    if wb:
                        nst[base] = (bv - 4 * n) & 0xFFFFFFFF if 'db' in bm else (bv + 4 * n) & 0xFFFFFFFF
        elif bm.startswith('ldm'):
            if ops:
                regs = []
                if len(ops) > 1:
                    regs = [nreg(x) for x in ','.join(ops[1:]).strip('{}').split(',') if x.strip()]
                for x in regs:
                    if x == 'pc':
                        succ = []
                    elif x in nst:
                        nst[x] = 'stack'
        elif bm == 'b' or is_cond_branch(bm):
            tgt = branch_target(r, ops)
            cond = is_cond_branch(bm)
            if tgt is None:
                succ = [nxt] if cond else []
            else:
                succ = [tgt] + ([nxt] if cond else [])
        elif bm in ('bl','blx'):
            tgt = branch_target(r, ops)
            calls.append({'addr': addr, 'target': tgt, 'entry': entry, 'm': m,
                          'args': {reg: st.get(reg) for reg in ('r0','r1','r2','r3')}})
            succ = [nxt]
        elif bm == 'bx':
            succ = []
        elif bm in ('tbb','tbh'):
            succ = []
        elif bm == 'svc':
            succ = []
        else:
            if ops and nreg(ops[0]) in ALLREGS:
                sreg(ops[0], 'unk')

        for s in succ:
            if not (entry <= s < entry + window):
                continue
            if row_at(s) is None:
                continue
            lst = state_at.get(s)
            if lst is None:
                state_at[s] = [dict(nst)]
                wl.append((s, nst))
                continue
            dup = False
            for ex in lst:
                if all(ex.get(reg) == nst.get(reg) for reg in ALLREGS):
                    dup = True
                    break
            if dup:
                continue
            if len(lst) < max_states:
                lst.append(dict(nst))
                wl.append((s, nst))
            else:
                merged = {}
                for reg in ALLREGS:
                    vals = set(x.get(reg, 'unk') for x in lst)
                    vals.add(nst.get(reg, 'unk'))
                    merged[reg] = next(iter(vals)) if len(vals) == 1 else 'unk'
                if any(x != merged for x in lst):
                    state_at[s] = [merged]
                    wl.append((s, merged))
    return steps, capped

entries = set()
blx_imm = set()
for r in rows:
    bm = r['m'].split('.')[0]
    if bm in ('bl','blx'):
        ops = split_ops(r['op'] or '')
        t = branch_target(r, ops)
        if t is not None:
            if bm == 'blx':
                blx_imm.add(t)
            else:
                entries.add(t)
for e in (0x41e17b1c, 0x41e18dec, 0x41e18e84, 0x41e13bfc):
    entries.add(e)
entries = sorted(e for e in entries
                 if in_image(e) and row_at(e) is not None and not row_at(e)['m'].startswith('.'))
entry_set = set(entries)

ESTABLISHED_SEEDS = {0x41e18dec: {'r0': B}}

POSITIVE_CONTROL = [
    (0x41e17d42, 'B+0x08'), (0x41e17d44, 'B+0x04'), (0x41e17d4e, 'B+0x00'),
    (0x41e17d52, 'B+0x18'), (0x41e18e08, 'B+0x10'), (0x41e18e12, 'B+0x14'),
    (0x41e18e1c, 'B+0x18'), (0x41e18e2a, 'G'),
]

PROBE_ADDRS = [0x41e17d40, 0x41e17d42, 0x41e17d54, 0x41e18dee, 0x41e18e28,
               0x41e18e2a, 0x41e18e8a, 0x41e18e92, 0x41e18e98]

PIN_LIST = [
    (0x41e17d38, 'ldr r0, [pc, #0x64]'),
    (0x41e17d40, 'add r0, pc'),
    (0x41e17d42, 'str r7, [r0, #8]'),
    (0x41e17d54, 'bl #0x41e18dec'),
    (0x41e18dee, 'mov r4, r0'),
    (0x41e18e12, 'str r0, [r4, #0x14]'),
    (0x41e18e2a, 'str.w r4, [ip]'),
    (0x41e18e92, 'ldr r1, [r3, #0xc]'),
]

def norm(s):
    return re.sub(r'\s+', ' ', s).strip()

pins = []
for addr, exp in PIN_LIST:
    r = row_at(addr)
    got = (r['m'] + ' ' + r['op']) if r else None
    pins.append({'addr': hex(addr), 'expected': exp, 'got': got,
                 'ok': bool(r) and norm(got) == norm(exp)})

def lit_add_pair(ldr_addr, imm, add_addr):
    base = ((ldr_addr + 4) & ~3) + imm
    lit = read_word(base)
    if lit is None:
        return base, None, None
    return base, lit, (lit + (add_addr + 4)) & 0xFFFFFFFF

arith_pins = []
for name, ldr_addr, imm, add_addr, expect in [
    ('function-A writer base r0 (B+0x00/0x04/0x08/0x18 writers)', 0x41e17d38, 0x64, 0x41e17d40, B),
    ('exact-G writer base ip', 0x41e18e22, 0x50, 0x41e18e28, G),
    ('B+0x14 writer stored source', 0x41e18e0e, 0x5c, 0x41e18e10, 0x41e18905),
    ('B+0x10 writer stored source', 0x41e18e04, 0x60, 0x41e18e06, 0x41e18ba9),
    ('B+0x18 writer-2 stored source', 0x41e18e18, 0x54, 0x41e18e1a, 0x41e188ad),
]:
    base, lit, val = lit_add_pair(ldr_addr, imm, add_addr)
    arith_pins.append({'name': name, 'literal_addr': hex(base),
                       'literal': hex(lit) if lit is not None else None,
                       'computed': hex(val) if val is not None else None,
                       'expected': hex(expect), 'ok': (val == expect)})

exploratory = []
for name, ldr_addr, imm, add_addr in [
    ('function-A post-bl ip feeding 0x41e17d5e str.w r4,[ip]', 0x41e17d58, 0x4c, 0x41e17d5c),
]:
    base, lit, val = lit_add_pair(ldr_addr, imm, add_addr)
    exploratory.append({'name': name, 'literal_addr': hex(base),
                        'literal': hex(lit) if lit is not None else None,
                        'computed': hex(val) if val is not None else None,
                        'is_G': val == G, 'is_B': val == B, 'is_target': val == TARGET})
for name, ldr_addr, imm in [
    ('function-A r6 literal at 0x41e17d34', 0x41e17d34, 0x64),
    ('function-A r7 literal at 0x41e17d48', 0x41e17d48, 0x58),
]:
    base = ((ldr_addr + 4) & ~3) + imm
    lit = read_word(base)
    exploratory.append({'name': name, 'literal_addr': hex(base),
                        'literal': hex(lit) if lit is not None else None})

seeds = {e: dict(ESTABLISHED_SEEDS.get(e, {})) for e in entries}
all_hits = {}
all_load_hits = {}
probe_log = {hex(p): [] for p in PROBE_ADDRS}
round_stats = []
GLOBAL_CAP = 2000000

for rnd in range(3):
    hits = []
    load_hits = []
    calls = []
    probes = {p: [] for p in PROBE_ADDRS}
    total_steps = 0
    capped_entries = 0
    stop = False
    for e in entries:
        if total_steps >= GLOBAL_CAP:
            stop = True
            break
        s, capped = simulate(e, seeds.get(e, {}), probes, hits, load_hits, calls)
        total_steps += s
        if capped:
            capped_entries += 1
    for h in hits:
        h['round'] = rnd
        all_hits[(h['addr'], h['ea'])] = h
    for lh in load_hits:
        lh['round'] = rnd
        all_load_hits[(lh['addr'], lh['ea'])] = lh
    for p in PROBE_ADDRS:
        for snap in probes[p]:
            if len(probe_log[hex(p)]) < 60:
                probe_log[hex(p)].append({'round': rnd, 'entry': hex(snap['entry']),
                                          'state': {k: (hex(v) if isinstance(v, int) else v) for k, v in snap['state'].items()}})
    arg_vals = {}
    for c in calls:
        t = c['target']
        if t is None or t not in entry_set:
            continue
        for reg, v in c['args'].items():
            arg_vals.setdefault(t, {}).setdefault(reg, []).append(v)
    new_seeds = {e: dict(ESTABLISHED_SEEDS.get(e, {})) for e in entries}
    conflicts = []
    for t, regs in arg_vals.items():
        for reg, vals in regs.items():
            conc = set(v for v in vals if isinstance(v, int))
            if len(conc) == 1 and all(isinstance(v, int) for v in vals):
                v = next(iter(conc))
            else:
                v = 'unk'
            cur = new_seeds[t].get(reg, 'unk')
            if cur == 'unk' and v != 'unk':
                new_seeds[t][reg] = v
            elif cur != 'unk' and v != 'unk' and cur != v:
                new_seeds[t][reg] = 'unk'
                conflicts.append({'entry': hex(t), 'reg': reg,
                                  'established': hex(cur) if isinstance(cur, int) else cur,
                                  'derived': hex(v) if isinstance(v, int) else v})
    same = all(new_seeds.get(e, {}) == seeds.get(e, {}) for e in entries)
    round_stats.append({'round': rnd, 'entries': len(entries), 'total_steps': total_steps,
                        'capped_entries': capped_entries, 'store_hits': len(hits),
                        'load_hits': len(load_hits), 'calls': len(calls),
                        'seed_conflicts': conflicts, 'global_cap_hit': stop})
    if same and rnd >= 1:
        break
    seeds = new_seeds

hit_list = sorted(all_hits.values(), key=lambda h: (h['addr'], h['ea']))
load_list = sorted(all_load_hits.values(), key=lambda l: (l['addr'], l['ea']))

pc = []
pc_ok = True
for addr, field in POSITIVE_CONTROL:
    found = [h for h in hit_list if h['addr'] == addr and h['field'] == field]
    pc.append({'addr': hex(addr), 'field': field, 'found': bool(found),
               'stored': (hex(found[0]['stored']) if found and isinstance(found[0]['stored'], int) else (found[0]['stored'] if found else None)),
               'entry': hex(found[0]['entry']) if found else None})
    if not found:
        pc_ok = False

bplus0c_hits = [h for h in hit_list if h['field'] == 'B+0x0C']
bplus0c_loads = [l for l in load_list if l['field'] == 'B+0x0C']
g_hits = [h for h in hit_list if h['field'] == 'G']

pins_ok = all(p['ok'] for p in pins)
arith_ok = all(p['ok'] for p in arith_pins)

if not LK_OK:
    verdict = 'LK_HASH_MISMATCH_ABORT'
elif not pins_ok:
    verdict = 'PIN_FAILURE_ABORT'
elif not arith_ok:
    verdict = 'ARITHMETIC_PIN_FAILURE_ABORT'
elif not pc_ok:
    verdict = 'POSITIVE_CONTROL_FAILED_NO_NEGATIVE_RECORDED'
elif bplus0c_hits:
    verdict = 'BPLUS0C_WRITER_CANDIDATE_FOUND_HOST_SOLVE'
else:
    verdict = 'BPLUS0C_WRITER_NOT_FOUND_IMAGE_WIDE_FORWARD_SOLVE_SCOPED'

def ser_hit(h):
    return {'addr': hex(h['addr']), 'ea': hex(h['ea']), 'field': h['field'],
            'entry': hex(h['entry']), 'round': h.get('round'),
            'stored': hex(h['stored']) if isinstance(h['stored'], int) else h['stored'],
            'width': h.get('width'), 'ins': h['ins']}

def ser_load(l):
    return {'addr': hex(l['addr']), 'ea': hex(l['ea']), 'field': l['field'],
            'entry': hex(l['entry']), 'round': l.get('round')}

LIMITATIONS = [
    'Linear-sweep disassembly with capstone skipdata; inline data can still misdecode, and data rows block simulation paths (under-approximation) [I]. An odd-address sweep desync fails the positive control rather than passing silently.',
    'Forward simulation is a bounded path-sensitive heuristic (max 4 distinct states per address, then pointwise merge toward unk); neither strictly over- nor under-approximate.',
    'Per-entry window entry..entry+0x800 and step cap 6000; capped entries are counted in round_stats; a writer outside the window or beyond the cap is missed.',
    'Interprocedural propagation only via direct bl/blx-immediate targets; blx-register and tbb/tbh table branches are unresolved.',
    'IT blocks are over-approximated: conditionally executed instructions execute unconditionally on all paths.',
    'Loads from runtime BSS/stack addresses yield unk, except exact G which yields B per the RCP-56 located exact-G writer inference [I]; the store overlay is per-simulation, not shared across functions.',
    'blx-immediate (ARM-state) targets are excluded from the entry set.',
    'A B+0xC store hit is a candidate requiring independent review, not proof of attacker control; absence of a hit is a scoped negative over this host model, not a runtime proof.',
    'Stack-derived values are tagged stack and never match watch addresses.',
]

with open(OUT_TXT, 'w') as f:
    f.write('v37 forward-dataflow image-wide store-EA solve for B+0xC (0x41e3af54)' + NL)
    f.write('LK SHA-256 %s match=%s' % (lk_sha, LK_OK) + NL)
    f.write('verdict=%s pins_ok=%s arith_ok=%s positive_control_ok=%s' % (verdict, pins_ok, arith_ok, pc_ok) + NL)
    f.write('rows=%d odd_rows=%d entries=%d store_hits=%d bplus0c_hits=%d bplus0c_loads=%d g_hits=%d' % (
        len(rows), odd_rows, len(entries), len(hit_list), len(bplus0c_hits), len(bplus0c_loads), len(g_hits)) + NL + NL)
    f.write('== positive control ==' + NL)
    for p in pc:
        f.write('%s %s found=%s stored=%s entry=%s' % (p['addr'], p['field'], p['found'], p['stored'], p['entry']) + NL)
    f.write(NL + '== arithmetic pins ==' + NL)
    for p in arith_pins:
        f.write('%s: lit@%s=%s computed=%s expected=%s ok=%s' % (p['name'], p['literal_addr'], p['literal'], p['computed'], p['expected'], p['ok']) + NL)
    f.write(NL + '== exploratory ==' + NL)
    for p in exploratory:
        f.write(json.dumps(p) + NL)
    f.write(NL + '== all store hits on watch addresses ==' + NL)
    for h in hit_list:
        f.write('%s ea=%s field=%s entry=%s stored=%s | %s' % (hex(h['addr']), hex(h['ea']), h['field'], hex(h['entry']), ser_hit(h)['stored'], h['ins']) + NL)
    f.write(NL + '== B+0xC load sites (consumers) ==' + NL)
    for l in bplus0c_loads:
        f.write('%s ea=%s entry=%s' % (hex(l['addr']), hex(l['ea']), hex(l['entry'])) + NL)
    f.write(NL + '== probes ==' + NL)
    for k, v in probe_log.items():
        f.write('%s: %s' % (k, json.dumps(v[:6])) + NL)
    f.write(NL + '== round stats ==' + NL)
    f.write(json.dumps(round_stats, indent=1) + NL)

with open(OUT_JSON, 'w') as f:
    f.write(json.dumps({'store_hits': [ser_hit(h) for h in hit_list],
                        'load_hits': [ser_load(l) for l in load_list],
                        'round_stats': round_stats, 'probe_log': probe_log}, indent=1))

script_sha = hashlib.sha256(open(__file__, 'rb').read()).hexdigest()
txt_sha = hashlib.sha256(open(OUT_TXT, 'rb').read()).hexdigest()
json_sha = hashlib.sha256(open(OUT_JSON, 'rb').read()).hexdigest()

SUM = {
    'verdict': verdict,
    'lk_sha256': lk_sha, 'lk_sha_match': LK_OK,
    'image_range': [hex(IMG_LO), hex(IMG_HI)],
    'target_Bplus0xC': hex(TARGET), 'G': hex(G), 'B': hex(B),
    'total_rows': len(rows), 'odd_rows': odd_rows,
    'candidate_entries': len(entries),
    'blx_immediate_targets_excluded': len(blx_imm),
    'pins_ok': pins_ok, 'pins': pins,
    'arith_pins_ok': arith_ok, 'arith_pins': arith_pins,
    'exploratory': exploratory,
    'positive_control_ok': pc_ok, 'positive_control': pc,
    'store_hits_count': len(hit_list),
    'store_hits': [ser_hit(h) for h in hit_list],
    'bplus0c_hit_count': len(bplus0c_hits),
    'bplus0c_hits': [ser_hit(h) for h in bplus0c_hits],
    'bplus0c_load_count': len(bplus0c_loads),
    'bplus0c_loads': [ser_load(l) for l in bplus0c_loads],
    'g_hit_count': len(g_hits),
    'g_hits': [ser_hit(h) for h in g_hits],
    'load_hits_count': len(load_list),
    'probe_log': probe_log,
    'round_stats': round_stats,
    'limitations': LIMITATIONS,
    'script_sha256': script_sha,
    'disas_sha256': txt_sha,
    'analysis_sha256': json_sha,
    'physical_execution_proved': False,
    'control_transfer_proved': 'host-emulation-only',
    'device_operation': 'none attempted or authorized',
}
with open(OUT_SUM, 'w') as f:
    f.write(json.dumps(SUM, indent=1))

art = {'script': script_sha, 'disas': txt_sha, 'analysis': json_sha,
       'summary': hashlib.sha256(open(OUT_SUM, 'rb').read()).hexdigest()}

compact = {
    'verdict': verdict, 'lk_ok': LK_OK, 'pins_ok': pins_ok, 'arith_ok': arith_ok,
    'positive_control_ok': pc_ok,
    'pc': [{'addr': p['addr'], 'field': p['field'], 'found': p['found'], 'stored': p['stored']} for p in pc],
    'rows': len(rows), 'odd_rows': odd_rows, 'entries': len(entries),
    'store_hits': len(hit_list), 'bplus0c_hits': len(bplus0c_hits),
    'bplus0c_loads': len(bplus0c_loads), 'g_hits': len(g_hits),
    'bplus0c_hit_detail': [ser_hit(h) for h in bplus0c_hits],
    'g_hit_detail': [ser_hit(h) for h in g_hits],
    'all_store_hits': [ser_hit(h) for h in hit_list],
    'arith_pins': arith_pins, 'exploratory': exploratory,
    'round_stats': round_stats,
    'probes': {k: v[:4] for k, v in probe_log.items()},
    'artifacts': art,
}
print('V37SUMMARY=' + json.dumps(compact))
