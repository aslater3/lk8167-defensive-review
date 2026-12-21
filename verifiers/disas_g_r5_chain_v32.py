
import hashlib, json, struct, bisect
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
DUMP = '<cache>/scratch/v32-g-r5-chain-disas.txt'
ANAL = '<cache>/scratch/v32-g-r5-chain-analysis.json'
SUMM = '<cache>/scratch/v32-g-r5-chain-summary.json'
NL = chr(10)
blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000
FILE_END = BASE + len(blob)
G = 0x41E3B170
B = 0x41E3AF48
CRIT = {B + 0xC: 'precb_blx_target', B + 0x14: 'sink_blx_r4_target', B + 0x18: 'sink_blx_r1_target'}
DL = 0x44FFF000
DL_END = 0x45000000
R = 0x41E51580
FILL_END = 0x41E67178
STACK_LO = 0x41E5F1EC
STACK_HI = 0x41E671EC
CALL = 0x41E17D54
STORE18 = 0x41E17D52

def off(a):
    return a - BASE

def rd32(a):
    if a is None or a < BASE or a + 4 > FILE_END:
        return None
    return struct.unpack('<I', blob[off(a):off(a) + 4])[0]

def classify(v):
    if v is None:
        return 'unknown'
    if DL <= v < DL_END:
        return 'download_range_ATTACKER_CONTROLLED'
    if R <= v < FILL_END:
        return 'fill_range_ATTACKER_INFLUENCED_POSTFILL'
    if BASE <= v < FILE_END:
        return 'lk_image_static'
    if FILE_END <= v < 0x41E4706C:
        return 'lk_bss_static'
    if STACK_LO <= v < STACK_HI:
        return 'stack'
    return 'other'

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.skipdata = True
all_rows = [{'addr': i.address, 'm': i.mnemonic, 'op': i.op_str, 'bytes': i.bytes.hex(), 'size': i.size} for i in md.disasm(blob, BASE)]
addrs = [r['addr'] for r in all_rows]
addr_idx = {r['addr']: k for k, r in enumerate(all_rows)}

def window(lo, hi):
    i = bisect.bisect_left(addrs, lo)
    rows = []
    while i < len(all_rows) and all_rows[i]['addr'] < hi:
        rows.append(all_rows[i])
        i += 1
    return rows

def ins_str(r):
    return '0x%08x %s %s' % (r['addr'], r['m'], r['op'])

def fmt(rows):
    return ['0x%08x  %-8s %-40s %s' % (r['addr'], r['m'], r['op'], r['bytes']) for r in rows]

def mem_base_imm(op):
    i = op.find('[')
    if i == -1:
        return None, None
    j = op.find(']', i)
    if j == -1:
        return None, None
    parts = [p.strip() for p in op[i + 1:j].split(',')]
    base = parts[0] if parts else None
    imm = 0
    if len(parts) > 1:
        p = parts[1]
        if p.startswith('#'):
            try:
                imm = int(p[1:], 0)
            except Exception:
                imm = None
        else:
            imm = 'reg:' + p
    return base, imm

def imm_of(op):
    parts = [p.strip() for p in op.split(',')]
    last = parts[-1]
    if last.startswith('#'):
        try:
            return int(last[1:], 0)
        except Exception:
            return None
    return None

def reg_ok(reg):
    return bool(reg) and (reg.startswith('r') or reg in ('ip', 'lr', 'sp'))

CALLEE_SAVED = ('r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11')

PINS = [
    (0x41E18DEE, 'mov', 'r4, r0'),
    (0x41E18E28, 'add', 'ip, pc'),
    (0x41E18E2A, 'str.w', 'r4, [ip]'),
    (0x41E17D54, 'bl', '#0x41e18dec'),
    (0x41E17D52, 'str', 'r5, [r0, #0x18]'),
    (0x41E17D50, 'ldr', 'r5, [r5, r7]'),
    (0x41E17D40, 'add', 'r0, pc'),
    (0x41E17D38, 'ldr', 'r0, [pc, #0x64]'),
    (0x41E18E84, 'push', '{r4, lr}'),
    (0x41E18E8A, 'ldr', 'r3, [r4]'),
    (0x41E18E92, 'ldr', 'r1, [r3, #0xc]'),
    (0x41E18E98, 'blx', 'r1'),
    (0x41E13C14, 'ldr', 'r4, [r0, #0x14]'),
    (0x41E13C16, 'blx', 'r4'),
]
pin_rows = []
pins_ok = 0
for a, m, op in PINS:
    k = addr_idx.get(a)
    got = None
    good = False
    if k is not None:
        r = all_rows[k]
        got = r['m'] + ' ' + r['op']
        good = (r['m'] == m) and (r['op'].replace(' ', '').lower() == op.replace(' ', '').lower())
    pin_rows.append({'addr': hex(a), 'expect': m + ' ' + op, 'got': got, 'ok': good})
    if good:
        pins_ok += 1
lit1 = rd32(0x41E18EAC)
lit2 = rd32(0x41E18EB0)
lit_ok = (lit1 == 0x222E4) and (lit2 == 0x222C8)
if pins_ok != len(PINS) or not lit_ok:
    print('PIN_FAIL_DO_NOT_CLAIM pins_ok=%d of %d lit_ok=%s' % (pins_ok, len(PINS), lit_ok))
    print(json.dumps(pin_rows))
    raise SystemExit(1)

lines = []
lines.append('=== PINS ===')
lines.append(json.dumps(pin_rows, indent=2))
lines.append('')

# ---- Task 1: find enclosing function of CALL (generous backward scan) ----
func_start = None
cands = []
for a in range(CALL, max(BASE, CALL - 0x4000), -2):
    k = addr_idx.get(a)
    if k is None:
        continue
    r = all_rows[k]
    if r['m'] == 'push' and 'lr' in r['op']:
        cands.append(ins_str(r))
        if func_start is None:
            func_start = a
# choose the NEAREST push-with-lr at or before CALL as the prologue candidate
func_start = None
for a in range(CALL, max(BASE, CALL - 0x4000), -2):
    k = addr_idx.get(a)
    if k is None:
        continue
    r = all_rows[k]
    if r['m'] == 'push' and 'lr' in r['op']:
        func_start = a
        break
lines.append('=== TASK 1: enclosing function of call 0x41e17d54 ===')
lines.append('push_lf_candidates_near=' + json.dumps(cands[:10]))
lines.append('func_start=' + (hex(func_start) if func_start else 'None'))

func_rows = window(func_start, CALL + 0x40) if func_start else window(CALL - 0x600, CALL + 0x40)
lines.append('=== CALLER FUNCTION WINDOW VERBATIM [O] ===')
lines.extend(fmt(func_rows))
lines.append('')

# ---- Task 2: backward trace of r5 and r7 at STORE18 within the function ----
WRITE_MNS = ('mov', 'movs', 'movw', 'movt', 'add', 'adds', 'sub', 'subs', 'bic', 'bics', 'orr', 'orrs', 'eor', 'eors', 'lsl', 'lsls', 'lsr', 'lsrs', 'asr', 'asrs', 'mvn', 'mvns', 'and', 'ands', 'mul', 'muls', 'uxtb', 'uxth', 'sxtb', 'sxth', 'rev', 'rev16', 'clz', 'rbit', 'neg', 'negs')

def writes_reg(p, reg):
    m = p['m']
    op = p['op']
    first = op.split(',')[0].strip() if op else ''
    if m.startswith('ldr') and first == reg:
        return True
    if m in WRITE_MNS and first == reg:
        return True
    if (m == 'pop' or m.startswith('ldm')) and reg in op:
        return True
    return False

def trace_value(rows, idx, reg, depth=0):
    if depth > 10 or not reg_ok(reg) or reg == 'pc':
        return {'class': 'unknown', 'why': 'depth/reg limit'}
    for j in range(idx - 1, max(-1, idx - 600), -1):
        p = rows[j]
        m = p['m']
        op = p['op']
        if m in ('bl', 'blx'):
            if reg not in CALLEE_SAVED:
                return {'class': 'unknown', 'why': 'call-clobber at ' + ins_str(p)}
            continue
        if not writes_reg(p, reg):
            continue
        parts = [x.strip() for x in op.split(',')]
        if m in ('mov', 'movs'):
            src = parts[1] if len(parts) > 1 else '?'
            if src.startswith('#'):
                v = imm_of(op)
                return {'class': classify(v), 'value': (hex(v) if v is not None else None), 'def': ins_str(p), 'why': 'mov imm'}
            if src == 'pc':
                v = p['addr'] + 4
                return {'class': classify(v), 'value': hex(v), 'def': ins_str(p), 'why': 'mov pc'}
            if reg_ok(src):
                t = trace_value(rows, j, src, depth + 1)
                t['via'] = ins_str(p)
                return t
            return {'class': 'unknown', 'def': ins_str(p), 'why': 'mov unparsed src ' + str(src)}
        if m in ('movw', 'movt'):
            v = imm_of(op)
            if m == 'movt':
                for k in range(j - 1, max(-1, j - 6), -1):
                    q = rows[k]
                    if q['m'] == 'movw' and q['op'].split(',')[0].strip() == reg:
                        vw = imm_of(q['op'])
                        if vw is not None and v is not None:
                            v = ((v & 0xFFFF) << 16) | (vw & 0xFFFF)
                        break
                    if writes_reg(q, reg):
                        break
                return {'class': classify(v), 'value': (hex(v) if v is not None else None), 'def': ins_str(p), 'why': 'movt+movw'}
            return {'class': 'constant_partial', 'value': (hex(v) if v is not None else None), 'def': ins_str(p), 'why': 'movw'}
        if m in ('add', 'adds', 'sub', 'subs'):
            sign = 1 if m.startswith('add') else -1
            operands = parts[1:]
            base_reg = None
            imm = 0
            okp = True
            for s2 in operands:
                if s2 == 'pc':
                    base_reg = 'pc'
                elif s2.startswith('#'):
                    try:
                        imm += int(s2[1:], 0)
                    except Exception:
                        okp = False
                elif reg_ok(s2):
                    if base_reg is not None:
                        okp = False
                    base_reg = s2
                else:
                    okp = False
            if not okp:
                return {'class': 'unknown', 'def': ins_str(p), 'why': 'arith unparsed'}
            if base_reg == 'pc':
                v = (p['addr'] + 4) + sign * imm
                return {'class': classify(v), 'value': hex(v), 'def': ins_str(p), 'why': 'pc-rel arith'}
            if base_reg:
                t = trace_value(rows, j, base_reg, depth + 1)
                tv = t.get('value')
                if isinstance(tv, str) and tv.startswith('0x'):
                    try:
                        v = int(tv, 16) + sign * imm
                        return {'class': classify(v), 'value': hex(v), 'def': ins_str(p), 'why': 'arith on traced base', 'base_trace': t}
                    except Exception:
                        pass
                return {'class': 'unknown', 'def': ins_str(p), 'why': 'arith untraced base ' + str(base_reg), 'base_trace': t}
            return {'class': 'unknown', 'def': ins_str(p), 'why': 'arith no base'}
        if m.startswith('ldr'):
            base, imm2 = mem_base_imm(op)
            if base == 'pc' and isinstance(imm2, int):
                la = ((p['addr'] + 4) & ~3) + imm2
                v = rd32(la)
                return {'class': classify(v), 'value': (hex(v) if v is not None else None), 'def': ins_str(p), 'why': 'literal', 'literal_addr': hex(la)}
            if base == 'sp' and isinstance(imm2, int):
                for k in range(j - 1, max(-1, j - 120), -1):
                    q = rows[k]
                    if not q['m'].startswith('str'):
                        continue
                    b2, im2 = mem_base_imm(q['op'])
                    if b2 == 'sp' and im2 == imm2:
                        src = q['op'].split(',')[0].strip()
                        t = trace_value(rows, k, src, depth + 1)
                        t['why'] = 'stack spill via ' + ins_str(q)
                        return t
                return {'class': 'stack_load', 'def': ins_str(p), 'why': 'ldr via sp (no matching spill found in 120 ins)', 'imm': imm2}
            if reg_ok(base):
                bt = trace_value(rows, j, base, depth + 1)
                extra = ''
                if isinstance(imm2, str) and imm2.startswith('reg:'):
                    rreg = imm2[4:]
                    rt = trace_value(rows, j, rreg, depth + 1)
                    extra = ' index_reg ' + rreg + ' trace ' + json.dumps(rt)
                    return {'class': 'memory_load', 'def': ins_str(p), 'why': 'ldr via ' + str(base) + ' + ' + str(rreg) + extra, 'base_trace': bt, 'index_trace': rt}
                return {'class': 'memory_load', 'def': ins_str(p), 'why': 'ldr via ' + str(base) + ' imm ' + str(imm2), 'imm': str(imm2), 'base_trace': bt}
            return {'class': 'unknown', 'def': ins_str(p), 'why': 'ldr unhandled base ' + str(base)}
        if m == 'pop' or m.startswith('ldm'):
            return {'class': 'stack_load', 'def': ins_str(p), 'why': 'multi-reg load'}
        return {'class': 'unknown', 'def': ins_str(p), 'why': 'unhandled mnemonic ' + m}
    return {'class': 'entry_unresolved', 'why': 'no defining write within window (value arrives from caller or earlier)'}

store_idx = next((i for i, r in enumerate(func_rows) if r['addr'] == STORE18), None)
r5_trace = trace_value(func_rows, store_idx, 'r5') if store_idx is not None else {'class': 'unknown', 'why': 'store not in window'}
# also trace r7 at the ldr r5,[r5,r7] (0x41e17d50)
ldr_idx = next((i for i, r in enumerate(func_rows) if r['addr'] == 0x41E17D50), None)
r7_trace = trace_value(func_rows, ldr_idx, 'r7') if ldr_idx is not None else {'class': 'unknown', 'why': 'ldr not in window'}
r5_base_trace = trace_value(func_rows, ldr_idx, 'r5') if ldr_idx is not None else {'class': 'unknown', 'why': 'ldr not in window'}
lines.append('=== TASK 2: traces at 0x41e17d52 / 0x41e17d50 [I over O] ===')
lines.append('r5_at_store=' + json.dumps(r5_trace, indent=2))
lines.append('r5_base_at_ldr=' + json.dumps(r5_base_trace, indent=2))
lines.append('r7_at_ldr=' + json.dumps(r7_trace, indent=2))
lines.append('')

# ---- Task 3: if entry_unresolved, enumerate callers of the enclosing function and trace there ----
caller_chain = []
if func_start is not None and (r5_trace.get('class') == 'entry_unresolved' or r7_trace.get('class') == 'entry_unresolved' or r5_base_trace.get('class') == 'entry_unresolved'):
    for r in all_rows:
        if r['m'] in ('bl', 'blx'):
            op2 = r['op'].strip()
            if op2.startswith('#'):
                try:
                    t = int(op2[1:], 0)
                except Exception:
                    continue
                if (t & ~1) == func_start:
                    caller_chain.append(r['addr'])
    lines.append('=== TASK 3: callers of enclosing function ' + hex(func_start) + ' ===')
    lines.append(json.dumps([hex(a) for a in caller_chain]))
    for ca in caller_chain:
        cwin = window(max(BASE, ca - 0x800), ca + 0x20)
        cidx = next((i for i, r in enumerate(cwin) if r['addr'] == ca), None)
        lines.append('--- caller site ' + hex(ca) + ' window verbatim ---')
        lines.extend(fmt(cwin))
        for reg2 in ('r0', 'r1', 'r2', 'r3', 'r5', 'r7'):
            t = trace_value(cwin, cidx, reg2) if cidx is not None else {'class': 'unknown'}
            lines.append('caller_trace ' + reg2 + ' at ' + hex(ca) + ' = ' + json.dumps(t))
    lines.append('')

# ---- Task 4: writer hunt for critical fields B+0xC and B+0x14 ----
lines.append('=== TASK 4: writer hunt for ' + json.dumps({hex(k): v for k, v in CRIT.items()}) + ' ===')
crit_hits = []

def mat_value(rows, idx, reg):
    # try to materialize a constant for reg at rows[idx] looking back up to 40 ins
    for j in range(idx - 1, max(-1, idx - 40), -1):
        p = rows[j]
        pf = p['op'].split(',')[0].strip() if p['op'] else ''
        if p['m'] in ('bl', 'blx'):
            if reg not in CALLEE_SAVED:
                return None
            continue
        if pf != reg:
            continue
        if p['m'] in ('add', 'adds') and 'pc' in p['op']:
            for k in range(j - 1, max(-1, j - 9), -1):
                q = rows[k]
                qf = q['op'].split(',')[0].strip() if q['op'] else ''
                if q['m'].startswith('ldr') and '[pc' in q['op'] and qf == reg:
                    b3, im3 = mem_base_imm(q['op'])
                    if isinstance(im3, int):
                        la = ((q['addr'] + 4) & ~3) + im3
                        lv = rd32(la)
                        if lv is not None:
                            return lv + (p['addr'] + 4)
                    break
            return None
        if p['m'] == 'movt':
            for k in range(j - 1, max(-1, j - 6), -1):
                q = rows[k]
                if q['m'] == 'movw' and q['op'].split(',')[0].strip() == reg:
                    vw = imm_of(q['op'])
                    vt = imm_of(p['op'])
                    if vw is not None and vt is not None:
                        return ((vt & 0xFFFF) << 16) | (vw & 0xFFFF)
                    break
            return None
        if p['m'] in ('mov', 'movs'):
            v = imm_of(p['op'])
            return v
        if p['m'].startswith('ldr') and '[pc' in p['op']:
            b3, im3 = mem_base_imm(p['op'])
            if isinstance(im3, int):
                la = ((p['addr'] + 4) & ~3) + im3
                return rd32(la)
            return None
        # any other write to reg stops the search
        return None
    return None

for idx, r in enumerate(all_rows):
    if not r['m'].startswith('str'):
        continue
    b, im = mem_base_imm(r['op'])
    if not reg_ok(b) or not isinstance(im, int):
        continue
    # pattern A: base materializes to B exactly, offset hits a critical field
    # pattern B: base materializes to B+off2 and imm hits critical
    # cheap pre-filter: only offsets that could hit critical fields from B or nearby
    if not (0 <= im <= 0x40):
        continue
    # find enclosing window: use a local window around the store
    wlo = max(BASE, r['addr'] - 0x400)
    wrows = window(wlo, r['addr'] + 8)
    widx = next((i for i, x in enumerate(wrows) if x['addr'] == r['addr']), None)
    if widx is None:
        continue
    bv = mat_value(wrows, widx, b)
    if bv is None:
        continue
    eff = bv + im
    eff_aligned = bv + im  # thumb add pc uses addr+4; also try aligned variant
    for cand_base in (bv,):
        e = cand_base + im
        if e in CRIT or (B <= e < B + 0x20):
            src = r['op'].split(',')[0].strip()
            crit_hits.append({'str': ins_str(r), 'base_reg': b, 'base_mat': hex(cand_base), 'imm': hex(im), 'eff': hex(e), 'field': CRIT.get(e, 'B+0x%x' % (e - B)), 'src': src})

# pattern C: add rx, ry, #imm ; str [rx] where ry materializes to B
add_then_str = []
for idx, r in enumerate(all_rows):
    if r['m'] not in ('add', 'adds'):
        continue
    parts = [p.strip() for p in r['op'].split(',')]
    if len(parts) != 3:
        continue
    dest, srcr, imm_s = parts
    if not reg_ok(dest) or not reg_ok(srcr) or not imm_s.startswith('#'):
        continue
    try:
        imm_v = int(imm_s[1:], 0)
    except Exception:
        continue
    # look forward up to 6 ins for str [dest]
    for k in range(idx + 1, min(len(all_rows), idx + 7)):
        q = all_rows[k]
        if q['m'].startswith('str'):
            b2, im2 = mem_base_imm(q['op'])
            if b2 == dest and (im2 == 0 or im2 is None):
                wlo = max(BASE, r['addr'] - 0x400)
                wrows = window(wlo, r['addr'] + 8)
                widx = next((i for i, x in enumerate(wrows) if x['addr'] == r['addr']), None)
                if widx is None:
                    break
                sv = mat_value(wrows, widx, srcr)
                if sv is not None:
                    eff = sv + imm_v + (im2 if isinstance(im2, int) else 0)
                    if eff in CRIT or (B <= eff < B + 0x20):
                        add_then_str.append({'add': ins_str(r), 'str': ins_str(q), 'src_base_mat': hex(sv), 'eff': hex(eff), 'field': CRIT.get(eff, 'B+0x%x' % (eff - B))})
                break
        if writes_reg(q, dest):
            break

# pattern D: raw data words equal to critical addresses
raw_occs = []
for a in range(BASE, FILE_END - 3, 4):
    v = rd32(a)
    if v in CRIT:
        raw_occs.append({'addr': hex(a), 'value': hex(v), 'field': CRIT[v]})

# pattern E: ldr-literal whose literal value equals a critical address
lit_refs = []
for r in all_rows:
    if not r['m'].startswith('ldr') or '[pc' not in r['op']:
        continue
    b, im = mem_base_imm(r['op'])
    if not isinstance(im, int):
        continue
    la = ((r['addr'] + 4) & ~3) + im
    lv = rd32(la)
    if lv in CRIT:
        lit_refs.append({'ins': ins_str(r), 'literal_addr': hex(la), 'literal_value': hex(lv), 'field': CRIT[lv]})

lines.append('base_offset_store_hits=' + json.dumps(crit_hits, indent=2))
lines.append('add_then_str_hits=' + json.dumps(add_then_str, indent=2))
lines.append('raw_occs=' + json.dumps(raw_occs, indent=2))
lines.append('lit_refs=' + json.dumps(lit_refs, indent=2))

covered = set()
for coll in (crit_hits, add_then_str, raw_occs, lit_refs):
    for item in coll:
        f = item.get('field', '')
        if f in ('precb_blx_target', 'sink_blx_r4_target', 'sink_blx_r1_target'):
            covered.add(f)

# verdict
def flat_classes(tr, out):
    if not isinstance(tr, dict):
        return
    out.append(str(tr.get('class')))
    for key in ('base_trace', 'index_trace'):
        bt = tr.get(key)
        if isinstance(bt, dict):
            flat_classes(bt, out)

classes = []
for t in (r5_trace, r5_base_trace, r7_trace):
    flat_classes(t, classes)

attacker = any('ATTACKER' in c for c in classes)
entry_unres = any(c == 'entry_unresolved' for c in classes)

if attacker:
    verdict = 'G_FIELD_WRITER_ATTACKER_INFLUENCED_CANDIDATE'
elif covered >= {'precb_blx_target', 'sink_blx_r4_target'} and not entry_unres:
    verdict = 'G_CRITICAL_FIELDS_WRITERS_LOCATED'
elif entry_unres or not covered:
    verdict = 'G_FIELD_PROVENANCE_PARTIALLY_UNRESOLVED'
else:
    verdict = 'G_FIELD_PROVENANCE_PARTIALLY_UNRESOLVED'

lines.append('=== VERDICT ===')
lines.append(verdict)
lines.append('covered=' + json.dumps(sorted(covered)))
lines.append('classes=' + json.dumps(classes))
Path(DUMP).write_text(NL.join(lines) + NL)

summary = {
    'pins_ok': pins_ok,
    'pins_total': len(PINS),
    'func_start': (hex(func_start) if func_start else None),
    'r5_trace_class': r5_trace.get('class'),
    'r5_trace': r5_trace,
    'r5_base_trace_class': r5_base_trace.get('class'),
    'r7_trace_class': r7_trace.get('class'),
    'r7_trace': r7_trace,
    'caller_chain': [hex(a) for a in caller_chain],
    'crit_hits': crit_hits,
    'add_then_str': add_then_str,
    'raw_occs': raw_occs,
    'lit_refs': lit_refs,
    'covered': sorted(covered),
    'classes': classes,
    'verdict': verdict,
}
Path(SUMM).write_text(json.dumps(summary))
Path(ANAL).write_text(json.dumps({'lk_sha256_pinned': LK_SHA, 'pin_rows': pin_rows, 'summary': summary, 'labels': '[O] verbatim listings and pins are ground truth modulo linear-sweep/skipdata limits [I]; backward traces are heuristic dataflow [I] with call-clobber and spill resolution; mat_value lookback is 40 instructions [I]; hardware runtime values UNKNOWN [I]; runtime reachability NOT established [I].'}, indent=2))

print('PINS_OK=%d OF %d LIT_OK=%s' % (pins_ok, len(PINS), lit_ok))
print('FUNC_START=%s' % (hex(func_start) if func_start else 'None'))
print('R5_TRACE_CLASS=%s' % r5_trace.get('class'))
print('R5_TRACE=%s' % json.dumps(r5_trace)[:600])
print('R5_BASE_TRACE_CLASS=%s' % r5_base_trace.get('class'))
print('R7_TRACE_CLASS=%s' % r7_trace.get('class'))
print('R7_TRACE=%s' % json.dumps(r7_trace)[:600])
print('CALLER_CHAIN=%s' % json.dumps([hex(a) for a in caller_chain]))
print('CRIT_HITS_N=%d ADD_THEN_STR_N=%d RAW_N=%d LIT_N=%d' % (len(crit_hits), len(add_then_str), len(raw_occs), len(lit_refs)))
for h in crit_hits:
    print('CRIT_HIT %s eff=%s field=%s src=%s' % (h['str'], h['eff'], h['field'], h['src']))
for h in add_then_str:
    print('ADD_STR %s | %s eff=%s field=%s' % (h['add'], h['str'], h['eff'], h['field']))
print('COVERED=%s' % json.dumps(sorted(covered)))
print('CLASSES=%s' % json.dumps(classes))
print('VERDICT=' + verdict)
print('DISAS_V32_DONE')
