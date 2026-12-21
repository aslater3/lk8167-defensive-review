
import hashlib, json, struct, bisect
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
DUMP = '<cache>/scratch/v27-g-writers-disas.txt'
ANAL = '<cache>/scratch/v27-g-writers-analysis.json'
SUMM = '<cache>/scratch/v27-g-writers-summary.json'
V25 = '<cache>/scratch/v25-global-provenance-analysis.json'
NL = chr(10)

blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000
FILE_END = BASE + len(blob)
MODEL_LK_END = 0x41E4706C
G = 0x41E3B170
R = 0x41E51580
BLK_SZ = 0x15BF8
FILL_END = R + (BLK_SZ & ~3)
assert FILL_END == 0x41E67178, 'FILL_END drift'
DL = 0x44FFF000
DL_END = 0x45000000
FIRST_FIT_START = 0x41E50FE8
STACK_LO = 0x41E5F1EC
STACK_HI = 0x41E671EC
S = 0x41E51560

def off(a):
    return a - BASE

def rd32(a):
    if a is None or a < BASE or a + 4 > FILE_END:
        return None
    return struct.unpack('<I', blob[off(a):off(a) + 4])[0]

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.skipdata = True
all_rows = []
for i in md.disasm(blob, BASE):
    all_rows.append({'addr': i.address, 'm': i.mnemonic, 'op': i.op_str, 'bytes': i.bytes.hex(), 'size': i.size})
addrs = [r['addr'] for r in all_rows]
addr_idx = {r['addr']: k for k, r in enumerate(all_rows)}

def window(lo, hi):
    i0 = bisect.bisect_left(addrs, lo)
    rows = []
    i = i0
    while i < len(all_rows) and all_rows[i]['addr'] < hi:
        rows.append(all_rows[i])
        i += 1
    return rows

def ins_str(r):
    return '0x%08x %s %s' % (r['addr'], r['m'], r['op'])

def fmt(rows):
    return ['0x%08x  %-8s %-40s %s' % (r['addr'], r['m'], r['op'], r['bytes']) for r in rows]

def classify(v):
    if v is None:
        return 'unknown'
    if DL <= v < DL_END:
        return 'download_range_ATTACKER_CONTROLLED'
    if R <= v < FILL_END:
        return 'fill_range_ATTACKER_INFLUENCED_POSTFILL'
    if BASE <= v < FILE_END:
        return 'lk_image_static'
    if FILE_END <= v < MODEL_LK_END:
        return 'lk_bss_static'
    if STACK_LO <= v < STACK_HI:
        return 'stack'
    if v >= FIRST_FIT_START:
        return 'heap'
    return 'other'

def mem_base_imm(op):
    i = op.find('[')
    if i == -1:
        return None, None
    j = op.find(']', i)
    if j == -1:
        return None, None
    seg = op[i + 1:j]
    parts = [p.strip() for p in seg.split(',')]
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

WRITE_MNS = ('mov', 'movs', 'movw', 'movt', 'add', 'adds', 'sub', 'subs', 'bic', 'bics', 'orr', 'orrs', 'eor', 'eors', 'lsl', 'lsls', 'lsr', 'lsrs', 'asr', 'asrs', 'mvn', 'mvns', 'and', 'ands', 'mul', 'muls', 'uxtb', 'uxth', 'sxtb', 'sxth', 'rev', 'rev16', 'clz', 'rbit', 'neg', 'negs')

def reg_ok(reg):
    return bool(reg) and (reg.startswith('r') or reg in ('ip', 'lr', 'sp'))

def is_write_to(p, reg):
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
    if depth > 3 or not reg_ok(reg) or reg == 'pc':
        return {'class': 'unknown', 'why': 'depth/reg limit'}
    for j in range(idx - 1, max(-1, idx - 40), -1):
        p = rows[j]
        m = p['m']
        op = p['op']
        if m in ('bl', 'blx'):
            if reg in ('r0', 'r1', 'r2', 'r3'):
                return {'class': 'unknown', 'why': 'call-clobber at ' + ins_str(p)}
            continue
        if not is_write_to(p, reg):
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
            return trace_value(rows, j, src, depth + 1)
        if m in ('movw', 'movt'):
            v = imm_of(op)
            if m == 'movt':
                for k in range(j - 1, max(-1, j - 5), -1):
                    q = rows[k]
                    if q['m'] == 'movw' and q['op'].split(',')[0].strip() == reg:
                        vw = imm_of(q['op'])
                        if vw is not None and v is not None:
                            v = ((v & 0xFFFF) << 16) | (vw & 0xFFFF)
                        break
                    if is_write_to(q, reg):
                        break
                return {'class': classify(v), 'value': (hex(v) if v is not None else None), 'def': ins_str(p), 'why': 'movt+movw'}
            return {'class': 'constant_partial', 'value': (hex(v) if v is not None else None), 'def': ins_str(p), 'why': 'movw'}
        if m in ('add', 'adds', 'sub', 'subs'):
            sign = 1 if m.startswith('add') else -1
            operands = parts[1:]
            if len(operands) == 1 and operands[0] == 'pc':
                t = trace_value(rows, j, reg, depth + 1)
                tv = t.get('value')
                pcv = p['addr'] + 4
                if isinstance(tv, str) and tv.startswith('0x'):
                    try:
                        v = int(tv, 16) + sign * pcv
                        return {'class': classify(v), 'value': hex(v), 'def': ins_str(p), 'why': 'reg+=pc on traced prior', 'base_trace': t}
                    except Exception:
                        pass
                return {'class': 'unknown', 'def': ins_str(p), 'why': 'reg+=pc untraced prior', 'base_trace': t}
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
            if reg_ok(base):
                t = trace_value(rows, j, base, depth + 1)
                return {'class': 'memory_load', 'def': ins_str(p), 'why': 'ldr via ' + str(base), 'imm': str(imm2), 'base_trace': t}
            return {'class': 'unknown', 'def': ins_str(p), 'why': 'ldr unhandled base ' + str(base)}
        if m == 'pop' or m.startswith('ldm'):
            return {'class': 'stack_load', 'def': ins_str(p), 'why': 'multi-reg load'}
        return {'class': 'unknown', 'def': ins_str(p), 'why': 'unhandled mnemonic ' + m}
    return {'class': 'unknown', 'why': 'no defining write within 40 ins'}

PINS = [
    (0x41E18E84, 'push', '{r4, lr}'),
    (0x41E18E86, 'ldr', 'r4, [pc, #0x24]'),
    (0x41E18E88, 'add', 'r4, pc'),
    (0x41E18E8A, 'ldr', 'r3, [r4]'),
    (0x41E18E92, 'ldr', 'r1, [r3, #0xc]'),
    (0x41E18E98, 'blx', 'r1'),
    (0x41E18EAA, 'pop', '{r4, pc}'),
    (0x41E13BFC, 'push', '{r0, r1, r2, r4, r5, r6, r7, lr}'),
    (0x41E13BFE, 'mov', 'r4, r0'),
    (0x41E13C06, 'bl', '#0x41e18e84'),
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

v25 = json.loads(Path(V25).read_text())
c25 = v25.get('conclusions') or {}
colls = [('direct', c25.get('direct_literal_refs_to_G') or []), ('mat', c25.get('materialized_refs_to_G') or []), ('movw', c25.get('movw_movt_refs_to_G') or []), ('near', c25.get('near_refs_to_G') or [])]
cand = []
seen = set()
for tag, coll in colls:
    for s in coll:
        uses = s.get('uses') or []
        if not any(u.get('kind') == 'write' for u in uses):
            continue
        ins0 = str(s.get('ins') or '')
        a = s.get('addr')
        if not isinstance(a, int):
            try:
                a = int(ins0.split()[0], 16)
            except Exception:
                continue
        dest = s.get('dest')
        if not dest:
            toks = ins0.split(None, 2)
            if len(toks) >= 3:
                dest = toks[2].split(',')[0].strip()
        if not dest:
            continue
        if a in seen:
            continue
        seen.add(a)
        cand.append({'tag': tag, 'mat_addr': a, 'mat_ins': s.get('ins'), 'dest': dest})

lines = []
lines.append('=== PINS ===')
lines.append(json.dumps(pin_rows, indent=2))
lines.append('literal@0x41e18eac=%s literal@0x41e18eb0=%s' % (str(hex(lit1) if lit1 is not None else None), str(hex(lit2) if lit2 is not None else None)))
lines.append('')
lines.append('=== CANDIDATE WRITER SITES re-derived from v25 (exact-G vs near-G by traced materialized value) ===')

exact_sites = []
near_sites = []
for w in cand:
    a = w['mat_addr']
    dest = w['dest']
    lo = max(BASE, a - 0x100)
    hi = min(FILE_END, a + 0x100)
    rows = window(lo, hi)
    mat_idx = next((i for i, r in enumerate(rows) if r['addr'] == a), None)
    entry = {'tag': w['tag'], 'mat_addr': hex(a), 'mat_ins': w['mat_ins'], 'dest': dest, 'window': [hex(lo), hex(hi)]}
    lines.append('=== SITE %s tag=%s dest=%s window %s..%s VERBATIM [O] ===' % (hex(a), w['tag'], str(dest), hex(lo), hex(hi)))
    lines.extend(fmt(rows))
    lines.append('')
    if mat_idx is None:
        entry['error'] = 'mat addr not in sweep window'
        near_sites.append(entry)
        continue
    mt = trace_value(rows, mat_idx + 1, dest)
    mv = mt.get('value')
    entry['materialized_trace'] = mt
    entry['materialized'] = mv
    exact = (mv == hex(G))
    entry['exact_G'] = exact
    if not exact:
        try:
            entry['delta_from_G'] = hex(int(mv, 16) - G)
        except Exception:
            entry['delta_from_G'] = None
        near_sites.append(entry)
        lines.append('NEAR-G SITE materialized=%s delta=%s (context only; does not set *G)' % (str(mv), str(entry.get('delta_from_G'))))
        continue
    stores = []
    for i in range(mat_idx + 1, min(len(rows), mat_idx + 80)):
        r = rows[i]
        if not r['m'].startswith('str'):
            continue
        base, imm2 = mem_base_imm(r['op'])
        if not reg_ok(base):
            continue
        bt = trace_value(rows, i, base)
        if not ((base == dest) or (bt.get('value') == hex(G))):
            continue
        parts = [x.strip() for x in r['op'].split(',')]
        src = parts[0] if parts else '?'
        tr = trace_value(rows, i, src)
        stores.append({'str_ins': ins_str(r), 'src_reg': src, 'imm': str(imm2), 'value_trace': tr})
        lines.append('G-WRITE %s src=%s trace=%s' % (ins_str(r), src, json.dumps(tr)))
    entry['stores'] = stores
    exact_sites.append(entry)
    lines.append('')

UNLINK_LO = 0x41E1E9A8
UNLINK_HI = 0x41E1EB00
unlink_rows = window(UNLINK_LO, UNLINK_HI)
hword_n = sum(1 for r in unlink_rows if r['m'] in ('.hword', '.byte'))
lines.append('=== UNLINK WINDOW 0x41e1e9a8..0x41e1eb00 VERBATIM [O] (sweep decode; hword/byte fallback rows=%d of %d [I sanity]) ===' % (hword_n, len(unlink_rows)))
lines.extend(fmt(unlink_rows))
lines.append('')
unlink_writes = []
for i, r in enumerate(unlink_rows):
    if r['m'].startswith('str'):
        base, imm2 = mem_base_imm(r['op'])
        parts = [x.strip() for x in r['op'].split(',')]
        src = parts[0] if parts else '?'
        bt = trace_value(unlink_rows, i, base) if reg_ok(base) else {'class': 'unknown'}
        unlink_writes.append({'ins': ins_str(r), 'base': str(base), 'imm': str(imm2), 'src': src, 'base_trace': bt})
unlink_cmps = [ins_str(r) for r in unlink_rows if r['m'][:3] in ('cmp', 'cbz', 'cbn', 'tst')]
lines.append('=== UNLINK DEREFERENCED WRITES [O ins, I base traces] ===')
lines.append(json.dumps(unlink_writes, indent=2))
lines.append('=== UNLINK CMP/CBZ/CBNZ/TST [O] ===')
lines.append(json.dumps(unlink_cmps, indent=2))

arith_rows = []
for w in unlink_writes:
    try:
        im = int(str(w.get('imm')), 0)
    except Exception:
        continue
    need = G - im
    arith_rows.append({'write_ins': w['ins'], 'write_offset': hex(im), 'base_needed_to_hit_G': hex(need), 'needed_class': classify(need)})
arith = {
    'G': hex(G),
    'G_below_heap_start': bool(G < FIRST_FIT_START),
    'G_below_fill_range': bool(G < R),
    'fill_range': [hex(R), hex(FILL_END)],
    'forged_node_S': hex(S),
    'per_write_base_needed': arith_rows,
    'single_V_limitation': 'FILL writes ONE repeated word V across [R,FILL_END); chunk fd and bk both inside the fill range would both read V post-fill, so an unlink write landing on G via a fill-controlled base would write V itself, not an independent download pointer, unless one of fd/bk is set by a different primitive [I].',
    'integrity_check_note': 'Integrity-check presence (FD->bk==P / BK->fd==P) is assessed from the verbatim cmp/cbz listing above [O listing, I interpretation]; runtime reachability of any unlink during sparse processing is NOT established [I/OPEN].'
}
lines.append('=== UNLINK-TO-G ARITHMETIC [I] ===')
lines.append(json.dumps(arith, indent=2))

def compact_trace(tr):
    if not isinstance(tr, dict):
        return {'class': 'unknown'}
    out = {'class': tr.get('class'), 'value': tr.get('value'), 'def': tr.get('def'), 'why': str(tr.get('why'))[:160]}
    bt = tr.get('base_trace')
    if isinstance(bt, dict):
        out['base_trace'] = compact_trace(bt)
    return out

compact = {
    'pins_ok': pins_ok,
    'pins_total': len(PINS),
    'exact_sites': [{'mat_ins': e.get('mat_ins'), 'dest': e.get('dest'), 'materialized': e.get('materialized'), 'stores': [{'str': s.get('str_ins'), 'src': s.get('src_reg'), 'trace': compact_trace(s.get('value_trace'))} for s in (e.get('stores') or [])]} for e in exact_sites],
    'near_sites': [{'mat_ins': e.get('mat_ins'), 'dest': e.get('dest'), 'materialized': e.get('materialized'), 'delta': e.get('delta_from_G')} for e in near_sites],
    'unlink_writes': [{'ins': w['ins'], 'imm': w['imm'], 'base_class': (w.get('base_trace') or {}).get('class')} for w in unlink_writes],
    'unlink_cmps': unlink_cmps,
    'unlink_hword_fallback': [hword_n, len(unlink_rows)],
    'arith': arith
}
analysis = {
    'lk_sha256_pinned': LK_SHA,
    'G': hex(G),
    'pin_rows': pin_rows,
    'exact_sites': exact_sites,
    'near_sites': near_sites,
    'unlink_writes': unlink_writes,
    'unlink_cmps': unlink_cmps,
    'unlink_to_G_arithmetic': arith,
    'labels': '[O] verbatim sweep listings and pin checks are ground truth modulo linear-sweep/skipdata limits [I]; value traces are heuristic backward dataflow over +/-0x100 windows [I]; runtime order/reachability of writers relative to the sink call is NOT established statically [I]; hardware value of *(G) UNKNOWN [I].'
}
Path(DUMP).write_text(NL.join(lines) + NL)
Path(ANAL).write_text(json.dumps(analysis, indent=2))
Path(SUMM).write_text(json.dumps(compact))

print('PINS_OK=%d OF %d' % (pins_ok, len(PINS)))
print('EXACT_SITES=%d NEAR_SITES=%d' % (len(exact_sites), len(near_sites)))
for e in exact_sites:
    print('EXACT %s dest=%s materialized=%s nstores=%d' % (str(e.get('mat_ins')), str(e.get('dest')), str(e.get('materialized')), len(e.get('stores') or [])))
    for s in (e.get('stores') or []):
        tr = s.get('value_trace') or {}
        print('  STORE %s class=%s value=%s' % (str(s.get('str_ins')), str(tr.get('class')), str(tr.get('value'))))
for e in near_sites:
    print('NEAR %s dest=%s materialized=%s delta=%s' % (str(e.get('mat_ins')), str(e.get('dest')), str(e.get('materialized')), str(e.get('delta_from_G'))))
print('UNLINK_WRITES_N=%d CMPS_N=%d HWORD_FALLBACK=%d/%d' % (len(unlink_writes), len(unlink_cmps), hword_n, len(unlink_rows)))
print('SUMMARY_JSON=' + json.dumps(compact))
print('DISAS_V27_DONE')
