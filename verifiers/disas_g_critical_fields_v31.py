
import hashlib, json, struct, bisect
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
DUMP = '<cache>/scratch/v31-g-critical-fields-disas.txt'
ANAL = '<cache>/scratch/v31-g-critical-fields-analysis.json'
SUMM = '<cache>/scratch/v31-g-critical-fields-summary.json'
NL = chr(10)
blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000
FILE_END = BASE + len(blob)
G = 0x41E3B170
B = 0x41E3AF48
CRITICAL = {B + 0xC: 'precb_blx_target', B + 0x14: 'sink_blx_r4_target', B + 0x18: 'sink_blx_r1_target'}
DL = 0x44FFF000
DL_END = 0x45000000
R = 0x41E51580
FILL_END = 0x41E67178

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

PINS = [
    (0x41E18DEE, 'mov', 'r4, r0'),
    (0x41E18E28, 'add', 'ip, pc'),
    (0x41E18E2A, 'str.w', 'r4, [ip]'),
    (0x41E17D54, 'bl', '#0x41e18dec'),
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
if pins_ok != len(PINS):
    print('PIN_FAIL_DO_NOT_CLAIM pins_ok=%d of %d' % (pins_ok, len(PINS)))
    raise SystemExit(1)

lines = []
lines.append('=== PINS ===')
lines.append(json.dumps(pin_rows, indent=2))
lines.append('')

# PATTERN 1: Direct materialization of the exact critical addresses via ldr-literal + add-pc
lines.append('=== PATTERN 1: Direct materialization of critical addresses (ldr literal + add pc) ===')
direct_mats = []
for idx, r in enumerate(all_rows):
    if r['m'] not in ('add', 'adds'):
        continue
    parts = [p.strip() for p in r['op'].split(',')]
    if 'pc' not in parts:
        continue
    dest = parts[0]
    for j in range(idx - 1, max(-1, idx - 9), -1):
        p = all_rows[j]
        pf = p['op'].split(',')[0].strip()
        if p['m'].startswith('ldr') and '[pc' in p['op'] and pf == dest:
            b2, im2 = mem_base_imm(p['op'])
            if isinstance(im2, int):
                la = ((p['addr'] + 4) & ~3) + im2
                lv = rd32(la)
                if lv is not None:
                    mat = lv + (r['addr'] + 4)
                    mat_aligned = lv + ((r['addr'] + 4) & ~3)
                    for cand in (mat, mat_aligned):
                        if cand in CRITICAL or (B <= cand < B + 0x20):
                            direct_mats.append({'mat_ins': ins_str(r), 'ldr_ins': ins_str(p), 'materialized': hex(cand), 'field': CRITICAL.get(cand, 'B+0x%x' % (cand - B))})
            break
        if pf == dest and p['m'] not in ('add', 'adds'):
            break
lines.append(json.dumps(direct_mats, indent=2))

# PATTERN 2: movw/movt pairs materializing critical addresses
lines.append('')
lines.append('=== PATTERN 2: movw/movt pairs materializing critical addresses ===')
movw_mats = []
for idx, r in enumerate(all_rows):
    if r['m'] != 'movw':
        continue
    v = imm_of(r['op'])
    if v is None:
        continue
    dest = r['op'].split(',')[0].strip()
    for k in range(idx + 1, min(len(all_rows), idx + 5)):
        p = all_rows[k]
        if p['m'] == 'movt' and p['op'].split(',')[0].strip() == dest:
            v2 = imm_of(p['op'])
            if v2 is not None:
                full = ((v2 & 0xFFFF) << 16) | (v & 0xFFFF)
                if full in CRITICAL or (B <= full < B + 0x20):
                    movw_mats.append({'ins': ins_str(r) + ' ; ' + ins_str(p), 'materialized': hex(full), 'field': CRITICAL.get(full, 'B+0x%x' % (full - B))})
            break
lines.append(json.dumps(movw_mats, indent=2))

# PATTERN 3: Any str instruction where the base register could hold B and offset matches critical fields
# Look for: materialization of B (or B±small) followed by str with matching offset
lines.append('')
lines.append('=== PATTERN 3: Base=B (or near-B) + offset store patterns ===')
base_offset_stores = []
for idx, r in enumerate(all_rows):
    if not r['m'].startswith('str'):
        continue
    b, im = mem_base_imm(r['op'])
    if not reg_ok(b) or not isinstance(im, int):
        continue
    # Check if this offset would hit a critical field when base=B
    eff_if_B = B + im
    if eff_if_B not in CRITICAL:
        continue
    # Now trace back what the base register holds
    # Look back up to 30 instructions for a materialization of B or near-B
    for j in range(idx - 1, max(-1, idx - 30), -1):
        p = all_rows[j]
        pf = p['op'].split(',')[0].strip() if p['op'] else ''
        if p['m'] in ('bl', 'blx'):
            if b in ('r0', 'r1', 'r2', 'r3'):
                break
            continue
        # Check for add reg, pc pattern (materialization)
        if p['m'] in ('add', 'adds') and pf == b and 'pc' in p['op']:
            # Found a pc-relative materialization; compute the value
            for k in range(j - 1, max(-1, j - 9), -1):
                q = all_rows[k]
                qf = q['op'].split(',')[0].strip() if q['op'] else ''
                if q['m'].startswith('ldr') and '[pc' in q['op'] and qf == b:
                    b3, im3 = mem_base_imm(q['op'])
                    if isinstance(im3, int):
                        la = ((q['addr'] + 4) & ~3) + im3
                        lv = rd32(la)
                        if lv is not None:
                            base_val = lv + (p['addr'] + 4)
                            base_val_aligned = lv + ((p['addr'] + 4) & ~3)
                            for bv in (base_val, base_val_aligned):
                                actual_eff = bv + im
                                if actual_eff in CRITICAL or (B <= actual_eff < B + 0x20):
                                    src = r['op'].split(',')[0].strip()
                                    base_offset_stores.append({
                                        'str_ins': ins_str(r),
                                        'base_reg': b,
                                        'base_materialized': hex(bv),
                                        'offset': hex(im),
                                        'effective_addr': hex(actual_eff),
                                        'field': CRITICAL.get(actual_eff, 'B+0x%x' % (actual_eff - B)),
                                        'src_reg': src,
                                        'mat_ins': ins_str(p),
                                        'ldr_ins': ins_str(q)
                                    })
                    break
            break
        # Check for movw/movt materialization
        if p['m'] == 'movt' and pf == b:
            for k in range(j - 1, max(-1, j - 5), -1):
                q = all_rows[k]
                if q['m'] == 'movw' and q['op'].split(',')[0].strip() == b:
                    vw = imm_of(q['op'])
                    vt = imm_of(p['op'])
                    if vw is not None and vt is not None:
                        base_val = ((vt & 0xFFFF) << 16) | (vw & 0xFFFF)
                        actual_eff = base_val + im
                        if actual_eff in CRITICAL or (B <= actual_eff < B + 0x20):
                            src = r['op'].split(',')[0].strip()
                            base_offset_stores.append({
                                'str_ins': ins_str(r),
                                'base_reg': b,
                                'base_materialized': hex(base_val),
                                'offset': hex(im),
                                'effective_addr': hex(actual_eff),
                                'field': CRITICAL.get(actual_eff, 'B+0x%x' % (actual_eff - B)),
                                'src_reg': src,
                                'mat_ins': ins_str(q) + ' ; ' + ins_str(p)
                            })
                    break
            break
        # If we hit a write to the base register that is not a materialization, stop
        if pf == b and p['m'] not in ('add', 'adds', 'mov', 'movs', 'movw', 'movt'):
            break
lines.append(json.dumps(base_offset_stores, indent=2))

# PATTERN 4: Raw data words in the image equal to critical addresses (pointer tables)
lines.append('')
lines.append('=== PATTERN 4: Raw data words equal to critical addresses ===')
raw_occs = []
for a in range(BASE, FILE_END - 3, 4):
    v = rd32(a)
    if v in CRITICAL:
        raw_occs.append({'addr': hex(a), 'value': hex(v), 'field': CRITICAL[v]})
lines.append(json.dumps(raw_occs, indent=2))

# PATTERN 5: Any code reference (ldr literal) where the literal VALUE equals a critical address
lines.append('')
lines.append('=== PATTERN 5: ldr-literal where literal value == critical address ===')
lit_refs = []
for idx, r in enumerate(all_rows):
    if not r['m'].startswith('ldr') or '[pc' not in r['op']:
        continue
    b, im = mem_base_imm(r['op'])
    if not isinstance(im, int):
        continue
    la = ((r['addr'] + 4) & ~3) + im
    lv = rd32(la)
    if lv in CRITICAL:
        lit_refs.append({'ins': ins_str(r), 'literal_addr': hex(la), 'literal_value': hex(lv), 'field': CRITICAL[lv]})
lines.append(json.dumps(lit_refs, indent=2))

# PATTERN 6: Cross-reference from RCP-56 - the caller window showed str r5,[r0,#0x18] at 0x41e17d52
# r0=B at that point, so this writes B+0x18. Let's trace r5 at that instruction.
lines.append('')
lines.append('=== PATTERN 6: Trace r5 source at 0x41e17d52 (str r5,[r0,#0x18] writing B+0x18) ===')
c_rows = window(0x41E17D00, 0x41E17D60)
r5_trace = []
for idx, r in enumerate(c_rows):
    if r['addr'] == 0x41E17D52:
        for j in range(idx - 1, max(-1, idx - 40), -1):
            p = c_rows[j]
            pf = p['op'].split(',')[0].strip() if p['op'] else ''
            if p['m'] in ('bl', 'blx'):
                r5_trace.append({'event': 'call_clobber', 'ins': ins_str(p)})
                break
            if pf == 'r5' and (p['m'].startswith('ldr') or p['m'] in ('mov', 'movs', 'movw', 'movt', 'add', 'adds', 'sub', 'subs')):
                r5_trace.append({'event': 'r5_write', 'ins': ins_str(p)})
                # If it is a load, trace the base
                if p['m'].startswith('ldr'):
                    b5, im5 = mem_base_imm(p['op'])
                    r5_trace.append({'event': 'r5_load_base', 'base': str(b5), 'imm': str(im5)})
                break
lines.append(json.dumps(r5_trace, indent=2))

# Also trace r3 at 0x41e17d44 (str r3,[r0,#4] writing B+4)
lines.append('')
lines.append('=== PATTERN 6b: Trace r3 source at 0x41e17d44 (str r3,[r0,#4] writing B+4) ===')
r3_trace = []
for idx, r in enumerate(c_rows):
    if r['addr'] == 0x41E17D44:
        for j in range(idx - 1, max(-1, idx - 40), -1):
            p = c_rows[j]
            pf = p['op'].split(',')[0].strip() if p['op'] else ''
            if p['m'] in ('bl', 'blx'):
                r3_trace.append({'event': 'call_clobber', 'ins': ins_str(p)})
                break
            if pf == 'r3' and (p['m'].startswith('ldr') or p['m'] in ('mov', 'movs', 'movw', 'movt', 'add', 'adds', 'sub', 'subs')):
                r3_trace.append({'event': 'r3_write', 'ins': ins_str(p)})
                if p['m'].startswith('ldr'):
                    b3, im3 = mem_base_imm(p['op'])
                    r3_trace.append({'event': 'r3_load_base', 'base': str(b3), 'imm': str(im3)})
                break
lines.append(json.dumps(r3_trace, indent=2))

# Summary
all_findings = {
    'direct_mats': direct_mats,
    'movw_mats': movw_mats,
    'base_offset_stores': base_offset_stores,
    'raw_occs': raw_occs,
    'lit_refs': lit_refs,
    'r5_trace_at_0x41e17d52': r5_trace,
    'r3_trace_at_0x41e17d44': r3_trace,
}

# Verdict logic
crit_fields_covered = set()
for coll in (direct_mats, movw_mats, base_offset_stores, raw_occs, lit_refs):
    for item in coll:
        f = item.get('field', '')
        if f in ('precb_blx_target', 'sink_blx_r4_target', 'sink_blx_r1_target'):
            crit_fields_covered.add(f)

attacker_found = False
for coll in (direct_mats, movw_mats, base_offset_stores):
    for item in coll:
        # Check if any source value class is attacker-controlled
        pass  # src class tracing would need deeper analysis

verdict = 'CRITICAL_FIELDS_NO_WRITER_FOUND' if not crit_fields_covered else 'CRITICAL_FIELDS_WRITERS_LOCATED'
if base_offset_stores or direct_mats or movw_mats:
    verdict = 'CRITICAL_FIELDS_WRITERS_LOCATED_REQUIRES_SRC_TRACE'

lines.append('')
lines.append('=== VERDICT ===')
lines.append(verdict)
lines.append('crit_fields_covered=' + json.dumps(sorted(crit_fields_covered)))

Path(DUMP).write_text(NL.join(lines) + NL)

summary = {
    'pins_ok': pins_ok,
    'pins_total': len(PINS),
    'direct_mats_n': len(direct_mats),
    'movw_mats_n': len(movw_mats),
    'base_offset_stores_n': len(base_offset_stores),
    'raw_occs_n': len(raw_occs),
    'lit_refs_n': len(lit_refs),
    'crit_fields_covered': sorted(crit_fields_covered),
    'base_offset_stores': base_offset_stores,
    'direct_mats': direct_mats,
    'movw_mats': movw_mats,
    'r5_trace': r5_trace,
    'r3_trace': r3_trace,
    'verdict': verdict,
}
Path(SUMM).write_text(json.dumps(summary))
Path(ANAL).write_text(json.dumps({'lk_sha256_pinned': LK_SHA, 'findings': all_findings, 'verdict': verdict, 'labels': '[O] verbatim sweep listings and pins are ground truth modulo linear-sweep/skipdata limits [I]; pattern scans are heuristic [I] with unenumerated address-computation patterns; hardware runtime values UNKNOWN [I].'}, indent=2))

print('PINS_OK=%d OF %d' % (pins_ok, len(PINS)))
print('DIRECT_MATS_N=%d MOVW_MATS_N=%d BASE_OFFSET_STORES_N=%d RAW_OCCS_N=%d LIT_REFS_N=%d' % (len(direct_mats), len(movw_mats), len(base_offset_stores), len(raw_occs), len(lit_refs)))
print('CRIT_FIELDS_COVERED=%s' % json.dumps(sorted(crit_fields_covered)))
for s in base_offset_stores:
    print('BASE_OFFSET_STORE %s base=%s mat=%s off=%s eff=%s field=%s src=%s' % (s['str_ins'], s['base_reg'], s['base_materialized'], s['offset'], s['effective_addr'], s['field'], s['src_reg']))
for d in direct_mats:
    print('DIRECT_MAT %s -> %s field=%s' % (d['mat_ins'], d['materialized'], d['field']))
for m in movw_mats:
    print('MOVW_MAT %s -> %s field=%s' % (m['ins'], m['materialized'], m['field']))
print('R5_TRACE=%s' % json.dumps(r5_trace))
print('R3_TRACE=%s' % json.dumps(r3_trace))
print('VERDICT=' + verdict)
print('DISAS_V31_DONE')
