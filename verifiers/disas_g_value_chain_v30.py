
import hashlib, json, struct, bisect
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
DUMP = '<cache>/scratch/v30-g-value-chain-disas.txt'
ANAL = '<cache>/scratch/v30-g-value-chain-analysis.json'
SUMM = '<cache>/scratch/v30-g-value-chain-summary.json'
NL = chr(10)
blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000
FILE_END = BASE + len(blob)
MODEL_LK_END = 0x41E4706C
G = 0x41E3B170
DL = 0x44FFF000
DL_END = 0x45000000
R = 0x41E51580
FILL_END = 0x41E67178
FIRST_FIT_START = 0x41E50FE8
STACK_LO = 0x41E5F1EC
STACK_HI = 0x41E671EC
WRITER = 0x41E18DEC
CALL = 0x41E17D54
STORE = 0x41E18E2A
MOV_R4_R0 = 0x41E18DEE
MAT_IP = 0x41E18E28
C_LIT = 0x41E17D38
C_DEF = 0x41E17D40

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
    if FILE_END <= v < MODEL_LK_END:
        return 'lk_bss_static'
    if STACK_LO <= v < STACK_HI:
        return 'stack'
    if v >= FIRST_FIT_START:
        return 'heap'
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

WRITE_MNS = ('mov', 'movs', 'movw', 'movt', 'add', 'adds', 'sub', 'subs', 'bic', 'bics', 'orr', 'orrs', 'eor', 'eors', 'lsl', 'lsls', 'lsr', 'lsrs', 'asr', 'asrs', 'mvn', 'mvns', 'and', 'ands', 'mul', 'muls', 'uxtb', 'uxth', 'sxtb', 'sxth', 'rev', 'rev16', 'clz', 'rbit', 'neg', 'negs')

def reg_ok(reg):
    return bool(reg) and (reg.startswith('r') or reg in ('ip', 'lr', 'sp'))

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

def regs_in_braces(op):
    i = op.find('{')
    if i == -1:
        return []
    j = op.find('}', i)
    if j == -1:
        return []
    return [x.strip() for x in op[i + 1:j].split(',') if x.strip()]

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
    (0x41E18EAA, 'pop', '{r4, pc}'),
    (0x41E13BFC, 'push', '{r0, r1, r2, r4, r5, r6, r7, lr}'),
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

lines = []
lines.append('=== PINS ===')
lines.append(json.dumps(pin_rows, indent=2))
lines.append('literal@0x41e18eac=%s literal@0x41e18eb0=%s' % (hex(lit1), hex(lit2)))
lines.append('')

w_rows = window(WRITER, 0x41E18E60)
lines.append('=== WRITER FUNCTION WINDOW 0x41e18dec..0x41e18e60 VERBATIM [O] ===')
lines.extend(fmt(w_rows))
lines.append('')
first_r4_write = None
for r in w_rows:
    if writes_reg(r, 'r4'):
        first_r4_write = ins_str(r)
        break
r4_writes_before_store = [ins_str(r) for r in w_rows if MOV_R4_R0 < r['addr'] < STORE and writes_reg(r, 'r4')]
ip_mat = {'equals_G': False}
for i, r in enumerate(w_rows):
    if r['addr'] == MAT_IP:
        for j in range(i - 1, max(-1, i - 6), -1):
            p = w_rows[j]
            if p['m'].startswith('ldr') and p['op'].split(',')[0].strip() == 'ip' and '[pc' in p['op']:
                b, im = mem_base_imm(p['op'])
                if isinstance(im, int):
                    la = ((p['addr'] + 4) & ~3) + im
                    lv = rd32(la)
                    if lv is not None:
                        ipv = lv + (r['addr'] + 4)
                        ip_mat = {'ldr': ins_str(p), 'literal_addr': hex(la), 'literal_value': hex(lv), 'add': ins_str(r), 'materialized': hex(ipv), 'equals_G': ipv == G}
                break
        break
taskA_ok = bool(first_r4_write) and first_r4_write.startswith('0x41e18dee mov r4, r0') and (len(r4_writes_before_store) == 0) and bool(ip_mat.get('equals_G'))

c_rows = window(0x41E17D00, 0x41E17D60)
lines.append('=== CALLER WINDOW 0x41e17d00..0x41e17d60 VERBATIM [O] ===')
lines.extend(fmt(c_rows))
lines.append('')
r0_write_seq = [ins_str(r) for r in c_rows if C_LIT <= r['addr'] < CALL and writes_reg(r, 'r0')]
calls_in_between = [ins_str(r) for r in c_rows if C_LIT < r['addr'] < CALL and r['m'] in ('bl', 'blx')]
r0_calc = {}
for r in c_rows:
    if r['addr'] == C_LIT:
        b, im = mem_base_imm(r['op'])
        if isinstance(im, int):
            la = ((r['addr'] + 4) & ~3) + im
            lv = rd32(la)
            r0_calc['ldr'] = ins_str(r)
            r0_calc['literal_addr'] = hex(la)
            r0_calc['literal_value'] = (hex(lv) if lv is not None else None)
    if r['addr'] == C_DEF:
        lv = r0_calc.get('literal_value')
        if lv is not None:
            v = int(lv, 16) + (r['addr'] + 4)
            r0_calc['add'] = ins_str(r)
            r0_calc['r0_at_call'] = hex(v)
            r0_calc['r0_class'] = classify(v)
seq_ok = (len(r0_write_seq) == 2) and r0_write_seq[0].startswith('0x41e17d38 ldr r0') and r0_write_seq[1].startswith('0x41e17d40 add r0, pc')
r0_confirmed = bool(seq_ok) and (len(calls_in_between) == 0) and (r0_calc.get('r0_class') == 'lk_bss_static')
B = int(r0_calc['r0_at_call'], 16) if (r0_confirmed and r0_calc.get('r0_at_call')) else None

callers = []
for r in all_rows:
    if r['m'] in ('bl', 'blx'):
        op = r['op'].strip()
        if op.startswith('#'):
            try:
                t = int(op[1:], 0)
            except Exception:
                continue
            if (t & ~1) == WRITER:
                callers.append(ins_str(r))

targets = {G}
if B is not None:
    for o in (0, 4, 0xC, 0x14, 0x18):
        targets.add(B + o)
targets = sorted(targets)

sym = {}
hits = []

def sym_tok(tok, addr):
    if tok == 'pc':
        return ('lit', addr + 4)
    if tok.startswith('#'):
        try:
            return ('lit', int(tok[1:], 0))
        except Exception:
            return ('unknown', None)
    if reg_ok(tok):
        return sym.get(tok, ('unknown', None))
    return ('unknown', None)

for idx, r in enumerate(all_rows):
    m = r['m']
    op = r['op']
    parts = [x.strip() for x in op.split(',')] if op else []
    first = parts[0] if parts else ''
    if m in ('bl', 'blx'):
        for reg2 in ('r0', 'r1', 'r2', 'r3', 'ip', 'lr'):
            sym[reg2] = ('unknown', None)
        continue
    if m.startswith('ldrd'):
        for reg2 in parts[:2]:
            if reg_ok(reg2):
                sym[reg2] = ('unknown', None)
        continue
    if m.startswith('ldr') and reg_ok(first):
        b, im = mem_base_imm(op)
        if b == 'pc' and isinstance(im, int):
            la = ((r['addr'] + 4) & ~3) + im
            lv = rd32(la)
            sym[first] = ('lit', lv) if lv is not None else ('unknown', None)
        elif b == 'sp' and isinstance(im, int):
            sym[first] = ('stack', im)
        elif reg_ok(b):
            sym[first] = ('mem', None)
        else:
            sym[first] = ('unknown', None)
        continue
    if m in ('mov', 'movs') and len(parts) >= 2 and reg_ok(first):
        src = parts[1]
        if src.startswith('#'):
            v = imm_of(op)
            sym[first] = ('lit', v) if v is not None else ('unknown', None)
        elif src == 'pc':
            sym[first] = ('lit', r['addr'] + 4)
        elif reg_ok(src):
            sym[first] = sym.get(src, ('unknown', None))
        else:
            sym[first] = ('unknown', None)
        continue
    if m in ('movw', 'movt') and reg_ok(first):
        v = imm_of(op)
        if m == 'movw':
            sym[first] = ('litlo', v)
        else:
            prev = sym.get(first)
            if prev and prev[0] == 'litlo' and v is not None and prev[1] is not None:
                sym[first] = ('lit', ((v & 0xFFFF) << 16) | (prev[1] & 0xFFFF))
            else:
                sym[first] = ('unknown', None)
        continue
    if m in ('add', 'adds', 'sub', 'subs') and reg_ok(first):
        ops = parts[1:]
        if len(parts) == 2:
            terms = [sym.get(first, ('unknown', None)), sym_tok(ops[0], r['addr'])]
        else:
            terms = [sym_tok(t, r['addr']) for t in ops]
        vals = []
        okp = True
        for kind, val in terms:
            if kind == 'lit' and val is not None:
                vals.append(val)
            else:
                okp = False
        if okp and vals:
            if m.startswith('add'):
                total = sum(vals)
            else:
                total = vals[0] - sum(vals[1:])
            sym[first] = ('lit', total)
        else:
            sym[first] = ('unknown', None)
        continue
    if m == 'pop' or m.startswith('ldm'):
        for reg2 in regs_in_braces(op):
            if reg_ok(reg2):
                sym[reg2] = ('stack', None)
        continue
    if m.startswith('str'):
        b, im = mem_base_imm(op)
        if reg_ok(b):
            bs = sym.get(b, ('unknown', None))
            if bs[0] == 'lit' and bs[1] is not None:
                imm2 = im if isinstance(im, int) else 0
                eff = bs[1] + imm2
                if eff in targets:
                    ss = sym.get(first, ('unknown', None)) if reg_ok(first) else ('unknown', None)
                    if ss[0] == 'lit':
                        sclass = classify(ss[1])
                        sval = (hex(ss[1]) if ss[1] is not None else None)
                    elif ss[0] == 'stack':
                        sclass = 'stack_load'
                        sval = None
                    elif ss[0] == 'mem':
                        sclass = 'memory_load'
                        sval = None
                    else:
                        sclass = 'unknown'
                        sval = None
                    hits.append({'target': hex(eff), 'str': ins_str(r), 'src': first, 'src_class': sclass, 'src_value': sval})
        continue
    if reg_ok(first) and writes_reg(r, first):
        sym[first] = ('unknown', None)

hit_classes = [h['src_class'] for h in hits]
targets_with_hits = sorted(set(h['target'] for h in hits))
targets_without_hits = [hex(t) for t in targets if hex(t) not in targets_with_hits]
STATIC_CLASSES = ('lk_image_static', 'lk_bss_static', 'other')
if B is None:
    verdict = 'G_WRITER_ENTRY_R0_UNRESOLVED'
elif any('ATTACKER' in c for c in hit_classes):
    verdict = 'G_FIELD_WRITER_ATTACKER_INFLUENCED_CANDIDATE'
elif len(hit_classes) > 0 and (not targets_without_hits) and all(c in STATIC_CLASSES for c in hit_classes):
    verdict = 'G_CHAIN_ALL_STATIC_BOUNDED_NEGATIVE'
else:
    verdict = 'G_FIELD_PROVENANCE_PARTIALLY_UNRESOLVED'

lines.append('=== TASK A CHECKS ===')
lines.append(json.dumps({'first_r4_write': first_r4_write, 'r4_writes_before_store': r4_writes_before_store, 'ip_mat': ip_mat, 'taskA_ok': taskA_ok}, indent=2))
lines.append('=== TASK B CHECKS ===')
lines.append(json.dumps({'r0_write_seq': r0_write_seq, 'calls_in_between': calls_in_between, 'r0_calc': r0_calc, 'r0_confirmed': r0_confirmed}, indent=2))
lines.append('=== TASK C CALLERS ===')
lines.append(json.dumps(callers, indent=2))
lines.append('=== TASK D FORWARD SYMBOLIC SCAN (heuristic [I], linear sweep) ===')
lines.append('targets=' + json.dumps([hex(t) for t in targets]))
lines.append('targets_without_hits=' + json.dumps(targets_without_hits))
lines.append(json.dumps(hits[:80], indent=2))
Path(DUMP).write_text(NL.join(lines) + NL)

summary = {
    'pins_ok': pins_ok,
    'pins_total': len(PINS),
    'taskA_ok': taskA_ok,
    'first_r4_write': first_r4_write,
    'r4_writes_before_store': r4_writes_before_store,
    'ip_materialized': ip_mat.get('materialized'),
    'ip_equals_G': ip_mat.get('equals_G'),
    'r0_write_seq': r0_write_seq,
    'calls_in_between': calls_in_between,
    'r0_literal_addr': r0_calc.get('literal_addr'),
    'r0_literal_value': r0_calc.get('literal_value'),
    'r0_at_call': r0_calc.get('r0_at_call'),
    'r0_class': r0_calc.get('r0_class'),
    'r0_confirmed': r0_confirmed,
    'callers': callers,
    'targets': [hex(t) for t in targets],
    'targets_without_hits': targets_without_hits,
    'hits': hits[:80],
    'hits_total': len(hits),
    'verdict': verdict,
}
Path(SUMM).write_text(json.dumps(summary))
Path(ANAL).write_text(json.dumps({'lk_sha256_pinned': LK_SHA, 'pin_rows': pin_rows, 'taskA': {'first_r4_write': first_r4_write, 'r4_writes_before_store': r4_writes_before_store, 'ip_mat': ip_mat, 'ok': taskA_ok}, 'taskB': {'r0_write_seq': r0_write_seq, 'calls_in_between': calls_in_between, 'r0_calc': r0_calc, 'confirmed': r0_confirmed}, 'callers': callers, 'targets': [hex(t) for t in targets], 'targets_without_hits': targets_without_hits, 'hits': hits, 'verdict': verdict, 'labels': '[O] verbatim listings and pins are ground truth modulo linear-sweep/skipdata limits [I]; Task A/B windowed checks are rigorous within their windows [O/I]; Task D forward symbolic scan is a linear-sweep heuristic [I] with cross-function value leakage and unenumerated base+offset patterns; BSS zero-init assumed; hardware runtime values UNKNOWN [I]; runtime reachability/ordering NOT established [I].'}, indent=2))

print('PINS_OK=%d OF %d LIT_OK=%s' % (pins_ok, len(PINS), lit_ok))
print('TASKA_OK=%s FIRST_R4_WRITE=%s R4_WRITES_BEFORE_STORE=%s IP_MAT=%s EQUALS_G=%s' % (taskA_ok, first_r4_write, json.dumps(r4_writes_before_store), ip_mat.get('materialized'), ip_mat.get('equals_G')))
print('R0_WRITE_SEQ=%s' % json.dumps(r0_write_seq))
print('CALLS_IN_BETWEEN=%s' % json.dumps(calls_in_between))
print('R0_LITERAL=%s VALUE=%s R0_AT_CALL=%s CLASS=%s CONFIRMED=%s' % (r0_calc.get('literal_addr'), r0_calc.get('literal_value'), r0_calc.get('r0_at_call'), r0_calc.get('r0_class'), r0_confirmed))
print('CALLERS_N=%d CALLERS=%s' % (len(callers), json.dumps(callers)))
print('TARGETS=%s' % json.dumps([hex(t) for t in targets]))
print('TARGETS_WITHOUT_HITS=%s' % json.dumps(targets_without_hits))
print('HITS_TOTAL=%d' % len(hits))
for h in hits[:40]:
    print('HIT %s src=%s class=%s val=%s | %s' % (h['target'], h['src'], h['src_class'], h['src_value'], h['str']))
print('VERDICT=' + verdict)
print('DISAS_V30_DONE')
