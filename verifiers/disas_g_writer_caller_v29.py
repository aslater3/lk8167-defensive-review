
import hashlib, json, struct, bisect
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
DUMP = '<cache>/scratch/v29-g-writer-caller-disas.txt'
ANAL = '<cache>/scratch/v29-g-writer-caller-analysis.json'
SUMM = '<cache>/scratch/v29-g-writer-caller-summary.json'
NL = chr(10)
blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000
FILE_END = BASE + len(blob)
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

def off(a):
    return a - BASE

def rd32(a):
    if a is None or a < BASE or a + 4 > FILE_END:
        return None
    return struct.unpack('<I', blob[off(a):off(a)+4])[0]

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
    parts = [p.strip() for p in op[i+1:j].split(',')]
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

WRITE_MNS = ('mov','movs','movw','movt','add','adds','sub','subs','bic','bics','orr','orrs','eor','eors','lsl','lsls','lsr','lsrs','asr','asrs','mvn','mvns','and','ands','mul','muls','uxtb','uxth','sxtb','sxth','rev','rev16','clz','rbit','neg','negs')

def reg_ok(reg):
    return bool(reg) and (reg.startswith('r') or reg in ('ip','lr','sp'))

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
    if depth > 8 or not reg_ok(reg) or reg == 'pc':
        return {'class': 'unknown', 'why': 'depth/reg limit'}
    for j in range(idx - 1, max(-1, idx - 400), -1):
        p = rows[j]
        m = p['m']
        op = p['op']
        if m in ('bl', 'blx'):
            if reg in ('r0','r1','r2','r3'):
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
            if base == 'sp' and isinstance(imm2, int):
                for k in range(j - 1, max(-1, j - 80), -1):
                    q = rows[k]
                    if not q['m'].startswith('str'):
                        continue
                    b2, im2 = mem_base_imm(q['op'])
                    if b2 == 'sp' and im2 == imm2:
                        src = q['op'].split(',')[0].strip()
                        t = trace_value(rows, k, src, depth + 1)
                        t['why'] = 'stack spill via ' + ins_str(q)
                        return t
                return {'class': 'stack_load', 'def': ins_str(p), 'why': 'ldr via sp', 'imm': imm2}
            if reg_ok(base):
                t = trace_value(rows, j, base, depth + 1)
                return {'class': 'memory_load', 'def': ins_str(p), 'why': 'ldr via ' + str(base), 'imm': str(imm2), 'base_trace': t}
            return {'class': 'unknown', 'def': ins_str(p), 'why': 'ldr unhandled base ' + str(base)}
        if m == 'pop' or m.startswith('ldm'):
            return {'class': 'stack_load', 'def': ins_str(p), 'why': 'multi-reg load'}
        return {'class': 'unknown', 'def': ins_str(p), 'why': 'unhandled mnemonic ' + m}
    return {'class': 'unknown', 'why': 'no defining write within 400 ins'}

def find_func_start(addr):
    for a in range(addr, max(BASE, addr - 0x800), -2):
        k = addr_idx.get(a)
        if k is None:
            continue
        r = all_rows[k]
        if r['m'] == 'push' and 'lr' in r['op']:
            return a
    return None

def find_func_end(start):
    for a in range(start, min(FILE_END, start + 0x800), 2):
        k = addr_idx.get(a)
        if k is None:
            continue
        r = all_rows[k]
        if r['m'] == 'pop' and 'pc' in r['op']:
            return a + r['size']
    return None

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
    (0x41E18E28, 'add', 'ip, pc'),
    (0x41E18E2A, 'str.w', 'r4, [ip]'),
    (0x41E17D54, 'bl', '#0x41e18dec'),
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

# Function-bound scan failed last round; use a generous fixed window around the call site instead.
# The trace_value lookback is 400 instructions, so a 0x600-byte backward window is sufficient.
caller_start = max(BASE, CALL - 0x600)
caller_end = min(FILE_END, CALL + 0x200)
caller_rows = window(caller_start, caller_end)
call_idx = next((i for i, r in enumerate(caller_rows) if r['addr'] == CALL), None)
if call_idx is None:
    print('CALL_SITE_NOT_IN_FIXED_WINDOW')
    raise SystemExit(1)
# Also detect actual function bounds within the window for reporting
_fs = find_func_start(CALL)
_fe = find_func_end(_fs) if _fs is not None else None
detected_bounds = (hex(_fs) + '..' + hex(_fe)) if (_fs is not None and _fe is not None) else 'not-detected-within-scan-range'
print('DETECTED_FUNC_BOUNDS=' + detected_bounds)
print('USING_FIXED_WINDOW=%s..%s' % (hex(caller_start), hex(caller_end)))

regs = ['r0', 'r1', 'r2', 'r3', 'r4', 'r5']
traces = {}
for reg in regs:
    traces[reg] = trace_value(caller_rows, call_idx, reg)

gadj = []
for i, r in enumerate(caller_rows):
    if not r['m'].startswith('str'):
        continue
    b, im = mem_base_imm(r['op'])
    if not reg_ok(b):
        continue
    bt = trace_value(caller_rows, i, b)
    bv = bt.get('value')
    if isinstance(bv, str) and bv.startswith('0x'):
        try:
            v = int(bv, 16)
        except Exception:
            continue
        if abs(v - G) <= 0x40:
            src = r['op'].split(',')[0].strip()
            gadj.append({'str_ins': ins_str(r), 'base_value': bv, 'delta': hex(v - G), 'src': src, 'src_trace': trace_value(caller_rows, i, src)})

def flat_classes(tr, out):
    if not isinstance(tr, dict):
        return
    out.append(str(tr.get('class')))
    bt = tr.get('base_trace')
    if isinstance(bt, dict):
        flat_classes(bt, out)

classes = []
for reg in regs:
    flat_classes(traces[reg], classes)
for g in gadj:
    flat_classes(g.get('src_trace'), classes)

if any('ATTACKER' in c for c in classes):
    verdict = 'G_WRITER_VALUE_ATTACKER_INFLUENCED_CANDIDATE'
elif any(c in ('unknown', 'memory_load', 'stack_load', 'constant_partial') for c in classes):
    verdict = 'G_WRITER_VALUE_PROVENANCE_PARTIALLY_UNRESOLVED'
else:
    verdict = 'G_WRITER_VALUE_STATIC_BOUNDED_NEGATIVE'

def compact(tr, d=0):
    if not isinstance(tr, dict) or d > 5:
        return None
    out = {'class': tr.get('class'), 'value': tr.get('value'), 'def': tr.get('def'), 'why': str(tr.get('why'))[:160]}
    bt = tr.get('base_trace')
    if isinstance(bt, dict):
        c = compact(bt, d + 1)
        if c:
            out['base'] = c
    return out

summary = {
    'pins_ok': pins_ok,
    'pins_total': len(PINS),
    'caller_start': hex(caller_start),
    'caller_end': hex(caller_end),
    'call_site': hex(CALL),
    'traces': {reg: compact(traces[reg]) for reg in regs},
    'gadj': [{'str_ins': g['str_ins'], 'delta': g['delta'], 'src': g['src'], 'src_trace': compact(g['src_trace'])} for g in gadj],
    'classes': classes,
    'verdict': verdict,
}

lines = []
lines.append('=== PINS ===')
lines.append(json.dumps(pin_rows, indent=2))
lines.append('literal@0x41e18eac=%s literal@0x41e18eb0=%s' % (str(hex(lit1) if lit1 is not None else None), str(hex(lit2) if lit2 is not None else None)))
lines.append('')
lines.append('=== CALLER FUNCTION %s..%s VERBATIM [O] ===' % (hex(caller_start), hex(caller_end)))
lines.extend(fmt(caller_rows))
lines.append('')
lines.append('=== REG TRACES AT CALL %s [I] ===' % hex(CALL))
lines.append(json.dumps({reg: traces[reg] for reg in regs}, indent=2))
lines.append('')
lines.append('=== G-ADJACENT STORES IN CALLER [O ins, I traces] ===')
lines.append(json.dumps(gadj, indent=2))
Path(DUMP).write_text(NL.join(lines) + NL)
Path(ANAL).write_text(json.dumps({'lk_sha256_pinned': LK_SHA, 'caller_start': hex(caller_start), 'caller_end': hex(caller_end), 'pin_rows': pin_rows, 'traces': traces, 'gadj': gadj, 'classes': classes, 'verdict': verdict, 'labels': '[O] verbatim sweep listings and pins are ground truth modulo linear-sweep/skipdata limits [I]; value traces are heuristic backward dataflow [I]; runtime reachability/ordering NOT established statically [I]; hardware value of *(G) UNKNOWN [I].'}, indent=2))
Path(SUMM).write_text(json.dumps(summary))

print('PINS_OK=%d OF %d' % (pins_ok, len(PINS)))
print('CALLER=%s..%s rows=%d' % (hex(caller_start), hex(caller_end), len(caller_rows)))
for reg in regs:
    tr = traces[reg]
    print('TRACE %s class=%s value=%s def=%s why=%s' % (reg, str(tr.get('class')), str(tr.get('value')), str(tr.get('def')), str(tr.get('why'))))
print('GADJ_N=%d' % len(gadj))
print('CLASSES=' + json.dumps(classes))
print('VERDICT=' + verdict)
print('DISAS_V29_DONE')
