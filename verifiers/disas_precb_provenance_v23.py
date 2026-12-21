
import hashlib, json
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000
NL = chr(10)

def off(a):
    return a - BASE

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

def disas_range(start, end):
    rows = []
    a = start
    while a < end:
        code = blob[off(a):off(end)]
        ins = list(md.disasm(code, a, count=1))
        if ins:
            i = ins[0]
            rows.append({'addr': i.address, 'm': i.mnemonic, 'op': i.op_str, 'bytes': i.bytes.hex(), 'size': i.size})
            a += i.size
        else:
            b2 = blob[off(a):off(a) + 2]
            rows.append({'addr': a, 'm': '.hword', 'op': '0x' + b2.hex(), 'bytes': b2.hex(), 'size': 2})
            a += 2
    return rows

def ins_str(r):
    return '0x%08x %s %s' % (r['addr'], r['m'], r['op'])

def fmt(rows):
    return ['0x%08x  %-8s %-40s %s' % (r['addr'], r['m'], r['op'], r['bytes']) for r in rows]

def rd32(a):
    if a is None or a < BASE or a + 4 > BASE + len(blob):
        return None
    return int.from_bytes(blob[off(a):off(a) + 4], 'little')

SINK = 0x41E13BFC
SINK_SCAN_END = 0x41E13C44
PRECB = 0x41E18E84
PRECB_END = 0x41E18EB0
R = 0x41E51580
BLK_SZ = 0x15BF8
FILL_END = R + (BLK_SZ & ~3)
assert FILL_END == 0x41E67178, 'FILL_END drift'
SPARSE_SP = 0x41E67110
V = 0x44FFF001
DL = 0x44FFF000
DL_END = 0x45000000
FILE_END = BASE + len(blob)
CALLER_R0_SLOT = SPARSE_SP + 0x28
assert R <= CALLER_R0_SLOT < FILL_END, 'caller r0 slot not in fill range'

DUMP = '<cache>/scratch/v23-precb-provenance-disas.txt'
ANAL = '<cache>/scratch/v23-precb-provenance-analysis.json'

def in_fill(a):
    return a is not None and R <= a < FILL_END

def in_dl(a):
    return a is not None and DL <= a < DL_END

def in_file(a):
    return a is not None and BASE <= a < FILE_END

sink_rows = disas_range(SINK, SINK_SCAN_END)
precb_rows = disas_range(PRECB, PRECB_END)

def regs_in_braces(op):
    i = op.find('{')
    if i == -1:
        return []
    j = op.find('}', i)
    if j == -1:
        return []
    return [x.strip() for x in op[i + 1:j].split(',') if x.strip()]

def imm_of(op):
    parts = [p.strip() for p in op.split(',')]
    last = parts[-1]
    if last.startswith('#'):
        try:
            return int(last[1:], 0)
        except Exception:
            return None
    return None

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

TRACK = ('r0', 'r1', 'r2', 'r3', 'r4')

sp = SPARSE_SP
sp_at = {}
for r in sink_rows:
    sp_at[r['addr']] = sp
    m = r['m']
    op = r['op']
    first = op.split(',')[0].strip()
    if m == 'push' or (m.startswith('stmdb') and 'sp!' in op):
        sp -= 4 * len(regs_in_braces(op))
    elif m == 'pop' or (m.startswith('ldm') and 'sp!' in op):
        sp += 4 * len(regs_in_braces(op))
    elif m in ('sub', 'subs') and first == 'sp':
        v = imm_of(op)
        if v is not None:
            sp -= v
    elif m in ('add', 'adds') and first == 'sp':
        v = imm_of(op)
        if v is not None:
            sp += v

ABS = {'r0': 'V', 'r1': 'entry_r1', 'r2': 'entry_r2', 'r3': 'entry_r3', 'r4': 'entry_r4'}
abs_before = {}
trace = []
for r in sink_rows:
    a = r['addr']
    m = r['m']
    op = r['op']
    abs_before[a] = dict(ABS)
    first = op.split(',')[0].strip()
    base, imm = mem_base_imm(op)
    if m in ('bl', 'blx'):
        callee = op.strip().lstrip('#')
        if '41e18e84' in callee:
            newr0 = 'precb_return_global'
        else:
            newr0 = 'callee_return(' + callee + ')'
        ABS['r0'] = newr0
        ABS['r1'] = 'clobbered(' + callee + ')'
        ABS['r2'] = 'clobbered(' + callee + ')'
        ABS['r3'] = 'clobbered(' + callee + ')'
        trace.append({'addr': hex(a), 'ins': ins_str(r), 'event': 'call', 'r0_after': newr0})
    elif m.startswith('ldr') and not m.startswith('ldrd') and first in TRACK:
        reg = first
        if base == 'sp' and isinstance(imm, int):
            eff = sp_at[a] + imm
            val = 'V' if in_fill(eff) else 'stack@' + hex(eff)
        elif base in TRACK and isinstance(imm, int):
            val = 'field(' + str(ABS.get(base, 'unknown')) + '+' + hex(imm) + ')'
        else:
            val = 'load(' + str(base) + ',' + str(imm) + ')'
        ABS[reg] = val
        trace.append({'addr': hex(a), 'ins': ins_str(r), 'event': 'load', 'reg': reg, 'abstract': val})
    elif m in ('mov', 'movs') and first in TRACK:
        reg = first
        src = op.split(',')[1].strip() if ',' in op else '?'
        if src.startswith('#'):
            val = 'imm' + src
        elif src in ABS:
            val = ABS[src]
        else:
            val = 'reg(' + src + ')'
        ABS[reg] = val
        trace.append({'addr': hex(a), 'ins': ins_str(r), 'event': 'mov', 'reg': reg, 'abstract': val})
    elif m == 'pop':
        for reg in regs_in_braces(op):
            if reg in TRACK:
                ABS[reg] = 'popped'

KEY = {
    'precb_call_1': 0x41E13C06,
    'defload_r4_0x14': 0x41E13C14,
    'blx_r4_site': 0x41E13C16,
    'precb_call_2': 0x41E13C26,
    'defload_r1_0x18': 0x41E13C36,
    'blx_r1_site': 0x41E13C3C,
}
abstract_at_key = {}
for name, a in KEY.items():
    st = abs_before.get(a) or {}
    abstract_at_key[name] = {'addr': hex(a), 'ins': next((ins_str(r) for r in sink_rows if r['addr'] == a), None), 'sp_model': hex(sp_at.get(a, 0)), 'regs': {k: st.get(k) for k in TRACK}}

precb_info = {'window': [hex(PRECB), hex(PRECB_END)], 'instruction_count': len(precb_rows), 'listing': [ins_str(r) for r in precb_rows]}
blx_sites = []
for idx, r in enumerate(precb_rows):
    if r['m'] in ('blx', 'bx') and r['op'].strip().startswith('r'):
        treg = r['op'].strip()
        def find_def(reg, lo, idx=idx):
            for j in range(idx - 1, max(-1, idx - lo), -1):
                p = precb_rows[j]
                pf = p['op'].split(',')[0].strip()
                if (p['m'].startswith('ldr') or p['m'] in ('mov', 'movs')) and pf == reg:
                    return ins_str(p)
            return None
        guard = None
        for j in range(idx - 1, max(-1, idx - 10), -1):
            p = precb_rows[j]
            if p['m'] in ('cbz', 'cbnz', 'cmp', 'tst'):
                guard = ins_str(p)
                break
        after = [ins_str(precb_rows[k]) for k in range(idx + 1, min(len(precb_rows), idx + 8))]
        blx_sites.append({'addr': hex(r['addr']), 'ins': ins_str(r), 'target_reg': treg, 'target_def': find_def(treg, 8), 'r3_def': find_def('r3', 10), 'r0_def_at_call': find_def('r0', 8), 'guard': guard, 'rows_after': after})
precb_info['indirect_sites'] = blx_sites

ret_info = []
for idx, r in enumerate(precb_rows):
    is_ret = (r['m'].startswith('pop') and 'pc' in r['op']) or (r['m'] == 'bx' and r['op'].strip() == 'lr')
    if not is_ret:
        continue
    ctx = [ins_str(precb_rows[k]) for k in range(max(0, idx - 8), idx + 1)]
    lit = None
    gaddr = None
    for k in range(idx - 1, max(-1, idx - 10), -1):
        p = precb_rows[k]
        pf = p['op'].split(',')[0].strip()
        if p['m'].startswith('ldr') and pf == 'ip' and '[pc' in p['op']:
            b2, imm2 = mem_base_imm(p['op'])
            if isinstance(imm2, int):
                lit_addr = (p['addr'] + 4) + imm2
                lit_val = rd32(lit_addr)
                lit = {'ins': ins_str(p), 'literal_addr': hex(lit_addr), 'literal_value': (hex(lit_val) if lit_val is not None else None)}
                if lit_val is not None:
                    gaddr = lit_val
                    for k2 in range(k + 1, idx):
                        p2 = precb_rows[k2]
                        if p2['m'] == 'add' and p2['op'].split(',')[0].strip() == 'ip' and 'pc' in p2['op']:
                            gaddr = lit_val + (p2['addr'] + 4)
                            break
            break
    gval = rd32(gaddr) if gaddr is not None else None
    ret_info.append({'ret': ins_str(r), 'context': ctx, 'literal': lit, 'return_global_addr': (hex(gaddr) if gaddr is not None else None), 'return_global_value': (hex(gval) if gval is not None else None), 'global_in_file_image': in_file(gaddr), 'global_in_fill_range': in_fill(gaddr), 'global_in_download_range': in_dl(gaddr)})
precb_info['returns'] = ret_info

stores = []
for r in precb_rows:
    if r['m'].startswith('str'):
        b2, imm2 = mem_base_imm(r['op'])
        stores.append({'ins': ins_str(r), 'base': str(b2), 'imm': str(imm2)})
precb_info['stores'] = stores

conclusions = {
    'caller_r0_slot': {'addr': hex(CALLER_R0_SLOT), 'in_fill_range': in_fill(CALLER_R0_SLOT), 'postfill_r0_at_sink_entry': hex(V)},
    'sink_entry_sp_model': hex(SPARSE_SP),
    'abstract_at_key': abstract_at_key,
    'trace': trace,
    'precb': precb_info,
    'labels': '[O] verbatim listings are ground truth; sp model (sink entry sp = caller body sp 0x41e67110) and abstract forward trace are heuristic [I]; post-fill values assume the RCP-45 fill state [I]; entry r4 unresolved (if it aliases the member-header pointer in the download buffer, pre-callback derefs are attacker-influenced even pre-fill [I])',
}

lines = []
lines.append('=== SINK ENTRY 0x41e13bfc..0x41e13c44 (verbatim, ground truth [O]) ===')
lines.extend(fmt(sink_rows))
lines.append('')
lines.append('=== PRE-CALLBACK 0x41e18e84..0x41e18eb0 (verbatim, ground truth [O]) ===')
lines.extend(fmt(precb_rows))
lines.append('')
lines.append('=== SP MODEL + ABSTRACT TRACE (heuristic [I]) ===')
for r in sink_rows:
    ab = abs_before[r['addr']] or {}
    lines.append('0x%08x sp=%s r0=%s r4=%s | %s %s' % (r['addr'], hex(sp_at[r['addr']]), ab.get('r0'), ab.get('r4'), r['m'], r['op']))
lines.append('')
lines.append('=== KEY ABSTRACT STATES ===')
lines.append(json.dumps(abstract_at_key, indent=2))
Path(DUMP).write_text(NL.join(lines) + NL)
Path(ANAL).write_text(json.dumps({'lk_sha256_pinned': LK_SHA, 'conclusions': conclusions}, indent=2))

print('SINK rows=%d PRECB rows=%d' % (len(sink_rows), len(precb_rows)))
print('ABSTRACT_AT_KEY=' + json.dumps(abstract_at_key))
print('PRECB_INDIRECT=' + json.dumps(blx_sites))
print('PRECB_RETURNS=' + json.dumps(ret_info))
print('PRECB_STORES=' + json.dumps(stores))
print('TRACE=' + json.dumps(trace))
print('DISAS_V23_DONE')
