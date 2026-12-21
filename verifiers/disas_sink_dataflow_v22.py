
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

def rol32(x, n):
    n = n & 31
    if n == 0:
        return x & 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

SINK = 0x41E13BFC
SINK_END = 0x41E14400
PRECB = 0x41E18E84
PRECB_END = 0x41E18F60
CALLER_LO = 0x41E1E330
CALLER_HI = 0x41E1E368
V = 0x44FFF001
DL = 0x44FFF000
DL_END = 0x45000000
R = 0x41E51580
BLK_SZ = 0x15BF8
FILL_END = R + (BLK_SZ & ~3)
assert FILL_END == 0x41E67178, 'FILL_END arithmetic drift'
SPARSE_SP = 0x41E67110
TARGETS = [0x44FFF001, 0x44FFF000]
DUMP = '<cache>/scratch/v22-sink-dataflow-disas.txt'
ANAL = '<cache>/scratch/v22-sink-dataflow-analysis.json'

sink_rows = disas_range(SINK, SINK_END)
precb_rows = disas_range(PRECB, PRECB_END)
caller_rows = disas_range(CALLER_LO, CALLER_HI)

def is_ret(r):
    return (r['m'].startswith('pop') and 'pc' in r['op']) or (r['m'] == 'bx' and r['op'].strip() == 'lr')

def is_indirect(r):
    return r['m'] in ('blx', 'bx') and r['op'].strip().startswith('r')

STORE_M = ('str', 'strb', 'strh', 'strd', 'stm', 'stmdb', 'stmia', 'push', 'cmp', 'cmn', 'tst', 'teq')

def writes_reg(r, reg):
    m = r['m']
    op = r['op']
    if m in ('bl', 'blx'):
        return reg in ('r0', 'r1', 'r2', 'r3')
    first = op.split(',')[0].strip()
    if first == reg and not m.startswith(STORE_M):
        return True
    if (m.startswith('pop') or m.startswith('ldm')) and reg in [p.strip() for p in op.strip('{}').split(',')]:
        return True
    return False

def find_def_load(rows, idx, reg):
    for j in range(idx - 1, max(-1, idx - 17), -1):
        r = rows[j]
        if r['m'].startswith('ldr') and r['op'].split(',')[0].strip() == reg:
            return j, r
    return None, None

def trace_reg_events(rows, start_idx, end_idx, reg):
    ev = []
    for j in range(start_idx, end_idx):
        r = rows[j]
        if writes_reg(r, reg):
            kind = 'call-clobber' if r['m'] in ('bl', 'blx') else 'write'
            ev.append({'addr': hex(r['addr']), 'ins': r['m'] + ' ' + r['op'], 'kind': kind})
    return ev

def parse_r0_off(op):
    i = op.find('[r0')
    if i == -1:
        return None
    j = op.find(']', i)
    if j == -1:
        return None
    seg = op[i + 3:j].strip()
    if not seg:
        return 0
    if seg.startswith(','):
        seg = seg[1:].strip()
    if seg.startswith('#'):
        return int(seg[1:], 0)
    return None

def base_reg_of(op):
    i = op.find('[')
    if i == -1:
        return None
    tok = op[i + 1:].split(',')[0].strip()
    if tok.startswith('r') and tok[1:].isdigit():
        return tok
    return None

sink_rets = [r for r in sink_rows if is_ret(r)]
sink_ind = [(i, r) for i, r in enumerate(sink_rows) if is_indirect(r)]
precb_ind = [(i, r) for i, r in enumerate(precb_rows) if is_indirect(r)]
precb_rets = [r for r in precb_rows if is_ret(r)]
precb_calls = [(i, r) for i, r in enumerate(sink_rows) if r['m'] == 'bl' and '41e18e84' in r['op'].lower()]

indirect_sites = []
for i, r in sink_ind:
    treg = r['op'].strip()
    j, d = find_def_load(sink_rows, i, treg)
    site = {'addr': hex(r['addr']), 'ins': r['m'] + ' ' + r['op'], 'target_reg': treg, 'def_load': (ins_str(d) if d is not None else None)}
    if d is not None:
        o = parse_r0_off(d['op'])
        site['def_load_base_r0_offset'] = (hex(o) if o is not None else None)
        site['r0_events_entry_to_defload'] = trace_reg_events(sink_rows, 0, j, 'r0')
        if o is not None:
            eff = V + o
            low2 = eff & 3
            rot = 8 * low2
            aligned = eff & ~3
            sem = ('loaded = ror' + str(rot) + ' of word at ' + hex(aligned)) if rot else ('loaded = word at ' + hex(aligned))
            site['under_r0_eq_V'] = {'effective': hex(eff), 'aligned_word': hex(aligned), 'addr_low2': low2, 'load_semantics': sem, 'in_download_range': bool(DL <= eff < DL_END), 'stored_word_for_target': dict((hex(T), hex(rol32(T, rot))) for T in TARGETS)}
    after = []
    for k in range(i + 1, min(len(sink_rows), i + 12)):
        rr = sink_rows[k]
        after.append(ins_str(rr))
        if is_ret(rr):
            break
    site['rows_after_site_until_ret'] = after
    indirect_sites.append(site)

precb_call_info = []
for i, r in precb_calls:
    precb_call_info.append({'call_addr': hex(r['addr']), 'ins': ins_str(r), 'r3_events_entry_to_call': trace_reg_events(sink_rows, 0, i, 'r3'), 'r0_events_entry_to_call': trace_reg_events(sink_rows, 0, i, 'r0')})

precb_sites = []
for i, r in precb_ind:
    treg = r['op'].strip()
    j, d = find_def_load(precb_rows, i, treg)
    site = {'addr': hex(r['addr']), 'ins': r['m'] + ' ' + r['op'], 'target_reg': treg, 'def_load': (ins_str(d) if d is not None else None)}
    if d is not None:
        br = base_reg_of(d['op'])
        site['def_load_base_reg'] = br
        if br:
            site['base_reg_events_entry_to_defload'] = trace_reg_events(precb_rows, 0, j, br)
    after = []
    for k in range(i + 1, min(len(precb_rows), i + 12)):
        rr = precb_rows[k]
        after.append(ins_str(rr))
        if is_ret(rr):
            break
    site['rows_after_site_until_ret'] = after
    precb_sites.append(site)

precb_ret_context = []
for r in precb_rets:
    idx = 0
    for i2, x in enumerate(precb_rows):
        if x['addr'] == r['addr']:
            idx = i2
            break
    ctx = [ins_str(precb_rows[k]) for k in range(max(0, idx - 6), idx + 1)]
    precb_ret_context.append({'ret': ins_str(r), 'context': ctx})

def find_row(rows, addr):
    for r in rows:
        if r['addr'] == addr:
            return r
    return None

caller_r0_row = find_row(caller_rows, 0x41E1E348)
caller_bl_row = find_row(caller_rows, 0x41E1E34E)
caller_pin_r0 = bool(caller_r0_row is not None and caller_r0_row['m'].startswith('ldr') and caller_r0_row['op'].split(',')[0].strip() == 'r0' and '#0x28' in caller_r0_row['op'])
caller_pin_bl = bool(caller_bl_row is not None and caller_bl_row['m'] == 'bl' and '41e13bfc' in caller_bl_row['op'].lower())
slot_addr = SPARSE_SP + 0x28
slot_inside_fill = bool(R <= slot_addr < FILL_END)
caller = {'window': [hex(CALLER_LO), hex(CALLER_HI)], 'ldr_r0_sp_28_at_0x41e1e348': caller_pin_r0, 'ldr_r0_ins': (ins_str(caller_r0_row) if caller_r0_row is not None else None), 'bl_sink_at_0x41e1e34e': caller_pin_bl, 'bl_ins': (ins_str(caller_bl_row) if caller_bl_row is not None else None), 'sparse_sp': hex(SPARSE_SP), 'r0_slot_addr': hex(slot_addr), 'fill_range': [hex(R), hex(FILL_END)], 'blk_sz': hex(BLK_SZ), 'slot_inside_fill_range': slot_inside_fill, 'postfill_r0_at_sink_entry': (hex(V) if slot_inside_fill else None)}

rl = []
rl.append('- [O] Sink window ' + hex(SINK) + '..' + hex(SINK_END) + ' fully decoded (' + str(len(sink_rows)) + ' instructions). Return sites: ' + json.dumps([ins_str(r) for r in sink_rets]) + '. Register-indirect branch sites: ' + json.dumps([s['addr'] + ' ' + s['ins'] for s in indirect_sites]) + '.')
for s in indirect_sites:
    rl.append('- [O] Indirect site ' + s['addr'] + ' (' + s['ins'] + '): defining load ' + str(s['def_load']) + '; r0-affecting events between sink entry and that load (heuristic backward trace [I]; verbatim listing in the dump file is ground truth [O]): ' + json.dumps(s.get('r0_events_entry_to_defload')) + '.')
    u = s.get('under_r0_eq_V')
    if u:
        rl.append('- [I] Conditional arithmetic, valid only if r0=V at that defining load: effective ' + u['effective'] + ' (aligned word ' + u['aligned_word'] + ', addr&3=' + str(u['addr_low2']) + ') gives ' + u['load_semantics'] + '; inside attacker-controlled download range=' + str(u['in_download_range']) + '; stored word required at ' + u['aligned_word'] + ' to land on target T: ' + json.dumps(u['stored_word_for_target']) + ' (ARMv7 unaligned-LDR rotation assumes SCTLR.A=0 [I]).')
for c in precb_call_info:
    rl.append('- [O] Sink calls pre-callback 0x41e18e84 at ' + c['call_addr'] + ' (' + c['ins'] + '); r3 events before the call (heuristic [I]): ' + json.dumps(c['r3_events_entry_to_call']) + '; r0 events before the call: ' + json.dumps(c['r0_events_entry_to_call']) + '.')
rl.append('- [O] Pre-callback window ' + hex(PRECB) + '..' + hex(PRECB_END) + ' decoded (' + str(len(precb_rows)) + ' instructions). Its register-indirect sites: ' + json.dumps([s['addr'] + ' ' + s['ins'] + ' via ' + str(s.get('def_load')) for s in precb_sites]) + '. Return contexts (r0 return-value provenance): ' + json.dumps(precb_ret_context) + '.')
rl.append('- [O] Caller sink-loop window ' + hex(CALLER_LO) + '..' + hex(CALLER_HI) + ' re-pinned: ldr r0,[sp,#0x28] at 0x41e1e348 present=' + str(caller_pin_r0) + ' (' + str(caller['ldr_r0_ins']) + '); bl #0x41e13bfc at 0x41e1e34e present=' + str(caller_pin_bl) + ' (' + str(caller['bl_ins']) + '). Slot sp+0x28=' + hex(slot_addr) + ' inside FILL range [' + hex(R) + ',' + hex(FILL_END) + ')=' + str(slot_inside_fill) + ', so post-fill r0=V=' + hex(V) + ' at sink entry [V host arithmetic; consistent with the RCP-45 emulation observation r0=V at the sink call site].')

analysis = {'lk_sha256_pinned': LK_SHA, 'sink_window': {'start': hex(SINK), 'end': hex(SINK_END), 'instructions': len(sink_rows), 'return_sites': [ins_str(r) for r in sink_rets]}, 'sink_indirect_sites': indirect_sites, 'sink_precb_calls': precb_call_info, 'precb_window': {'start': hex(PRECB), 'end': hex(PRECB_END), 'instructions': len(precb_rows), 'indirect_sites': precb_sites, 'return_contexts': precb_ret_context}, 'caller_sink_loop': caller, 'register_lines': rl, 'assumptions_I': ['backward-trace heuristics (writes_reg / find_def_load) are static approximations [I]; the verbatim listings in the dump file are the ground truth [O]', 'under_r0_eq_V arithmetic is conditional on r0 actually holding V at each defining load; intervening bl calls clobber r0-r3 per the ABI [I]', 'ARMv7 unaligned LDR word rotation (ror by 8*(addr&3)) assumes SCTLR.A=0 [I]', 'host-only static analysis; no device operation attempted or authorized; physical_execution_proved=false']}

lines = []
lines.append('=== SINK ENTRY REGION 0x41e13bfc..0x41e13cfc (verbatim) ===')
lines.extend(fmt([r for r in sink_rows if r['addr'] < SINK + 0x100]))
lines.append('')
lines.append('=== FULL SINK WINDOW 0x41e13bfc..0x41e14400 (verbatim) ===')
lines.extend(fmt(sink_rows))
lines.append('')
lines.append('=== PRE-CALLBACK 0x41e18e84..0x41e18f60 (verbatim) ===')
lines.extend(fmt(precb_rows))
lines.append('')
lines.append('=== CALLER SINK LOOP 0x41e1e330..0x41e1e368 (verbatim) ===')
lines.extend(fmt(caller_rows))
Path(DUMP).write_text(NL.join(lines) + NL)
Path(ANAL).write_text(json.dumps(analysis, indent=2))

print('SINK instructions=' + str(len(sink_rows)) + ' rets=' + str(len(sink_rets)) + ' indirect=' + str(len(sink_ind)))
print('SINK indirect sites=' + json.dumps([{'addr': s['addr'], 'ins': s['ins'], 'def_load': s['def_load']} for s in indirect_sites]))
for s in indirect_sites:
    print('SITE ' + s['addr'] + ' r0_events=' + json.dumps(s.get('r0_events_entry_to_defload')))
    if s.get('under_r0_eq_V'):
        print('SITE ' + s['addr'] + ' under_r0_eq_V=' + json.dumps(s['under_r0_eq_V']))
    print('SITE ' + s['addr'] + ' after=' + json.dumps(s.get('rows_after_site_until_ret')))
print('PRECB calls from sink=' + json.dumps(precb_call_info))
print('PRECB instructions=' + str(len(precb_rows)) + ' indirect=' + str(len(precb_ind)) + ' rets=' + str(len(precb_rets)))
print('PRECB sites=' + json.dumps(precb_sites))
print('PRECB ret contexts=' + json.dumps(precb_ret_context))
print('CALLER pin_r0=' + str(caller_pin_r0) + ' pin_bl=' + str(caller_pin_bl) + ' slot=' + hex(slot_addr) + ' inside_fill=' + str(slot_inside_fill) + ' postfill_r0=' + str(caller['postfill_r0_at_sink_entry']))
print('FILL_END=' + hex(FILL_END))
print('DISAS_V22_DONE')
