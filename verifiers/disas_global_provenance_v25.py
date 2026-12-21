
import hashlib, json, struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
DUMP = '<cache>/scratch/v25-global-provenance-disas.txt'
ANAL = '<cache>/scratch/v25-global-provenance-analysis.json'
SUMMARY = '<cache>/scratch/v25-global-provenance-summary.json'
NL = chr(10)

blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000
FILE_END = BASE + len(blob)
G = 0x41E3B170
R = 0x41E51580
BLK_SZ = 0x15BF8
FILL_END = R + (BLK_SZ & ~3)
assert FILL_END == 0x41E67178, 'FILL_END drift'
S1_MODEL = 0x41E67110

def off(a):
    return a - BASE

def rd32(a):
    if a is None or a < BASE or a + 4 > FILE_END:
        return None
    return struct.unpack('<I', blob[off(a):off(a) + 4])[0]

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)

def disas_range(start, end, mode='thumb'):
    m = md if mode == 'thumb' else md_arm
    step = 2 if mode == 'thumb' else 4
    rows = []
    a = start
    while a < end:
        chunk = blob[off(a):min(off(end), off(a) + 16)]
        ins = list(m.disasm(chunk, a, count=1))
        if ins:
            i = ins[0]
            rows.append({'addr': i.address, 'm': i.mnemonic, 'op': i.op_str, 'bytes': i.bytes.hex(), 'size': i.size})
            a += i.size
        else:
            b2 = blob[off(a):off(a) + step]
            rows.append({'addr': a, 'm': '.hword' if step == 2 else '.word', 'op': '0x' + b2.hex(), 'bytes': b2.hex(), 'size': step})
            a += step
    return rows

def ins_str(r):
    return '0x%08x %s %s' % (r['addr'], r['m'], r['op'])

def fmt(rows):
    return ['0x%08x  %-8s %-40s %s' % (r['addr'], r['m'], r['op'], r['bytes']) for r in rows]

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

PRECB = 0x41E18E84
SINK = 0x41E13BFC
precb_rows = disas_range(PRECB, 0x41E18EC0)
sink_rows = disas_range(SINK, 0x41E13C44)
caller_rows = disas_range(0x41E1E320, 0x41E1E370)
litpool = {}
for a in range(0x41E18EAC, 0x41E18EC0, 4):
    v = rd32(a)
    litpool[hex(a)] = (hex(v) if v is not None else None)

md_sweep = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md_sweep.skipdata = True
all_rows = [{'addr': i.address, 'm': i.mnemonic, 'op': i.op_str, 'bytes': i.bytes.hex(), 'size': i.size} for i in md_sweep.disasm(blob, BASE)]
N = len(all_rows)

lit_sites = []
for idx, r in enumerate(all_rows):
    if not r['m'].startswith('ldr') or '[pc' not in r['op']:
        continue
    base, imm = mem_base_imm(r['op'])
    if not isinstance(imm, int):
        continue
    la = ((r['addr'] + 4) & ~3) + imm
    lit_sites.append({'idx': idx, 'addr': r['addr'], 'ins': ins_str(r), 'dest': r['op'].split(',')[0].strip(), 'literal_addr': la, 'literal_value': rd32(la)})

mat_sites = []
for idx, r in enumerate(all_rows):
    if r['m'] not in ('add', 'adds'):
        continue
    parts = [p.strip() for p in r['op'].split(',')]
    if 'pc' not in parts:
        continue
    dest = parts[0]
    src = None
    for j in range(idx - 1, max(-1, idx - 9), -1):
        p = all_rows[j]
        pf = p['op'].split(',')[0].strip()
        if p['m'].startswith('ldr') and '[pc' in p['op'] and pf == dest:
            b2, im2 = mem_base_imm(p['op'])
            if isinstance(im2, int):
                la = ((p['addr'] + 4) & ~3) + im2
                src = {'ins': ins_str(p), 'literal_addr': la, 'literal_value': rd32(la)}
            break
        if pf == dest and p['m'] not in ('add', 'adds'):
            break
    if src and src['literal_value'] is not None:
        mat_sites.append({'idx': idx, 'addr': r['addr'], 'ins': ins_str(r), 'dest': dest, 'src': src, 'materialized': src['literal_value'] + (r['addr'] + 4), 'materialized_pc_aligned': src['literal_value'] + ((r['addr'] + 4) & ~3)})

movw_sites = []
for idx, r in enumerate(all_rows):
    if r['m'] != 'movw':
        continue
    v = imm_of(r['op'])
    if v is None or v != (G & 0xFFFF):
        continue
    dest = r['op'].split(',')[0].strip()
    for k in range(idx + 1, min(N, idx + 5)):
        p = all_rows[k]
        if p['m'] == 'movt' and p['op'].split(',')[0].strip() == dest:
            v2 = imm_of(p['op'])
            if v2 is not None and ((v2 << 16) | v) == G:
                movw_sites.append({'idx': k, 'addr': p['addr'], 'ins': ins_str(r) + ' ; ' + ins_str(p), 'dest': dest})
            break

raw_occ = [a for a in range(BASE, FILE_END - 3, 4) if rd32(a) == G]

targeted = []
for L in raw_occ:
    lo = max(BASE, L - 0x800)
    for mode in ('thumb', 'arm'):
        rows = disas_range(lo, L, mode)
        for r in rows:
            if not r['m'].startswith('ldr') or '[pc' not in r['op']:
                continue
            b2, im2 = mem_base_imm(r['op'])
            if not isinstance(im2, int):
                continue
            la = (((r['addr'] + 4) if mode == 'thumb' else (r['addr'] + 8)) & ~3) + im2
            if la == L:
                targeted.append({'mode': mode, 'literal_addr': hex(L), 'ins': ins_str(r)})

KEY_TARGETS = {0x41E13BFC: 'sink_f1', 0x41E13C20: 'sink_f2', 0x41E13C42: 'sink_next', 0x41E18E84: 'precb'}
call_sites = []
for r in all_rows:
    if r['m'] not in ('bl', 'blx'):
        continue
    op = r['op'].strip()
    if not op.startswith('#'):
        continue
    try:
        t = int(op[1:], 0)
    except Exception:
        continue
    key = KEY_TARGETS.get(t) or KEY_TARGETS.get(t & ~1)
    if key:
        call_sites.append({'ins': ins_str(r), 'target': key, 'raw_target': hex(t)})

def classify_use(idx, dest):
    uses = []
    for k in range(idx + 1, min(N, idx + 11)):
        p = all_rows[k]
        b2, im2 = mem_base_imm(p['op'])
        if b2 == dest:
            kind = 'write' if p['m'].startswith('str') else ('read' if p['m'].startswith('ldr') else 'other')
            uses.append({'ins': ins_str(p), 'kind': kind, 'imm': str(im2)})
    return uses

direct_refs = [dict(s, uses=classify_use(s['idx'], s['dest'])) for s in lit_sites if s['literal_value'] == G]
mat_refs = [dict(s, uses=classify_use(s['idx'], s['dest'])) for s in mat_sites if s['materialized'] == G or s['materialized_pc_aligned'] == G]
movw_refs = [dict(s, uses=classify_use(s['idx'], s['dest'])) for s in movw_sites]

near_refs = []
for s in lit_sites:
    lv = s['literal_value']
    if lv is not None and lv != G and abs(lv - G) <= 0x100:
        near_refs.append({'ins': s['ins'], 'literal_value': hex(lv), 'uses': classify_use(s['idx'], s['dest'])})
for s in mat_sites:
    for key in ('materialized', 'materialized_pc_aligned'):
        mv = s.get(key)
        if mv is not None and mv != G and abs(mv - G) <= 0x100:
            near_refs.append({'ins': s['ins'], 'materialized': hex(mv), 'uses': classify_use(s['idx'], s['dest'])})
            break
near_refs = near_refs[:40]

def frame_info(rows, entry_addr, entry_sp):
    sp_off = 0
    prologue = []
    seen_bl = False
    res = {'entry': hex(entry_addr), 'entry_sp_model': (hex(entry_sp) if entry_sp else None), 'prologue': prologue, 'sp_offset_at_first_bl': None, 'epilogue_pop': None, 'sp_offset_at_pop': None, 'saved_pc_slot_offset_from_entry_sp': None, 'saved_pc_slot_model': None, 'saved_pc_slot_in_fill_model': None, 'popped_regs': None}
    for r in rows:
        if r['addr'] < entry_addr:
            continue
        m = r['m']
        op = r['op']
        first = op.split(',')[0].strip()
        if not seen_bl and len(prologue) < 12:
            prologue.append(ins_str(r))
        if m == 'push':
            sp_off -= 4 * len(regs_in_braces(op))
        elif m == 'pop':
            regs = regs_in_braces(op)
            if 'pc' in regs:
                pc_index = regs.index('pc')
                slot_off = sp_off + 4 * pc_index
                res['epilogue_pop'] = ins_str(r)
                res['sp_offset_at_pop'] = sp_off
                res['saved_pc_slot_offset_from_entry_sp'] = slot_off
                res['popped_regs'] = regs
                if entry_sp:
                    slot = entry_sp + slot_off
                    res['saved_pc_slot_model'] = hex(slot)
                    res['saved_pc_slot_in_fill_model'] = bool(R <= slot < FILL_END)
                return res
            sp_off += 4 * len(regs)
        elif m in ('sub', 'subs') and first == 'sp':
            v = imm_of(op)
            if isinstance(v, int):
                sp_off -= v
        elif m in ('add', 'adds') and first == 'sp':
            v = imm_of(op)
            if isinstance(v, int):
                sp_off += v
        elif m == 'bl':
            if not seen_bl:
                res['sp_offset_at_first_bl'] = sp_off
            seen_bl = True
    return res

func_entries = []
prev_ret = True
for r in sink_rows:
    if prev_ret:
        func_entries.append(r['addr'])
    prev_ret = (r['m'] == 'pop' and 'pc' in regs_in_braces(r['op']))
frames = []
for i, e in enumerate(func_entries):
    end = func_entries[i + 1] if i + 1 < len(func_entries) else (sink_rows[-1]['addr'] + 4)
    rows = [r for r in sink_rows if e <= r['addr'] < end]
    entry_sp = S1_MODEL if i == 0 else None
    frames.append(frame_info(rows, e, entry_sp))
precb_frame = frame_info(precb_rows, PRECB, None)

geometry = {'f1_entry_sp_model': hex(S1_MODEL), 'frames': frames, 'precb_frame': precb_frame}
f1 = frames[0] if frames else None
if f1 and f1.get('sp_offset_at_first_bl') is not None and precb_frame.get('saved_pc_slot_offset_from_entry_sp') is not None:
    f1_sp_at_bl = S1_MODEL + f1['sp_offset_at_first_bl']
    slot = f1_sp_at_bl + precb_frame['saved_pc_slot_offset_from_entry_sp']
    geometry['f1_sp_at_bl_model'] = hex(f1_sp_at_bl)
    geometry['precb_entry_sp_model'] = hex(f1_sp_at_bl)
    geometry['precb_saved_pc_slot_model'] = hex(slot)
    geometry['precb_saved_pc_slot_in_fill_model'] = bool(R <= slot < FILL_END)
    geometry['contradiction_with_rcp49_normal_return'] = bool(R <= slot < FILL_END)

writers = []
readers = []
for coll in (direct_refs, mat_refs, movw_refs, near_refs):
    for s in coll:
        uses = s.get('uses') or []
        if any(u.get('kind') == 'write' for u in uses):
            writers.append(s.get('ins'))
        if any(u.get('kind') == 'read' for u in uses):
            readers.append(s.get('ins'))

ref_addrs = [s['addr'] for s in (direct_refs + mat_refs + movw_refs)]

conclusions = {
    'global_G': hex(G),
    'fill_range': [hex(R), hex(FILL_END)],
    'precB_verbatim': [ins_str(r) for r in precb_rows],
    'precB_literal_pool': litpool,
    'sink_head_verbatim': [ins_str(r) for r in sink_rows],
    'caller_window_verbatim': [ins_str(r) for r in caller_rows],
    'sweep_instruction_count': N,
    'direct_literal_refs_to_G': direct_refs,
    'materialized_refs_to_G': mat_refs,
    'movw_movt_refs_to_G': movw_refs,
    'near_refs_to_G': near_refs,
    'raw_word_occurrences_of_G': [hex(a) for a in raw_occ],
    'targeted_backward_refs': targeted,
    'call_sites': call_sites,
    'sink_head_frames': frames,
    'precb_frame': precb_frame,
    'geometry': geometry,
    'labels': '[O] verbatim listings, sweep-derived sites, raw occurrences are ground truth modulo linear-sweep limits (skipdata re-syncs after data; ARM-mode islands only scanned in targeted windows around raw occurrences; base+offset address computations not enumerated) [I]; writer/reader classification is static [I]; runtime value of BSS global G on hardware UNKNOWN [I]; entry-sp models are [I] (S1=0x41e67110 from RCP-47/48 modeling, not hardware-measured).',
}

lines = []
lines.append('=== PRE-CALLBACK 0x41e18e84..0x41e18ec0 VERBATIM [O] ===')
lines.extend(fmt(precb_rows))
lines.append('=== literal pool 0x41e18eac..0x41e18ec0 ===')
lines.append(json.dumps(litpool, indent=2))
lines.append('')
lines.append('=== SINK HEAD 0x41e13bfc..0x41e13c44 VERBATIM [O] ===')
lines.extend(fmt(sink_rows))
lines.append('')
lines.append('=== CALLER SINK LOOP 0x41e1e320..0x41e1e370 VERBATIM [O] ===')
lines.extend(fmt(caller_rows))
lines.append('')
lines.append('=== G REFS direct ===')
lines.append(json.dumps(direct_refs, indent=2))
lines.append('=== G REFS materialized ===')
lines.append(json.dumps(mat_refs, indent=2))
lines.append('=== G REFS movw/movt ===')
lines.append(json.dumps(movw_refs, indent=2))
lines.append('=== G near refs ===')
lines.append(json.dumps(near_refs, indent=2))
lines.append('=== raw occ ===')
lines.append(json.dumps([hex(a) for a in raw_occ]))
lines.append('=== targeted ===')
lines.append(json.dumps(targeted, indent=2))
lines.append('=== call sites ===')
lines.append(json.dumps(call_sites, indent=2))
lines.append('=== frames ===')
lines.append(json.dumps(frames, indent=2))
lines.append('=== precb frame ===')
lines.append(json.dumps(precb_frame, indent=2))
lines.append('=== geometry ===')
lines.append(json.dumps(geometry, indent=2))
Path(DUMP).write_text(NL.join(lines) + NL)
Path(ANAL).write_text(json.dumps({'lk_sha256_pinned': LK_SHA, 'conclusions': conclusions}, indent=2))

summary = {
    'sweep_n': N,
    'prologue': [ins_str(r) for r in precb_rows if r['addr'] < 0x41E18E8A],
    'precb_full': [ins_str(r) for r in precb_rows],
    'sink_head': [ins_str(r) for r in sink_rows],
    'caller_window': [ins_str(r) for r in caller_rows],
    'litpool': litpool,
    'direct_refs_ins': [s['ins'] for s in direct_refs],
    'mat_refs_ins': [s['ins'] for s in mat_refs],
    'movw_refs_ins': [s['ins'] for s in movw_refs],
    'ref_addrs': ref_addrs,
    'near_count': len(near_refs),
    'raw_occ': [hex(a) for a in raw_occ],
    'targeted': targeted,
    'call_sites': call_sites,
    'frames': frames,
    'precb_frame': precb_frame,
    'geometry': geometry,
    'writers': writers,
    'readers': readers,
}
Path(SUMMARY).write_text(json.dumps(summary))

print('SWEEP_N=%d' % N)
print('PROLOGUE=' + json.dumps(summary['prologue']))
print('DIRECT_N=%d MAT_N=%d MOVW_N=%d NEAR_N=%d RAW_N=%d TARGETED_N=%d CALLS_N=%d' % (len(direct_refs), len(mat_refs), len(movw_refs), len(near_refs), len(raw_occ), len(targeted), len(call_sites)))
print('WRITERS_OF_G=' + json.dumps(writers))
print('READERS_OF_G=' + json.dumps(readers))
print('FRAMES=' + json.dumps(frames))
print('PRECB_FRAME=' + json.dumps(precb_frame))
print('GEOMETRY=' + json.dumps(geometry))
print('DISAS_V25_DONE')
