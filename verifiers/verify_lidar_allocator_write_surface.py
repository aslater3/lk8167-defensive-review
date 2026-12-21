
import json, hashlib
LK_PATH = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
OUT = 'generated/lidar-allocator-write-surface.json'
S = 0x41E51560
Z = 0x4845415C
R = 0x41E51580
SENTINEL = 0x41E3C7A8
MAGIC = 0x48454150
ALIGN = 0x40
DRAM_EDGE = 0x45000000
LK_BASE = 0x41E00000
LK_END = 0x41E4706C
MIN_GAP = 0x2C
Q_MAX = 0x20000
CONTROL_SLOTS = {'irq_saved_pc': 0x41E66F80, 'allocator_saved_pc': 0x41E6710C, 'sparse_saved_lr': 0x41E67174, 'outer_saved_pc': 0x41E671AC, 'fastboot_saved_lr': 0x41E671DC}

def extent_of(q):
    return ((q + 0x0C + 3) & ~3) + 0x40

blob = open(LK_PATH, 'rb').read()
lk_ok = hashlib.sha256(blob).hexdigest() == LK_SHA256
assert lk_ok, 'LK hash mismatch'

res_set = {(S + extent_of(q)) % ALIGN for q in range(0, Q_MAX, ALIGN)}
assert len(res_set) == 1, 'header residue not constant across aligned q'
H_res = res_set.pop()

q_writes = []
for q in range(0, Q_MAX, ALIGN):
    e = extent_of(q)
    H = S + e
    rem = Z - e
    if rem < MIN_GAP:
        continue
    q_writes.append((H, SENTINEL, 'split_next/insert_prev', q))
    q_writes.append((H + 4, SENTINEL, 'split_prev/insert_next', q))
    q_writes.append((H + 8, rem, 'split_size', q))

fixed_writes = [(R - 0x0C, MAGIC, 'ret_magic'), (R - 0x08, S, 'ret_backing'), (R - 0x04, None, 'ret_extent=extent(q)'), (S + 8, Z, 'coalesce_size_restore'), (SENTINEL, None, 'sentinel_next=H-or-SENTINEL'), (SENTINEL + 4, None, 'sentinel_prev=H-or-SENTINEL')]
fixed_hits = [f for f in fixed_writes if f[0] in CONTROL_SLOTS.values()]

residues = {'H': H_res, 'H+4': (H_res + 4) % ALIGN, 'H+8': (H_res + 8) % ALIGN}
hittable = {n: [k for k, rr in residues.items() if rr == a % ALIGN] for n, a in CONTROL_SLOTS.items()}

hits = []
for addr, val, klass, q in q_writes:
    for n, slot in CONTROL_SLOTS.items():
        if addr == slot:
            hits.append({'slot': n, 'addr': hex(addr), 'value': hex(val), 'class': klass, 'q': hex(q)})

def classify(v):
    t = ['ODD-Thumb-candidate'] if (v & 1) else ['even->ARM-state']
    if v == SENTINEL:
        t.append('fixed-sentinel (BSS zero region; RCP-37 emulated andeq/MI sled)')
    elif v == MAGIC:
        t.append('HEAP_MAGIC constant')
    elif v == S:
        t.append('heap data address')
    elif v >= DRAM_EDGE:
        t.append('at/above DRAM edge (unmapped)')
    elif v < LK_BASE:
        t.append('below LK base')
    elif v < LK_END:
        t.append('inside LK image (ARM decode of Thumb bytes)')
    else:
        t.append('DRAM data/stack region')
    return t

for h in hits:
    h['value_class'] = classify(int(h['value'], 16))

all_even = all(not (v & 1) for _, v, _, _ in q_writes)
odd_vals = sorted({v for _, v, _, _ in q_writes if v & 1})
max_slot = max(CONTROL_SLOTS.values())
worst_e = (max_slot - 8) - S
worst_rem = Z - worst_e
proof_rem_above_dram = worst_rem > DRAM_EDGE

payload_range = []
for n, slot in CONTROL_SLOTS.items():
    qn = slot - R
    payload_range.append({'slot': n, 'addr': hex(slot), 'q_needed': hex(qn), 'within_enumerated_request_range': 0 < qn < Q_MAX})

report = {'verifier': 'verify_lidar_allocator_write_surface.py', 'checkpoint': 'RCP-38', 'lk_sha256_pinned': LK_SHA256, 'lk_hash_match': lk_ok, 'host_only': True, 'device_operation': 'none attempted or authorized', 'physical_execution_proved': False, 'constants_source': 'RCP-36 corrected frame map; residue-10 forged node', 'control_slots': {k: hex(v) for k, v in CONTROL_SLOTS.items()}, 'write_address_classes': {'q_derived': ['H', 'H+4', 'H+8'], 'fixed': [hex(a) for a, _, _ in fixed_writes], 'dereferenced_unlink': 'addresses read from node link fields; model assumes sentinel links survive [I]'}, 'completeness_argument': 'every allocator metadata write address is q-derived (H/H+4/H+8), fixed (S/R/SENTINEL-derived), or dereferenced from node links (unlink, flagged [I]); no other class exists in the modeled split/insert/return/free path', 'fixed_address_control_slot_hits': fixed_hits, 'header_residue_mod_0x40': hex(H_res), 'residues_mod_0x40': {k: hex(v) for k, v in residues.items()}, 'hittable_slots_and_write_words': hittable, 'q_derived_writes_modeled': len(q_writes), 'control_slot_intersections': hits, 'all_q_derived_values_even': all_even, 'odd_values': [hex(v) for v in odd_vals], 'proof_remaining_above_dram_at_any_control_slot': {'worst_case_extent': hex(worst_e), 'remaining_at_worst_case': hex(worst_rem), 'dram_edge': hex(DRAM_EDGE), 'holds': bool(proof_rem_above_dram)}, 'payload_write_range_arithmetic_I': payload_range, 'payload_write_range_note': 'ARITHMETIC ONLY [I]: IF sparse member data were copied into the memalign buffer at full length q, payload bytes would cover control slots for the q_needed values above. Whether member data is written into that buffer at full length q is UNVERIFIED; exact-length gates 0x41e1e34e/358/35c, bounce gate 0x41e18a60, sink 0x41e13bfc must be disassembled to close or confirm. Not a claim; no device operation.', 'open_I_unlink_deref': 'unlink write ADDRESSES are dereferenced from node link fields; model assumes split-written sentinel links at H/H+4 survive until free. If live stack usage overwrote them first, unlink becomes a dereferenced write. UNVERIFIED; flagged, not claimed.'}

negative = (all_even and proof_rem_above_dram and not fixed_hits and not any('ODD-Thumb-candidate' in h['value_class'] for h in hits))
report['verdict'] = ('BOUNDED NEGATIVE (direct metadata values): every q-derived allocator metadata write value is even (ARM-state only) and is either the fixed sentinel or a remaining-size forced above the DRAM edge whenever it lands on a control slot; fixed-address writes never equal a control slot. No payload-selected odd in-range value reaches any live saved PC/LR slot via direct metadata writes. physical_execution_proved=false.' if negative else 'REVIEW REQUIRED - see intersections')
with open(OUT, 'w') as f:
    json.dump(report, f, indent=2)
print('intersections:', json.dumps(hits))
print('hittable:', hittable)
print('all_even:', all_even, 'rem_above_dram:', proof_rem_above_dram, 'fixed_hits:', len(fixed_hits))
print('payload_q_needed:', {p['slot']: p['q_needed'] for p in payload_range})
print('LIDAR_ALLOCATOR_WRITE_SURFACE_PASS' if negative else 'LIDAR_ALLOCATOR_WRITE_SURFACE_REVIEW')
