
import hashlib, json
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000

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
            rows.append((i.address, i.mnemonic, i.op_str, i.bytes.hex()))
            a += i.size
        else:
            b2 = blob[off(a):off(a) + 2]
            rows.append((a, '.hword', '0x' + b2.hex(), b2.hex()))
            a += 2
    return rows

def fmt(rows):
    return ['0x%08x  %-8s %-32s %s' % (a, m, o, b) for (a, m, o, b) in rows]

def is_reg(s):
    s = s.strip()
    return len(s) >= 2 and s[0] == 'r' and s[1:].isdigit()

def tgt_eq(t, addr):
    t = t.strip().lstrip('#').lower()
    if not t.startswith('0x'):
        return False
    try:
        return int(t, 16) == addr
    except Exception:
        return False

def r0_offset(o):
    i = o.find('[')
    while i != -1:
        j = o.find(']', i)
        if j == -1:
            return None
        seg = o[i + 1:j]
        parts = [p.strip() for p in seg.split(',')]
        if parts and parts[0] == 'r0':
            if len(parts) > 1:
                p = parts[1]
                if p.startswith('#'):
                    return p[1:]
                return 'reg:' + p
            return '0'
        i = o.find('[', j)
    return None

def analyze(rows):
    r0_fields = {}
    indirect = []
    direct_calls = []
    branches = []
    returns = []
    muls = []
    for idx, (a, m, o, b) in enumerate(rows):
        ro = r0_offset(o)
        if ro is not None:
            r0_fields.setdefault(ro, []).append('0x%08x %s %s' % (a, m, o))
        if m in ('blx', 'bx') and is_reg(o):
            ctx = rows[max(0, idx - 6):idx]
            indirect.append({'addr': hex(a), 'ins': m + ' ' + o, 'context': ['0x%08x %s %s' % (c[0], c[1], c[2]) for c in ctx]})
        if m == 'bl':
            direct_calls.append({'addr': hex(a), 'target': o.strip()})
        if (m == 'b' or m == 'b.w') and ('#' in o or '0x' in o):
            branches.append({'addr': hex(a), 'target': o.strip()})
        if (m.startswith('pop') and 'pc' in o) or (m == 'bx' and o.strip() == 'lr'):
            ctx = rows[max(0, idx - 8):idx + 1]
            returns.append({'addr': hex(a), 'ins': m + ' ' + o, 'context': ['0x%08x %s %s' % (c[0], c[1], c[2]) for c in ctx]})
        if m in ('umlal', 'umull', 'mla', 'mls', 'mul', 'smlal', 'smull'):
            muls.append('0x%08x %s %s' % (a, m, o))
    return {'r0_fields': r0_fields, 'indirect': indirect, 'direct_calls': direct_calls, 'branches': branches, 'returns': returns, 'muls': muls}

SINK = 0x41E13BFC
GATE_START = 0x41E18A40
GATE_END = 0x41E18F40
PRECB = 0x41E18E84
BOUNCE = 0x41E18A60
V = 0x44FFF001
DL = 0x44FFF000
DL_END = 0x45000000

sink_rows = disas_range(SINK, SINK + 0x404)
gate_rows = disas_range(GATE_START, GATE_END)
sink_a = analyze(sink_rows)
gate_a = analyze(gate_rows)

precb_calls = [c for c in sink_a['direct_calls'] if tgt_eq(c['target'], PRECB)]
bounce_calls = [c for c in sink_a['direct_calls'] if tgt_eq(c['target'], BOUNCE)]

v_fields = {}
for k, sites in sink_a['r0_fields'].items():
    if k.startswith('reg:'):
        v_fields[k] = {'effective': 'unknown (register offset)', 'in_download_range': None, 'misaligned': None, 'sites': sites[:4]}
        continue
    try:
        f = int(k, 16) if k.lower().startswith('0x') else int(k)
    except Exception:
        f = 0
    addr = V + f
    v_fields[k] = {'effective': hex(addr), 'in_download_range': bool(DL <= addr < DL_END), 'misaligned': bool(addr % 4), 'sites': sites[:4]}

analysis = {
    'lk_sha256_pinned': LK_SHA,
    'sink': {'start': hex(SINK), 'bytes': 0x404, 'instructions': len(sink_rows), 'analysis': sink_a},
    'gate_window': {'start': hex(GATE_START), 'end': hex(GATE_END), 'instructions': len(gate_rows), 'analysis': gate_a},
    'precb_calls_from_sink': precb_calls,
    'bounce_calls_from_sink': bounce_calls,
    'r0_eq_V_field_reads': v_fields,
    'notes_I': [
        'r0=V=0x44fff001 is odd; every [r0,#f] word load addresses V+f, misaligned by 1; on ARMv7 LDR with alignment faults disabled the loaded word is rotated right by 8*(addr&3) bits [I]',
        'all V+f addresses for small f land inside the attacker-controlled download range 0x44fff000..0x45000000 [I]',
        'static window analysis only; callee dataflow beyond the mapped windows not traced'
    ]
}

lines = []
lines.append('=== SINK 0x41e13bfc..0x41e14000 ===')
lines.extend(fmt(sink_rows))
lines.append('')
lines.append('=== GATE WINDOW 0x41e18a40..0x41e18f40 (bounce gate 0x41e18a60, pre-callback 0x41e18e84) ===')
lines.extend(fmt(gate_rows))
Path('<cache>/scratch/v21-sink-disas.txt').write_text(chr(10).join(lines) + chr(10))
Path('<cache>/scratch/v21-sink-analysis.json').write_text(json.dumps(analysis, indent=2))

print('SINK instructions=%d' % len(sink_rows))
print('SINK direct_calls=%s' % json.dumps(sink_a['direct_calls']))
print('SINK branches=%s' % json.dumps(sink_a['branches']))
print('SINK indirect=%s' % json.dumps(sink_a['indirect']))
print('SINK r0_fields=%s' % json.dumps({k: v[:3] for k, v in sink_a['r0_fields'].items()}))
print('SINK returns=%s' % json.dumps(sink_a['returns']))
print('SINK muls=%s' % json.dumps(sink_a['muls']))
print('GATE instructions=%d' % len(gate_rows))
print('GATE direct_calls=%s' % json.dumps(gate_a['direct_calls']))
print('GATE branches=%s' % json.dumps(gate_a['branches']))
print('GATE indirect=%s' % json.dumps(gate_a['indirect']))
print('GATE returns=%s' % json.dumps(gate_a['returns']))
print('PRECB_CALLS_FROM_SINK=%s' % json.dumps(precb_calls))
print('BOUNCE_CALLS_FROM_SINK=%s' % json.dumps(bounce_calls))
print('R0_EQ_V_FIELDS=%s' % json.dumps(v_fields))
print('DISAS_V21_DONE')
