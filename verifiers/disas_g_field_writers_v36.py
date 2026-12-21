#!/usr/bin/env python3
"""disas_g_field_writers_v36.py - RCP-66 host-only image-wide store-effective-address
solve for the B+0xC (0x41e3af54) writer (MT8516 LK image).

Authorization: user message 2026-12-18 "Authorised for the next steps ... You have
complete autonomy" (recorded in RCP-65) - host-only scope. NO device/USB/storage
operation is attempted or authorized. Builds on disas_g_field_writers_v35.py
(SHA-256 dfa9a4314dc24ad42aa229cad7ed234ccdf28db9124b04b05aacdeb4c1431312);
standalone reimplementation of the trace helpers so the solve covers the whole
image file range, not only the v35 windows. Limitations are disclosed in the
summary JSON.
"""
import bisect
import hashlib
import json
import re
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

LK = '../rea-analysis/lidar2022-lk-payload.bin'
BASE = 0x41E00000
EXPECTED_LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
IMG_LO, IMG_HI = 0x41e00000, 0x41e33c90
G = 0x41e3b170
B = 0x41e3af48
TARGET = B + 0xC
FIELDS = {B + o: 'B+0x%02X' % o for o in (0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18)}
SCRATCH = '<cache>/scratch'
OUT_TXT = SCRATCH + '/v36-g-field-writers-disas.txt'
OUT_JSON = SCRATCH + '/v36-g-field-writers-analysis.json'
OUT_SUM = SCRATCH + '/v36-g-field-writers-summary.json'

raw = open(LK, 'rb').read()
lk_sha = hashlib.sha256(raw).hexdigest()
LK_OK = (lk_sha == EXPECTED_LK_SHA)


def read_word(addr):
    off = addr - BASE
    if 0 <= off <= len(raw) - 4:
        return struct.unpack_from('<I', raw, off)[0]
    return None


def in_image(a):
    return IMG_LO <= a < IMG_HI


md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)

rows = []
a = IMG_LO
while a < IMG_HI - 1:
    off = a - BASE
    ins = None
    for i in md.disasm(raw[off:off + 4], a, count=1):
        ins = i
        break
    if ins is None:
        a += 2
        continue
    rows.append({'addr': a, 'm': ins.mnemonic, 'op': ins.op_str, 'size': ins.size})
    a += ins.size

row_addrs = [r['addr'] for r in rows]


def ins_str(r):
    return '0x%08x: %s %s' % (r['addr'], r['m'], r['op'])


def split_ops(opstr):
    out, cur, depth = [], '', 0
    for ch in opstr:
        if ch == '[':
            depth += 1
        elif ch == ']':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


MEM_RE = re.compile(r'^\[([a-z0-9]+)(?:,\s*([^\]]+))?\]$')


def parse_mem(op):
    m = MEM_RE.match(op.strip())
    if not m:
        return None
    base = m.group(1)
    inner = (m.group(2) or '').strip()
    imm = 0
    reg_off = None
    if inner:
        if inner.startswith('#'):
            try:
                imm = int(inner[1:], 0)
            except ValueError:
                return None
        else:
            reg_off = inner
    return {'base': base, 'imm': imm, 'reg_off': reg_off}


FLAGS = ('mov', 'add', 'sub', 'and', 'orr', 'eor', 'bic', 'mvn', 'lsl', 'lsr',
         'asr', 'ror', 'adc', 'sbc', 'rsb')
STORE_M = {'str': (1, [0]), 'strd': (2, [0, 4]), 'strh': (1, [0]), 'strb': (1, [0])}
WRITE_M = set(FLAGS) | {'movw', 'movt', 'ldr', 'ldrh', 'ldrb', 'ldrsb', 'ldrsh',
                        'mla', 'mls', 'ubfx', 'sbfx', 'rev', 'rev16', 'revsh', 'clz',
                        'sel', 'sxtb', 'sxth', 'uxtb', 'uxth', 'ssat', 'usat',
                        'pkhbt', 'pkhtb', 'neg'}


def norm_m(m):
    b = m.split('.')[0]
    if b.endswith('s') and b[:-1] in FLAGS:
        return b[:-1]
    return b


def trace_reg(start_idx, reg, max_back=60, depth=0):
    if depth > 6:
        return {'class': 'unknown', 'why': 'max depth'}
    for j in range(start_idx - 1, max(-1, start_idx - max_back), -1):
        r = rows[j]
        m = norm_m(r['m'])
        op = r['op'] or ''
        ops = split_ops(op) if op else []
        if m in ('b', 'bl', 'bx', 'blx', 'cbz', 'cbnz', 'bkpt', 'tbb', 'tbh'):
            return {'class': 'unknown', 'def': ins_str(r), 'why': 'control-flow boundary ' + m}
        if m == 'pop':
            if reg in op:
                return {'class': 'stack_load', 'def': ins_str(r), 'why': 'pop'}
            continue
        if m == 'push':
            continue
        if m.startswith('ldm') or m.startswith('stm'):
            if reg in op:
                return {'class': 'unknown', 'def': ins_str(r), 'why': m + ' writes ' + reg}
            continue
        if m in STORE_M:
            mi = STORE_M[m][0]
            if len(ops) > mi + 1 and ops[mi + 1].startswith('#'):
                pm = parse_mem(ops[mi]) if len(ops) > mi else None
                if pm and pm['base'] == reg:
                    return {'class': 'unknown', 'def': ins_str(r), 'why': m + ' post-index writeback to ' + reg}
            continue
        if not ops or ops[0] != reg or m not in WRITE_M:
            continue
        if m == 'mov':
            src = ops[1] if len(ops) > 1 else ''
            if src.startswith('#'):
                return {'class': 'immediate', 'value': hex(int(src[1:], 0) & 0xFFFFFFFF), 'def': ins_str(r), 'why': 'mov imm'}
            if src == 'pc':
                return {'class': 'lk_image_static', 'value': hex(r['addr'] + 4), 'def': ins_str(r), 'why': 'mov from pc (addr+4 unaligned high-register form, RCP-63 F1/F5)'}
            t = dict(trace_reg(j, src, max_back, depth + 1))
            t['def'] = ins_str(r)
            t['why'] = 'mov <- ' + src + ': ' + str(t.get('why', ''))
            return t
        if m == 'movw':
            if len(ops) < 2 or not ops[1].startswith('#'):
                return {'class': 'unknown', 'def': ins_str(r), 'why': 'movw non-immediate'}
            v = int(ops[1][1:], 0) & 0xFFFF
            for k in range(j - 1, max(-1, j - 4), -1):
                r2 = rows[k]
                o2 = split_ops(r2['op'] or '')
                if norm_m(r2['m']) == 'movt' and len(o2) >= 2 and o2[0] == reg and o2[1].startswith('#'):
                    v |= (int(o2[1][1:], 0) & 0xFFFF) << 16
                    return {'class': 'immediate', 'value': hex(v), 'def': ins_str(r2) + ' | ' + ins_str(r), 'why': 'movw+movt pair'}
            return {'class': 'immediate', 'value': hex(v), 'def': ins_str(r), 'why': 'movw only; upper half unknown - value INCOMPLETE'}
        if m == 'movt':
            return {'class': 'unknown', 'def': ins_str(r), 'why': 'movt without resolved movw pair'}
        if m in ('add', 'sub', 'rsb', 'adc', 'sbc'):
            if len(ops) < 3:
                src = ops[1] if len(ops) > 1 else ''
                if src == 'pc':
                    return {'class': 'lk_image_static', 'value': hex(r['addr'] + 4), 'def': ins_str(r), 'why': '2-op ' + m + ' pc (addr+4 unaligned, RCP-63 F1)'}
                t = dict(trace_reg(j, src, max_back, depth + 1))
                t['def'] = ins_str(r)
                t['why'] = '2-op ' + m + ' <- ' + src + ': ' + str(t.get('why', ''))
                return t
            src, imm_s = ops[1], ops[2]
            if src == 'pc':
                if not imm_s.startswith('#'):
                    return {'class': 'unknown', 'def': ins_str(r), 'why': m + ' pc,reg unhandled'}
                base_v = (r['addr'] + 4) & ~3
                iv = int(imm_s[1:], 0)
                v = (base_v + iv) & 0xFFFFFFFF if m in ('add', 'adc') else (base_v - iv) & 0xFFFFFFFF
                cls = 'lk_image_static' if in_image(v) else ('lk_bss_static' if v >= IMG_HI else 'other')
                return {'class': cls, 'value': hex(v), 'def': ins_str(r), 'why': m + ' pc,#imm (word-aligned pc base)'}
            t = trace_reg(j, src, max_back, depth + 1)
            bv = None
            if t.get('value'):
                try:
                    bv = int(t['value'], 16)
                except ValueError:
                    bv = None
            if bv is None and t.get('mem_value') is not None:
                bv = t['mem_value']
            if bv is None:
                return {'class': 'unknown', 'def': ins_str(r), 'why': m + ' base untraced', 'base_trace': t}
            if imm_s.startswith('#'):
                iv = int(imm_s[1:], 0)
            else:
                t2 = trace_reg(j, imm_s, max_back, depth + 1)
                iv = int(t2['value'], 16) if t2.get('value') else None
                if iv is None:
                    return {'class': 'unknown', 'def': ins_str(r), 'why': m + ' reg offset untraced'}
            v = (bv + iv) & 0xFFFFFFFF if m in ('add', 'adc') else (bv - iv) & 0xFFFFFFFF
            cls = 'lk_image_static' if in_image(v) else ('lk_bss_static' if v >= IMG_HI else 'other')
            return {'class': cls, 'value': hex(v), 'def': ins_str(r), 'why': m + ' resolved', 'base_trace': t}
        if m == 'neg':
            t = trace_reg(j, ops[1], max_back, depth + 1) if len(ops) > 1 else {'class': 'unknown'}
            bv = int(t['value'], 16) if t.get('value') else None
            if bv is None:
                return {'class': 'unknown', 'def': ins_str(r), 'why': 'neg base untraced'}
            return {'class': 'other', 'value': hex((-bv) & 0xFFFFFFFF), 'def': ins_str(r), 'why': 'neg resolved'}
        if m in ('ldr', 'ldrh', 'ldrb', 'ldrsb', 'ldrsh'):
            if len(ops) < 2:
                return {'class': 'unknown', 'def': ins_str(r), 'why': 'ldr without memory operand'}
            pm = parse_mem(ops[1])
            if pm is None:
                return {'class': 'unknown', 'def': ins_str(r), 'why': 'ldr unparsed operand ' + ops[1]}
            if pm['base'] == 'pc':
                lit = ((r['addr'] + 4) & ~3) + pm['imm']
                v = read_word(lit)
                if v is None:
                    return {'class': 'unknown', 'def': ins_str(r), 'why': 'literal pool address outside file image'}
                cls = 'lk_image_static' if in_image(v) else ('lk_bss_static' if v >= IMG_HI else 'other')
                return {'class': cls, 'value': hex(v), 'def': ins_str(r), 'why': 'literal pool load', 'eff_addr': lit, 'mem_value': v}
            if pm['base'] == 'sp':
                return {'class': 'stack_load', 'def': ins_str(r), 'why': 'sp-based load'}
            t = trace_reg(j, pm['base'], max_back, depth + 1)
            bv = None
            if t.get('value'):
                try:
                    bv = int(t['value'], 16)
                except ValueError:
                    bv = None
            if bv is None and t.get('mem_value') is not None:
                bv = t['mem_value']
            if bv is None:
                return {'class': 'unknown', 'def': ins_str(r), 'why': 'ldr base untraced', 'base_trace': t}
            if pm['reg_off']:
                t2 = trace_reg(j, pm['reg_off'], max_back, depth + 1)
                iv = int(t2['value'], 16) if t2.get('value') else None
                if iv is None:
                    return {'class': 'unknown', 'def': ins_str(r), 'why': 'ldr reg offset untraced'}
            else:
                iv = pm['imm']
            eff = (bv + iv) & 0xFFFFFFFF
            mem = read_word(eff)
            note = ''
            if mem is None and eff == G:
                mem = B
                note = ' [I] eff==G: runtime value taken as B per the RCP-56 located exact-G writer (G is BSS, not in the file image)'
            elif mem is None:
                note = ' [I] eff outside file image (BSS/stack); runtime value unknown'
            return {'class': 'memory_load', 'value': hex(mem) if mem is not None else None,
                    'eff_addr': eff, 'mem_value': mem, 'def': ins_str(r),
                    'why': 'memory load' + note, 'base_trace': t}
        if m in ('mla', 'mls'):
            if len(ops) >= 4:
                ts = [trace_reg(j, x, max_back, depth + 1) for x in ops[1:4]]
                vals = []
                ok = True
                for t in ts:
                    if t.get('value'):
                        try:
                            vals.append(int(t['value'], 16))
                        except ValueError:
                            ok = False
                    else:
                        ok = False
                if ok and len(vals) == 3:
                    prod = (vals[0] * vals[1]) & 0xFFFFFFFF
                    v = ((prod + vals[2]) if m == 'mla' else (vals[2] - prod)) & 0xFFFFFFFF
                    return {'class': 'lk_image_static' if in_image(v) else 'other', 'value': hex(v), 'def': ins_str(r), 'why': m + ' arithmetic resolved'}
            return {'class': 'unknown', 'def': ins_str(r), 'why': m + ' operands untraced'}
        if len(ops) >= 3 and ops[2].startswith('#'):
            t = trace_reg(j, ops[1], max_back, depth + 1)
            bv = None
            if t.get('value'):
                try:
                    bv = int(t['value'], 16)
                except ValueError:
                    bv = None
            if bv is not None:
                iv = int(ops[2][1:], 0)
                if m == 'and':
                    v = bv & iv
                elif m == 'orr':
                    v = bv | iv
                elif m == 'eor':
                    v = bv ^ iv
                elif m == 'bic':
                    v = bv & (~iv & 0xFFFFFFFF)
                elif m == 'lsl':
                    v = (bv << iv) & 0xFFFFFFFF
                elif m in ('lsr', 'asr'):
                    v = (bv >> iv) & 0xFFFFFFFF
                else:
                    return {'class': 'unknown', 'def': ins_str(r), 'why': 'unhandled write m=' + m}
                return {'class': 'other', 'value': hex(v & 0xFFFFFFFF), 'def': ins_str(r), 'why': m + ' imm resolved'}
        return {'class': 'unknown', 'def': ins_str(r), 'why': 'unhandled write m=' + m}
    return {'class': 'unknown', 'why': 'no defining instruction within %d rows back' % max_back}


def reg_candidates(t):
    cands = []
    if t.get('value'):
        try:
            cands.append(int(t['value'], 16))
        except ValueError:
            pass
    if t.get('mem_value') is not None:
        cands.append(t['mem_value'])
    return cands


store_hits = []
unresolved_c = []
total_stores = 0
for idx, r in enumerate(rows):
    m = norm_m(r['m'])
    if m == 'push':
        continue
    ops = split_ops(r['op'] or '')
    if m.startswith('stm'):
        if not ops:
            continue
        base = ops[0].rstrip('!')
        t = trace_reg(idx, base)
        regs = []
        if len(ops) > 1:
            regs = [x.strip() for x in ','.join(ops[1:]).strip('{}').split(',') if x.strip()]
        for bv in reg_candidates(t):
            for i2 in range(len(regs)):
                ea = (bv + 4 * i2) & 0xFFFFFFFF
                if ea in FIELDS:
                    store_hits.append({'ea': hex(ea), 'field': FIELDS[ea], 'addr': hex(r['addr']),
                                       'ins': ins_str(r), 'kind': 'stm',
                                       'base_trace_class': t.get('class'),
                                       'base_trace_why': str(t.get('why'))[:160]})
        continue
    if m not in STORE_M:
        continue
    total_stores += 1
    mi, offsets = STORE_M[m]
    if len(ops) <= mi:
        continue
    pm = parse_mem(ops[mi])
    if pm is None:
        continue
    post = None
    if len(ops) > mi + 1 and ops[mi + 1].startswith('#'):
        try:
            post = int(ops[mi + 1][1:], 0)
        except ValueError:
            post = None
    base = pm['base']
    if base in ('pc', 'sp'):
        continue
    t = trace_reg(idx, base)
    hit = False
    for bv in reg_candidates(t):
        if pm['reg_off']:
            t2 = trace_reg(idx, pm['reg_off'])
            for iv in reg_candidates(t2):
                for o2 in offsets:
                    ea = (bv + iv + o2) & 0xFFFFFFFF
                    if ea in FIELDS:
                        store_hits.append({'ea': hex(ea), 'field': FIELDS[ea], 'addr': hex(r['addr']),
                                           'ins': ins_str(r), 'kind': m + ' reg-offset',
                                           'base_trace_class': t.get('class'),
                                           'base_trace_why': str(t.get('why'))[:160]})
                        hit = True
        else:
            for o2 in offsets:
                ea = (bv + pm['imm'] + o2) & 0xFFFFFFFF
                if ea in FIELDS:
                    store_hits.append({'ea': hex(ea), 'field': FIELDS[ea], 'addr': hex(r['addr']),
                                       'ins': ins_str(r), 'kind': m + ' imm', 'post_imm': post,
                                       'base_trace_class': t.get('class'),
                                       'base_trace_why': str(t.get('why'))[:160]})
                    hit = True
    imm_leads = {0xC} if m != 'strd' else {0x8, 0xC}
    if (not hit) and (not pm['reg_off']) and (pm['imm'] in imm_leads):
        unresolved_c.append({'addr': hex(r['addr']), 'ins': ins_str(r), 'base': base,
                             'base_trace_class': t.get('class'),
                             'base_trace_why': str(t.get('why'))[:120]})

call_leads = []
for idx, r in enumerate(rows):
    m = norm_m(r['m'])
    if m not in ('bl', 'blx'):
        continue
    ops = split_ops(r['op'] or '')
    if not ops or not ops[0].startswith('#'):
        continue
    try:
        tv = int(ops[0][1:], 0)
    except ValueError:
        continue
    if in_image(tv):
        tgt = tv
    elif 0 < tv < 0x1000000:
        tgt = (r['addr'] + 4 + tv) & 0xFFFFFFFF
        if m == 'blx':
            tgt &= ~3
        if not in_image(tgt):
            continue
    else:
        continue
    for reg in ('r0', 'r1', 'r2', 'r3'):
        t = trace_reg(idx, reg, max_back=30)
        for bv in reg_candidates(t):
            if bv in (B, G, TARGET):
                call_leads.append({'call_addr': hex(r['addr']), 'ins': ins_str(r),
                                   'target': hex(tgt), 'reg': reg, 'reg_value': hex(bv),
                                   'trace_class': t.get('class')})

b_callees = sorted(set(int(c['target'], 16) for c in call_leads))
priority = []
for u in unresolved_c:
    ua = int(u['addr'], 16)
    for ct in b_callees:
        if ct <= ua < ct + 0x200:
            priority.append({'unresolved_store': u, 'callee': hex(ct)})
            break

bplus0c_hits = [h for h in store_hits if h['field'] == 'B+0x0C']
verdict = ('BPLUS0C_WRITER_CANDIDATE_FOUND_HOST_SOLVE' if bplus0c_hits
           else 'BPLUS0C_WRITER_NOT_FOUND_IMAGE_WIDE_SOLVE_SCOPED')

limitations = [
    'Linear-sweep disassembly of the whole file image; inline data and literal pools can decode as instructions, so raw rows include false positives [I].',
    'Backward trace is bounded (60 rows, depth 6) and stops at control-flow boundaries; values arriving in argument registers at function entry are NOT resolved by the trace itself - they are covered only by the separate B/G-at-call cross-reference pass.',
    'The G-indirection step uses the inference *(G)=B from the RCP-56 located exact-G writer; G lives in BSS and is not in the file image [I].',
    'Register-indirect blx calls are not target-resolved in the call cross-reference pass.',
    'Store post-index writeback and writeback addressing are only partially modeled.',
    'Absence of a hit is a scoped negative over this host model, not a proof that no writer exists at runtime.',
]

SUM = {
    'verdict': verdict,
    'lk_sha256': lk_sha,
    'lk_sha_match': LK_OK,
    'image_range': [hex(IMG_LO), hex(IMG_HI)],
    'target': hex(TARGET),
    'G': hex(G),
    'B': hex(B),
    'total_rows': len(rows),
    'total_str_stores_scanned': total_stores,
    'store_hits_count': len(store_hits),
    'bplus0c_hit_count': len(bplus0c_hits),
    'bplus0c_hits': bplus0c_hits,
    'unresolved_c_count': len(unresolved_c),
    'unresolved_c_sample': unresolved_c[:40],
    'call_leads_count': len(call_leads),
    'call_leads_sample': call_leads[:40],
    'b_receiving_callees': [hex(x) for x in b_callees],
    'priority_leads_count': len(priority),
    'priority_leads_sample': priority[:20],
    'limitations': limitations,
    'base_script': 'disas_g_field_writers_v35.py SHA-256 dfa9a4314dc24ad42aa229cad7ed234ccdf28db9124b04b05aacdeb4c1431312',
    'physical_execution_proved': False,
    'control_transfer_proved': 'host-emulation-only',
    'device_operation': 'none attempted or authorized',
}
A = {
    'store_hits': store_hits,
    'unresolved_c': unresolved_c[:500],
    'unresolved_c_truncated': len(unresolved_c) > 500,
    'call_leads': call_leads[:500],
    'call_leads_truncated': len(call_leads) > 500,
    'priority_leads': priority[:100],
}

with open(OUT_SUM, 'w') as f:
    f.write(json.dumps(SUM, indent=1))
with open(OUT_JSON, 'w') as f:
    f.write(json.dumps(A, indent=1))
with open(OUT_TXT, 'w') as f:
    f.write('v36 image-wide store-EA solve for B+0xC (0x41e3af54)\n')
    f.write('LK SHA-256 %s match=%s\n' % (lk_sha, LK_OK))
    f.write('rows=%d stores=%d store_hits=%d bplus0c_hits=%d unresolved_c=%d call_leads=%d priority=%d\n' % (
        len(rows), total_stores, len(store_hits), len(bplus0c_hits), len(unresolved_c), len(call_leads), len(priority)))
    f.write('verdict=%s\n\n' % verdict)
    f.write('== store hits (EA in B-struct field set) ==\n')
    for h in store_hits:
        f.write('%s %s %s [%s] %s\n' % (h['addr'], h['field'], h['ins'], h['kind'], h.get('base_trace_why', '')))
    f.write('\n== B+0x0C hits ==\n')
    for h in bplus0c_hits:
        f.write('%s %s\n' % (h['addr'], h['ins']))
    f.write('\n== unresolved +0xC stores (sample) ==\n')
    for u in unresolved_c[:40]:
        f.write('%s base=%s class=%s %s\n' % (u['addr'], u['base'], u['base_trace_class'], u['ins']))
    f.write('\n== B/G-at-call leads (sample) ==\n')
    for c in call_leads[:40]:
        f.write('%s reg=%s val=%s -> %s | %s\n' % (c['call_addr'], c['reg'], c['reg_value'], c['target'], c['ins']))
    f.write('\n== priority leads ==\n')
    for p in priority[:20]:
        f.write('%s in callee %s\n' % (p['unresolved_store']['ins'], p['callee']))

print(json.dumps({'verdict': verdict, 'lk_ok': LK_OK, 'rows': len(rows), 'stores': total_stores,
                  'store_hits': len(store_hits), 'bplus0c_hits': len(bplus0c_hits),
                  'unresolved_c': len(unresolved_c), 'call_leads': len(call_leads),
                  'priority': len(priority)}))
