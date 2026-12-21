
import hashlib, json
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000
R = 0x41E51580
FILL_END = 0x41E67178
SPARSE_SP = 0x41E67110
V = 0x44FFF001
OUT_TXT = '<cache>/scratch/v19-postfill-route-disas.txt'
OUT_JSON = '<cache>/scratch/v19-postfill-route-analysis.json'
NL = chr(10)
lines = []
def emit(s):
    print(s)
    lines.append(s)
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.skipdata = True
def window(start, end, label):
    emit('=== %s 0x%08x..0x%08x ===' % (label, start, end))
    insns = list(md.disasm(blob[start - BASE:end - BASE], start))
    for i in insns:
        emit('0x%08x  %-16s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    return insns
w1 = window(0x41E1E2E0, 0x41E1E3E0, 'W1 HANDLER+POSTFILL ROUTE')
w2 = window(0x41E1E7D8, 0x41E1E880, 'W2 CALLEE 0x41e1e7d8 (bl at 0x41e1e2f4/0x41e1e36e/0x41e1e39e)')
w3 = window(0x41E1CDA8, 0x41E1CE40, 'W3 CALLEE 0x41e1cda8 (bl at 0x41e1e38c)')
w4 = window(0x41E1CF54, 0x41E1CFC0, 'W4 OKAY HELPER 0x41e1cf54 (bl at 0x41e1e3b2)')
w5 = window(0x41E13BFC, 0x41E13C80, 'W5 SINK 0x41e13bfc (bl at 0x41e1e34e)')
BR = {'b', 'b.w', 'beq', 'bne', 'bcs', 'bhs', 'bcc', 'blo', 'bmi', 'bpl', 'bvs', 'bvc', 'bhi', 'bls', 'bge', 'blt', 'bgt', 'ble', 'beq.w', 'bne.w', 'bcs.w', 'bcc.w', 'bmi.w', 'bpl.w', 'bvs.w', 'bvc.w', 'bhi.w', 'bls.w', 'bge.w', 'blt.w', 'bgt.w', 'ble.w'}
fill_stores = []
all_stores = []
back_branches = []
for i in w1:
    m = i.mnemonic
    op = i.op_str
    if (m.startswith('str') or m.startswith('stm')) and ('sp' not in op):
        rec = {'addr': hex(i.address), 'mnemonic': m, 'op_str': op}
        all_stores.append(rec)
        if 0x41E1E318 <= i.address < 0x41E1E360:
            fill_stores.append(rec)
    if (m in BR) and ('#0x' in op.lower()):
        try:
            tgt = int(op.lower().split('#0x')[1].split()[0].rstrip(','), 16)
            if tgt < i.address:
                back_branches.append({'addr': hex(i.address), 'mnemonic': m, 'op_str': op, 'target': hex(tgt)})
        except Exception:
            pass
emit('ALL_NONSP_STORES=' + json.dumps(all_stores))
emit('FILL_STORE_CANDIDATES=' + json.dumps(fill_stores))
emit('BACKWARD_BRANCHES=' + json.dumps(back_branches))
frame_reads = []
for i in w1:
    m = i.mnemonic
    op = i.op_str
    if (m.startswith('ldr') or m.startswith('str') or m.startswith('ldm')) and ('[sp' in op) and (i.address < 0x41E1E3B6):
        off = 0
        try:
            inner = op[op.index('[') + 1:op.index(']')]
            parts = [p.strip() for p in inner.split(',')]
            if len(parts) > 1 and parts[1].startswith('#'):
                val = parts[1][1:]
                off = int(val, 16) if val.lower().startswith('0x') else int(val)
        except Exception:
            off = None
        addr = (SPARSE_SP + off) if (off is not None) else None
        inside = (addr is not None) and (R <= addr < FILL_END)
        frame_reads.append({'addr': hex(i.address), 'mnemonic': m, 'op_str': op, 'frame_offset': (hex(off) if off is not None else None), 'slot_addr': (hex(addr) if addr is not None else None), 'inside_fill_range_corrupted_to_V': inside})
emit('FRAME_ACCESS_CLASSIFICATION=' + json.dumps(frame_reads))
analysis = {'lk_sha256': LK_SHA, 'all_nonsp_stores': all_stores, 'fill_store_candidates': fill_stores, 'backward_branches': back_branches, 'frame_access_classification': frame_reads, 'fill_range': {'R': hex(R), 'FILL_END': hex(FILL_END), 'V': hex(V)}, 'sparse_sp_model_I': hex(SPARSE_SP)}
Path(OUT_TXT).write_text(NL.join(lines) + NL)
with open(OUT_JSON, 'w') as f:
    json.dump(analysis, f, indent=2)
emit('V19_DISAS_DONE')
