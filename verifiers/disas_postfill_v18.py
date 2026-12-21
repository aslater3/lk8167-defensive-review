
import hashlib, json
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000
OUT_TXT = '<cache>/scratch/v18-postfill-disas.txt'
OUT_JSON = '<cache>/scratch/v18-postfill-analysis.json'
NL = chr(10)
lines = []
def emit(s):
    print(s)
    lines.append(s)

START = 0x41E1E2E0
END = 0x41E1E3E0
code = blob[START-BASE:END-BASE]

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
strict = list(md.disasm(code, START))
consumed = sum(i.size for i in strict)
emit('STRICT_CONSUMED=%d OF %d' % (consumed, len(code)))
if consumed < len(code):
    emit('STRICT_STOP_AT=0x%08x' % (START + consumed))

md2 = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md2.skipdata = True
insns = list(md2.disasm(code, START))
emit('=== CORRECTED WINDOW 0x%08x..0x%08x (even start) ===' % (START, END))
for i in insns:
    emit('0x%08x  %-16s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))

n_skip = sum(1 for i in insns if i.mnemonic == '.byte')
emit('INSN_COUNT=%d SKIPDATA_BYTES=%d' % (len(insns), n_skip))

by_addr = {}
for i in insns:
    by_addr[i.address] = i
probes = (0x41E1E328, 0x41E1E32A, 0x41E1E3B6, 0x41E1E3BE)
probe_res = {}
for probe in probes:
    i = by_addr.get(probe)
    probe_res[hex(probe)] = (i.mnemonic + ' ' + i.op_str) if i else None
    emit('PROBE 0x%08x = %s' % (probe, probe_res[hex(probe)] or 'NOT-AN-INSN-START'))

branches = []
for i in insns:
    m = i.mnemonic
    if m.startswith('b') or m.startswith('cb') or m.startswith('tb') or ((m.startswith('pop') or m.startswith('ldm')) and 'pc' in i.op_str):
        branches.append({'addr': hex(i.address), 'mnemonic': m, 'op_str': i.op_str, 'targets_epilogue': ('41e1e3b6' in i.op_str.lower())})
emit('BRANCH_COUNT=%d' % len(branches))
for b in branches:
    emit('BR %s %-8s %-28s targets_epi=%s' % (b['addr'], b['mnemonic'], b['op_str'], b['targets_epilogue']))

i_b6 = by_addr.get(0x41E1E3B6)
i_be = by_addr.get(0x41E1E3BE)
epi_ok = bool(i_b6) and i_b6.mnemonic == 'mov' and ('fp' in i_b6.op_str) and bool(i_be) and i_be.mnemonic.startswith('b') and ('41e1f20a' in i_be.op_str.lower())
emit('EPILOGUE_WINDOW_MATCHES_PIN=' + str(epi_ok))

analysis = {'start': hex(START), 'end': hex(END), 'strict_consumed': consumed, 'window_bytes': len(code), 'strict_stop_at': (hex(START + consumed) if consumed < len(code) else None), 'insn_count': len(insns), 'skipdata_bytes': n_skip, 'probes': probe_res, 'epilogue_window_matches_pin': epi_ok, 'branches': branches, 'branches_targeting_epilogue': [b for b in branches if b['targets_epilogue']], 'lk_sha256': LK_SHA}
Path(OUT_TXT).write_text(NL.join(lines) + NL)
with open(OUT_JSON, 'w') as f:
    json.dump(analysis, f, indent=2)
emit('V18_DISAS_DONE')
