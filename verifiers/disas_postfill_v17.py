
import hashlib, json
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
LK = '../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
blob = Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest() == LK_SHA, 'LK hash mismatch'
BASE = 0x41E00000
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
OUT_TXT = '<cache>/scratch/v17-postfill-disas.txt'
OUT_JSON = '<cache>/scratch/v17-pinfail-resolution.json'
NL = chr(10)
lines = []
def emit(s):
    print(s)
    lines.append(s)
addr = 0x41E1E3B6
code = blob[addr-BASE:addr-BASE+12]
emit('EPILOGUE_BYTES=' + code.hex())
insns = list(md.disasm(code, addr))
for i in insns:
    emit('EPI 0x%08x  %-16s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
mn = [i.mnemonic for i in insns]
last = insns[-1] if insns else None
lastop = (last.op_str if last else '') or ''
target_ok = '41e1f20a' in lastop.lower()
semantic_pass = (mn == ['mov', 'add', 'pop.w', 'b.w']) and target_ok
emit('SEMANTIC_PIN_PASS=' + str(semantic_pass))
start, end = 0x41E1E2E1, 0x41E1E3D0
emit('=== POST-FILL WINDOW 0x%08x..0x%08x ===' % (start, end))
md2 = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md2.skipdata = True
for i in md2.disasm(blob[start-BASE:end-BASE], start):
    emit('0x%08x  %-16s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
Path(OUT_TXT).write_text(NL.join(lines) + NL)
with open(OUT_JSON, 'w') as f:
    json.dump({'semantic_pin_pass': semantic_pass, 'epilogue_bytes': code.hex(), 'mnemonics': mn, 'last_op_str': lastop, 'lk_sha256': LK_SHA}, f, indent=2)
emit('V17_DISAS_DONE')
