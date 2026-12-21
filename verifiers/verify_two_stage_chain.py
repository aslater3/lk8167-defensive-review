#!/usr/bin/env python3
"""Independent ad-hoc verifier for generated two-stage GPT artifacts.

Does not import build_two_stage_chain.py.
"""
from __future__ import annotations
import hashlib, json, struct, sys, zlib
from pathlib import Path

ROOT = Path('.')
SRC = Path('workspaces/scratch/echo-plus-2-root/local/device/gpt-recovery-carve-current/gpt-primary-34sectors.img')
STOCK = ROOT / 'generated/stage1-stock-gpt-34sectors.bin'
SYNTH = ROOT / 'generated/stage1-expdb-as-unlock-gpt-34sectors.bin'
MANIFEST = ROOT / 'generated/two-stage-chain-manifest.json'
POC = ROOT / 'generated/sparse-poc-lidar-corrected.bin'
STAGE = ROOT / 'generated/stage2-corrected.bin'
SECTOR = 512
fails: list[str] = []


def check(name: str, cond: bool, detail: str = '') -> None:
    print(f"[{'PASS' if cond else 'FAIL'}] {name}{(': ' + detail) if detail else ''}")
    if not cond:
        fails.append(name)


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def fields(b: bytes) -> dict[str, int]:
    o = SECTOR
    return {
        'hsize': struct.unpack_from('<I', b, o+12)[0],
        'hcrc': struct.unpack_from('<I', b, o+16)[0],
        'backup': struct.unpack_from('<Q', b, o+32)[0],
        'first': struct.unpack_from('<Q', b, o+40)[0],
        'last': struct.unpack_from('<Q', b, o+48)[0],
        'pe_lba': struct.unpack_from('<Q', b, o+72)[0],
        'count': struct.unpack_from('<I', b, o+80)[0],
        'esize': struct.unpack_from('<I', b, o+84)[0],
        'pecrc': struct.unpack_from('<I', b, o+88)[0],
    }


def crc_ok(b: bytes) -> tuple[bool, bool]:
    f = fields(b)
    h = bytearray(b[SECTOR:SECTOR+f['hsize']])
    h[16:20] = b'\0' * 4
    ho = zlib.crc32(h) & 0xffffffff
    eo = f['pe_lba'] * SECTOR
    es = f['count'] * f['esize']
    po = zlib.crc32(b[eo:eo+es]) & 0xffffffff
    return ho == f['hcrc'], po == f['pecrc']


def table(b: bytes) -> list[dict]:
    f = fields(b)
    out=[]
    base=f['pe_lba']*SECTOR
    for i in range(f['count']):
        off=base+i*f['esize']; e=b[off:off+f['esize']]
        name=e[56:128].decode('utf-16-le').split('\0',1)[0]
        if not name:
            continue
        out.append({'i':i, 'name':name, 'first':struct.unpack_from('<Q',e,32)[0],
                    'last':struct.unpack_from('<Q',e,40)[0], 'raw':e})
    return out


def main() -> int:
    src=SRC.read_bytes(); stock=STOCK.read_bytes(); synth=SYNTH.read_bytes()
    manifest=json.loads(MANIFEST.read_text())

    check('source is pinned exact-current-layout GPT', sha(src) == 'aad8406a6fa9de6e03e5267ab752c7169bdf7139332675bc777644828d69d148')
    check('source is complete 34-sector primary GPT', len(src) == 34*SECTOR)
    check('both outputs exactly 34 sectors', len(stock) == len(synth) == 34*SECTOR)
    check('stock artifact is byte-exact source', stock == src)
    check('stock sha pin', sha(stock) == 'aad8406a6fa9de6e03e5267ab752c7169bdf7139332675bc777644828d69d148')
    check('synthetic sha pin', sha(synth) == '3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503')
    check('stock header+entry CRCs', crc_ok(stock) == (True, True))
    check('synthetic header+entry CRCs', crc_ok(synth) == (True, True))
    check('exact-unit GPT geometry', fields(stock)['backup'] == 15269887 and fields(stock)['last'] == 15269854)

    st=table(stock); sy=table(synth)
    check('same number of named entries', len(st) == len(sy) == 17)
    check('recovery carve preserved', any(e['name']=='recovery' and (e['first'],e['last'])==(15204319,15269854) for e in sy))
    differing=[]
    for a,b in zip(st,sy):
        if a['raw'] != b['raw']:
            differing.append((a,b))
    check('only one partition entry differs', len(differing)==1)
    if differing:
        a,b=differing[0]
        check('only expdb renamed to unlock', a['name']=='expdb' and b['name']=='unlock')
        check('renamed entry geometry unchanged', (a['first'],a['last'])==(b['first'],b['last'])==(30720,51199))
        ar=bytearray(a['raw']); br=bytearray(b['raw'])
        ar[56:128]=b'\0'*72; br[56:128]=b'\0'*72
        check('renamed entry unchanged outside name field', ar==br)
        check('target begins beyond GPT metadata', b['first']*SECTOR >= 2*SECTOR + 128*128)
        check('target remains exactly 10 MiB', (b['last']-b['first']+1)*SECTOR == 10*1024*1024)

    allowed=set(range(0x210,0x214)) | set(range(0x258,0x25c)) | set(range(0x738,0x780))
    diffs={i for i,(a,b) in enumerate(zip(stock,synth)) if a!=b}
    check('all changed bytes confined to CRC/name regions', diffs <= allowed, f'{len(diffs)} changed bytes')
    check('no bytes exist beyond GPT window', len(synth)==17408)
    stage=STAGE.read_bytes(); poc=POC.read_bytes()
    check('corrected stage-2 size', len(stage) == 0x234)
    check('corrected stage-2 sha pin', sha(stage) == '9888323f2477f900ec982a781178dcafe0cfb7d524c809166c4974121985e1ea')
    check('corrected sparse PoC sha pin', sha(poc) == '595946be35c7eb4085da45e648f57d3b9b397f8fdcec23b9bcbb6bfe3e46933d')
    check('sparse PoC embeds corrected stage-2 at 0x60', len(poc)==0x294 and poc[0x60:]==stage)
    check('sparse header magic+paint target', poc[:4]==bytes.fromhex('3aff26ed') and int.from_bytes(poc[0x28:0x2c],'little')==0x44fff061)
    # Exact instruction/literal prefix through the deterministic halt. This pins:
    # r0=8, offset=0x00f00000 in r2:r3, 16-byte stack args, source pointer,
    # length=0x200, Thumb-tagged sink literal 0x41e13bfd, BLX, and branch-to-self.
    expected_prefix=bytes.fromhex('42f20004c4f20054a546082000214ff47002002384b007a40094002501954ff40075029500250395014ca047fee700bffd3be141')
    check('stage-2 sink ABI instruction prefix', stage.startswith(expected_prefix))
    check('stage-2 source block is fully contained', len(stage) >= 0x34 + 0x200)
    check('stage-2 proof marker embedded', stage[0x34:].startswith(b'LK-PWNED-EXEC-PROOF\n'))
    check('stage-2 target descriptor embedded', b'TARGET=EMMC_USER OFFSET=0x00F00000 LEN=0x200\n' in stage)
    check('manifest source and hashes match files', manifest['source']==str(SRC) and manifest['source_sha256']==sha(src) and manifest['stock']['sha256']==sha(stock) and manifest['synthetic']['sha256']==sha(synth) and manifest['stage2']['sha256']==sha(poc) and manifest['stage2']['embedded_stage2_sha256']==sha(stage))
    check('manifest warns against padding', 'never pad' in manifest['safety'].lower())

    print(f"\nAD-HOC VERIFICATION: {'ALL PASS' if not fails else 'FAIL: '+', '.join(fails)} ({len(fails)} failures)")
    return 1 if fails else 0

if __name__ == '__main__':
    sys.exit(main())
