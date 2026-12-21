#!/usr/bin/env python3
"""Device-shaped end-to-end chain for LIDAR (honest layout, no teleport).

**STATUS (Addendum 4, 2026-12-12): HISTORICAL COUNTERFACTUAL EXPERIMENT.**
The abort-unwind transfer modeled by phase 2 of this script is DISPROVEN —
LK's data-abort handler (vector stubs → dispatcher 0x41e19474 → halt routine
0x41e1e7ec → 0x41e1003c `b .`) prints a register dump, disables IRQs and
halts; it never returns through the stack. This harness's phase-2
"unwind → stage-2" is a counterfactual: the harness supplies the PC value
between two separate emulator runs. On device the expected outcome of the
paint→abort is a frozen LK, NOT stage-2 execution. Phase 1 (the paint
primitive itself) remains valid EMULATOR_OBSERVED evidence.

Models the on-device arrangement inferred from the binary + October POC:
  0x41E00000  LK code (+ heap STRUCT in .bss at 0x41E3C7A0)
  0x44000000  malloc pool (my emu placement; device pool inferred 0x41E4xxxx+,
              see report — pool must sit BELOW the stack for this chain)
  0x44010000  fastboot-thread stack (LK allocates thread stacks from the pool;
              the parser's saved LR therefore sits ABOVE the FILL chunk)
  0x44FFF000  fastboot download buffer (config struct @0x41E30038: 0x44FFF000)

Chain (as originally modeled, phase 2 now retracted): sparse FILL underalloc
-> ascending paint (C = 0x44FFF061) climbs out of the 12-byte chunk, through
the pool, INTO the thread stack, overwriting saved return addresses. The
paint then aborts at the stack-region edge. [RETRACTED: "the error path's
pop {pc} then transfers to C = stage-2 ... which is the physical proof of
execution" — the abort path halts instead; see Addendum 4.]

No device, USB, or storage I/O here: the sink is stubbed and RECORDS the
(arg0, src, len) it was called with.
"""
import struct, json, sys
from pathlib import Path
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB
from unicorn.unicorn_const import UC_HOOK_CODE, UC_HOOK_MEM_INVALID
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R11,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
    UC_ARM_REG_CPSR)

BASE = 0x41E00000
CODE_LEN = 0x34000
BSS = 0x41E34000
BSS_LEN = 0x40000
POOL = 0x44000000
POOL_LEN = 0x3000          # paint crosses this, then the gap, then the stack
STACK = 0x44010000         # thread stack ABOVE the pool (device-shaped)
STACK_LEN = 0x8000
DEV_BUF = 0x44FFF000       # download buffer (config @0x41E30038)
SENTINEL = 0x46000000
C = 0x44FFF061             # paint value = stage-2 entry (Thumb, img+0x60)

sys.path.insert(0, '<cache>/scratch/lk8167-audit')
import target1_multi_lk_emu as M

def build_image():
    img = M.sparse_header(0xFFFFFFC1, 0, 1) + M.fill_chunk(0xFFFFFFC1, C)
    img = img.ljust(0x60, b'\x00') + M.STAGE2_DEV
    return img

def run():
    blob, size, sha, c = M.build_suite('lidar')
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    tr = dict(steps=0, paint_first_oob=None, paint_last=None, stage2=False,
              sink_calls=[], stack_smash=None, pc_after=None, fault=None,
              flag_on_stack=None)

    uc.mem_map(BASE, CODE_LEN); uc.mem_write(BASE, blob)
    uc.mem_map(BSS, BSS_LEN)
    # device-realistic: LK thread stacks are carved from the same pool region,
    # so pool -> stack is one contiguous RAM block (paint crosses with no gap);
    # RAM continues above the stack (DRAM top ~0x45000000 on this class), so the
    # paint aborts at the DRAM edge like on device, not at my stack edge
    uc.mem_map(POOL, 0x46000000 - POOL)   # DRAM incl. download buf
    uc.mem_map(0x43100000, 0x1000)                 # cmd-arg string page
    uc.mem_map(SENTINEL, 0x1000)
    img = build_image()
    uc.mem_write(DEV_BUF, img)
    uc.mem_write(0x43100000, b'userdata\x00')
    uc.mem_write(SENTINEL, b'\x70\x47\x00\xbf')
    # heap model: arena = POOL; free-list sentinel = THEHEAP+8
    uc.mem_write(c['CRIT'], struct.pack('<I', 1))
    uc.mem_write(c['THEHEAP'], struct.pack('<IIII', M.HEAP_BASE, 0x2000,
                                           M.HEAP_BASE, M.HEAP_BASE))
    uc.mem_write(M.HEAP_BASE, struct.pack('<III', c['THEHEAP'] + 8,
                                          c['THEHEAP'] + 8, 0x2000))
    # sink stub: records (r0,r1,r2:r3) and returns success
    uc.mem_write(c['SINK'], b'\x70\x47')
    # partition helpers etc: stub like the suite does (bx lr at each entry) so
    # their bodies never walk the (unmodelled) partition-list globals
    for h in (c['DPRINT'], c['IDX'], c['OFF'], c['REG'], c['SIZE']):
        uc.mem_write(h, b'\x70\x47')

    def sink_rec(uc, addr, size, ud):
        r0 = uc.reg_read(UC_ARM_REG_R0); r1 = uc.reg_read(UC_ARM_REG_R1)
        r2 = uc.reg_read(UC_ARM_REG_R2); r3 = uc.reg_read(UC_ARM_REG_R3)
        tr['sink_calls'].append(dict(r0=hex(r0), src=hex(r1),
                                     length=r2 | (r3 << 32)))
        if r1 == 0x44FFF0C0:
            data = bytes(uc.mem_read(r1, 20))
            tr['flag_write'] = data.decode('ascii', 'replace').strip('\x00')
        tr['stage2'] = True
        uc.reg_write(UC_ARM_REG_R0, r2); uc.reg_write(UC_ARM_REG_R1, 0)

    st = dict(watching=False, ptr=None, end=None, painted_stack=False)
    def on_write(uc, acc, addr, sz, val, ud):
        if st['watching'] and st['ptr'] is not None:
            if not (st['ptr'] <= addr < st['end']) and tr['paint_first_oob'] is None:
                tr['paint_first_oob'] = dict(addr=hex(addr), val=hex(val))
            if addr >= STACK and addr < STACK + STACK_LEN:
                if not st['painted_stack']:
                    st['painted_stack'] = True
                    tr['stack_smash'] = dict(addr=hex(addr), val=hex(val))
                if val == C:   # paint value landing on the stack = saved-LR smash
                    tr.setdefault('C_on_stack', []).append(hex(addr))
        # capture the last paint address
        tr['paint_last'] = hex(addr)
        if addr == 0x44FFF060:                    # stage-2 flag store? (not used)
            tr['flag_on_stack'] = hex(val)
    from unicorn.unicorn_const import UC_HOOK_MEM_WRITE
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)

    def on_code(uc, addr, sz, ud):
        tr['steps'] += 1
        if addr == c['DPRINT']:
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr == c['IDX']:
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr == c['OFF']:
            uc.reg_write(UC_ARM_REG_R0, 0x1000); uc.reg_write(UC_ARM_REG_R1, 0)
        elif addr == c['REG']:
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr == c['SIZE']:
            uc.reg_write(UC_ARM_REG_R0, 0x100000)
        elif addr == c['SINK']:
            sink_rec(uc, addr, sz, ud)
        elif addr == c['RET'] and not st['watching']:
            ptr = uc.reg_read(UC_ARM_REG_R0)
            if ptr:
                chunk = struct.unpack('<I', bytes(uc.mem_read(ptr - 8, 4)))[0]
                clen = struct.unpack('<I', bytes(uc.mem_read(chunk + 8, 4)))[0]
                st['ptr'], st['end'] = ptr, chunk + clen
                st['watching'] = True
                tr['alloc'] = dict(ret=hex(ptr), chunk_len=hex(clen))
        elif addr == 0x44FFF000:
            tr['stage2'] = True
        elif addr == SENTINEL:
            uc.emu_stop()
    uc.hook_add(UC_HOOK_CODE, on_code)

    def on_inv(uc, acc, addr, sz, val, ud):
        tr['fault'] = dict(kind='MEM_INVALID', addr=hex(addr),
                           pc=hex(uc.reg_read(UC_ARM_REG_PC)))
        # On device this fault is a data abort; LK's handler HALTS (Addendum 4:
        # regs dump -> IRQs off -> dead loop, never returns). The unwind-lookup
        # below is a HISTORICAL COUNTERFACTUAL (what would happen IF the
        # handler unwound) — retracted as a device-behavior claim.
        # Model: find the topmost stack word == C and
        # report where the unwind would land.
        hits = [a for a in range(STACK, STACK + STACK_LEN, 4)
                if struct.unpack('<I', bytes(uc.mem_read(a, 4)))[0] == C]
        tr['unwind_cand'] = [hex(a) for a in hits[-4:]]
        tr['pc_after'] = hex(C) if hits else None
        # phase 2 (abort-unwind) runs in main() after this returns
        uc.emu_stop(); return True
    uc.hook_add(UC_HOOK_MEM_INVALID, on_inv)

    # parser called with the download buffer as image (device-true)
    uc.reg_write(UC_ARM_REG_SP, STACK + STACK_LEN - 0x400)
    uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
    uc.reg_write(UC_ARM_REG_R0, 0x43100000)
    uc.reg_write(UC_ARM_REG_R1, DEV_BUF)
    uc.reg_write(UC_ARM_REG_R2, len(img))
    try:
        uc.emu_start(c['ENTRY'] | 1, SENTINEL | 1, count=60_000_000)
    except UcError as e:
        tr['fault'] = tr['fault'] or dict(kind='UC_ERROR', error=str(e))
    return tr

def phase2_unwind():
    """COUNTERFACTUAL (Addendum 4): models what WOULD happen if LK's data-abort
    handler restored PC from the smashed stack word (the paint value C).
    Addendum 4 disproved that mechanism — the real handler halts. This phase
    is retained only to document the historical hypothesis; it does not
    evidence device behavior. Fresh Uc with identical map contents; PC starts
    at C (Thumb) with the parser's stack pointer. The stage-2 code then calls the
    eMMC-write sink stub with the flag block."""
    blob, size, sha, c = M.build_suite('lidar')
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    tr = dict(stage2=False, sink_calls=[], flag_write=None, pc_end=None)
    uc.mem_map(BASE, CODE_LEN); uc.mem_write(BASE, blob)
    uc.mem_map(BSS, BSS_LEN)
    uc.mem_map(POOL, 0x46000000 - POOL)   # DRAM pool+stack+download
    uc.mem_map(0x43100000, 0x1000)
    uc.mem_map(SENTINEL, 0x1000)
    img = build_image()
    uc.mem_write(DEV_BUF, img)
    uc.mem_write(0x43100000, b'userdata\x00')
    uc.mem_write(SENTINEL, b'\x70\x47\x00\xbf')
    uc.mem_write(c['CRIT'], struct.pack('<I', 1))
    uc.mem_write(c['THEHEAP'], struct.pack('<IIII', M.HEAP_BASE, 0x2000,
                                           M.HEAP_BASE, M.HEAP_BASE))
    uc.mem_write(M.HEAP_BASE, struct.pack('<III', c['THEHEAP'] + 8,
                                          c['THEHEAP'] + 8, 0x2000))
    for h in (c['DPRINT'], c['IDX'], c['OFF'], c['REG'], c['SIZE']):
        uc.mem_write(h, b'\x70\x47')
    uc.mem_write(c['SINK'], b'\x70\x47')
    # paint residue: pool+stack painted with C (phase-1 result)
    for a in range(POOL, STACK + STACK_LEN, 4):
        uc.mem_write(a, struct.pack('<I', C))
    # thread stack pointer as the abort left it (inside the stack region)
    uc.reg_write(UC_ARM_REG_SP, STACK + STACK_LEN - 0x400)
    uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)

    def on_code(uc, addr, sz, ud):
        if addr == c['SINK']:
            r0 = uc.reg_read(UC_ARM_REG_R0); r1 = uc.reg_read(UC_ARM_REG_R1)
            r2 = uc.reg_read(UC_ARM_REG_R2); r3 = uc.reg_read(UC_ARM_REG_R3)
            tr['sink_calls'].append(dict(part_off=r0, src=hex(r1),
                                         length=r2 | (r3 << 32)))
            data = bytes(uc.mem_read(r1, 20))
            tr['flag_write'] = data.decode('ascii', 'replace').strip('\x00')
            tr['stage2'] = True
            uc.reg_write(UC_ARM_REG_R0, r2); uc.reg_write(UC_ARM_REG_R1, 0)
    uc.hook_add(UC_HOOK_CODE, on_code)
    try:
        uc.emu_start(C | 1, SENTINEL | 1, count=100000)
    except UcError as e:
        tr['phase2_err'] = f'{e} at pc={hex(uc.reg_read(UC_ARM_REG_PC))}'
    tr['pc_end'] = hex(uc.reg_read(UC_ARM_REG_PC))
    return tr

if __name__ == '__main__':
    tr = run()
    tr['phase2'] = phase2_unwind()
    print(json.dumps(tr, indent=2))
    Path('<cache>/scratch/lk8167-audit/device_chain_result.json')\
        .write_text(json.dumps(tr, indent=2) + '\n')
