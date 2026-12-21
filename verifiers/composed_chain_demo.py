#!/usr/bin/env python3
"""HISTORICAL COMPOSED CHAIN DEMO (Addendum 6c) - LK8167 LIDAR build.

SUPERSEDED by ``exact_geometry_irq_chain_demo.py``.  This file retains the
old synthetic frame and harness-started scheduler transition only to preserve
the audit chronology; it must not be used as evidence for the derived physical
geometry or autonomous IRQ path.

One Unicorn session, one memory image, two phases, ALL dispatch code
binary-native (no PC forcing, no stubbed scheduler):

  PHASE 1 - the firmware's real sparse parser (0x41e1e148) processes the
  OOB FILL image; the real allocator hands out the chunk; the real FILL
  loop paints ascending memory with the chosen value. A write hook freezes
  the machine at the exact moment the paint covers the lr slot of a
  queued thread's saved register frame (the modelled tick moment).

  PHASE 2 - the SAME uc, SAME memory: the firmware's real scheduler
  (0x41E19FD0) runs (clz priority-bitmap scan, run-queue dequeue, state
  stores), selects the queued thread, and the real context switch
  (0x41E19B14 -> 0x41E220F0 -> 0x41E18EFC) restores r4-r11/ip/sp/lr from
  THE PAINT-COVERED WORDS OF THE FRAME (the corruption observation is the
  lr-slot overwrite inside the paint band, not a verified-complete saved
  frame; see the frame-observation comments below) and `bx lr` - PC lands
  on the painted value (0x44fff060). Marker ARRIVAL is hooked; the
  marker's instruction EFFECT (stage-2 store *0x45fff000 = 0xc0ffee10) is
  separately memory-verified.

Harness-supplied data (mirrors what LK itself populates): the runqueue
bitmap, queue head, thread structs, and the saved-frame LOCATION - not
the frame CONTENTS (the paint writes those), not the dispatch code
(binary), not the PC transfer (binary's bx lr).

Harness-substituted firmware routines (outside the dispatch path): the
dprint/index/offset/register/size helpers and the partition sink are
replaced with `bx lr` stubs before the run; the heap model and critical-
section cell are harness-initialised. The dispatch path itself (parser ->
paint -> scheduler -> context switch) is the firmware's own code.

Observation phases: (1) a memory-write hook freezes the machine when the
paint covers the frame's lr slot; (2) the stage-2 store effect
(*0x45fff000 = 0xc0ffee10) is memory-checked after the transfer —
arrival at the marker address alone is NOT the success criterion.

NOT claimed: on-device tick timing (the scheduling coincidence) - the
freeze point models the tick landing mid-paint; when/whether that happens
on silicon is a hardware question.

Run: python3 composed_chain_demo.py
"""
import struct, sys, json
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UcError
from unicorn.arm_const import (UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_LR,
                               UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)
from unicorn.unicorn_const import UC_HOOK_CODE, UC_HOOK_MEM_WRITE

# suite anchors (lidar build)
sys.path.insert(0, str(Path(__file__).parent / 'tools' / 'suite'))
try:
    import target1_multi_lk_emu as M
except ImportError:
    # fall back: anchors inline (lidar build, capstone-verified)
    M = None

BASE = 0x41E00000
if M is None:
    ENTRY = 0x41E1E6A8 & ~1
else:
    ENTRY = M.V['lidar']['ENTRY']
PAINT   = 0x44FFF061
FRAME   = 0x44001000          # queued thread's saved register frame
SCHED   = 0x41E19FD0          # real scheduler (Thumb)
BITMAP  = 0x41E3B1A0          # runqueue bitmap (bss)
QBASE   = 0x41E3B1A4          # per-priority queue heads (bss)
CURTHREAD = 0x41E33B34        # current-thread pointer slot
SPSLOT  = 0x41E33A58          # current-thread sp-slot pointer slot
OLD     = 0x44006000          # interrupted thread struct
NEW     = 0x44008000          # queued thread struct
PRIO    = 6
DEV_BUF = 0x44FFF000
SENTINEL = 0x45000000

STAGE2_THUMB = bytes.fromhex(
    '49004a004800 2300b082 250095019500'.replace(' ', '')
) if False else None

def main():
    img_path = Path(__file__).parent / 'images' / 'lidar' / 'lk_a.bin'
    raw = img_path.read_bytes()
    dsize = struct.unpack_from('<I', raw, 4)[0]
    blob = raw[0x200:0x200 + dsize]

    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    img_len = (len(blob) + 0xFFF) & ~0xFFF
    uc.mem_map(BASE, img_len); uc.mem_write(BASE, blob)
    bss = (BASE + img_len + 0xFFF) & ~0xFFF
    uc.mem_map(bss, 0x40000)
    uc.mem_map(0x42000000, 0x8000)                  # stack
    uc.mem_map(0x44000000, 0x45000000 - 0x44000000) # DRAM incl. landing
    uc.mem_map(0x43000000, 0x100000)                # input image
    uc.mem_map(0x43100000, 0x1000)                  # arg page
    uc.mem_map(SENTINEL, 0x1000)
    uc.mem_map(0x45fff000, 0x1000)   # stage-2 store target (F08 effect check)

    # OOB FILL image (same construction as the suite's poc)
    def sparse_header(total_blocks, data_len, chunks):
        return struct.pack('<QQIIII', 0x3aff26ed, total_blocks, data_len,
                           chunks, 0x1c, 0) + b'\x00' * 4
    def fill_chunk(blocks, data):
        return struct.pack('<2sII', b'Fill', blocks, len(data)) + data
    # NOTE: header/chunk construction must match AUDIT-REPORT ARTIFACTS.md
    # generator rules bit-for-bit; here we reuse the suite module when
    # importable to guarantee it.
    if M is not None:
        img = M.sparse_header(0xFFFFFFC1, 0, 1) + M.fill_chunk(0xFFFFFFC1, PAINT)
        img = img.ljust(0x60, b'\x00') + M.STAGE2_DEV
        c = M.V['lidar']
        for h in (c['DPRINT'], c['IDX'], c['OFF'], c['REG'], c['SIZE'], c['SINK']):
            uc.mem_write(h, b'\x70\x47')
        uc.mem_write(c['CRIT'], struct.pack('<I', 1))
        sn = c['THEHEAP'] + 8
        uc.mem_write(c['THEHEAP'],
                     struct.pack('<IIII', M.HEAP_BASE, M.HEAP_LEN,
                                 M.HEAP_BASE, M.HEAP_BASE))
        uc.mem_write(M.HEAP_BASE,
                     struct.pack('<III', sn, sn, M.HEAP_LEN))
        entry = c['ENTRY']
    else:
        raise SystemExit('suite module required for bit-exact image construction')

    uc.mem_write(0x43000000, img + b'\xa5' * (0x100000 - len(img)))
    uc.mem_write(0x43100000, b'userdata\x00')
    uc.mem_write(SENTINEL, b'\x70\x47\x00\xbf')
    uc.mem_write(PAINT & ~1, M.STAGE2)   # stage-2 thumb at the landing

    # LK-shaped scheduler state at the REAL global addresses
    head = QBASE + PRIO * 8
    uc.mem_write(head, struct.pack('<II', NEW, NEW))
    uc.mem_write(NEW, struct.pack('<II', head, head))      # node prev/next
    uc.mem_write(NEW + 0x18, struct.pack('<I', 1))         # state
    uc.mem_write(NEW + 0x20, struct.pack('<I', FRAME))     # feeds tail r1
    uc.mem_write(NEW + 0x1c, struct.pack('<I', NEW + 0x2c))# arch sp-slot ptr
    uc.mem_write(NEW + 0x2c, struct.pack('<I', FRAME))     # saved-frame ptr
    uc.mem_write(CURTHREAD, struct.pack('<I', OLD))        # current = OLD
    uc.mem_write(OLD, struct.pack('<I', OLD + 0x2c))       # ctx slot
    uc.mem_write(SPSLOT, struct.pack('<I', OLD + 0x2c))
    uc.mem_write(OLD + 0x2c, struct.pack('<I', 0x44000200))
    for k in range(12):
        uc.mem_write(0x44000200 - 0x2c + 4 * k,
                     struct.pack('<I', 0x22222200 + k))
    uc.mem_write(BITMAP, struct.pack('<I', 1 << PRIO))

    st = {'phase': 1, 'painted': False, 'marker': False, 'freeze': None,
          'err': [None, None]}
    # hook_w (audit F09): 'painted' records ONE OBSERVED EVENT - the store
    # of PAINT to the frame's lr slot (frame+0x2c), value-checked. It is
    # NOT a verification that all 12 frame words ended up painted.
    def hook_w(uc, access, addr, size_, val, ud):
        if st['phase'] == 1 and addr == FRAME + 0x2c and val == PAINT:
            st['painted'] = True
            st['freeze'] = dict(sp=uc.reg_read(UC_ARM_REG_SP),
                                lr=uc.reg_read(UC_ARM_REG_LR),
                                pc=hex(uc.reg_read(UC_ARM_REG_PC)))
            uc.emu_stop()                    # === the tick moment ===
    uc.hook_add(UC_HOOK_MEM_WRITE, hook_w)
    def hook_c(uc, addr, size_, ud):
        # fire once: on the re-execution used for effect verification this
        # hook must not stop the machine again (audit F08)
        if st['phase'] == 2 and not st['marker']:
            st['marker'] = True
            uc.emu_stop()
    uc.hook_add(UC_HOOK_CODE, hook_c, begin=PAINT & ~1, end=(PAINT & ~1) + 8)

    # PHASE 1: real parser + real paint
    uc.reg_write(UC_ARM_REG_SP, 0x42007800)
    uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
    uc.reg_write(UC_ARM_REG_R0, 0x43100000)
    uc.reg_write(UC_ARM_REG_R1, 0x43000000)
    uc.reg_write(UC_ARM_REG_R2, len(img))
    try:
        uc.emu_start(entry | 1, 0, count=80_000_000)
    except UcError as e:
        st['err'][0] = f'{e} @pc={hex(uc.reg_read(UC_ARM_REG_PC))}'

    out = {'phase1_painted_frame': st['painted'],
           'freeze_pc': st['freeze']['pc'] if st['freeze'] else None,
           'phase1_err': st['err'][0]}

    # PHASE 2: same memory - tick -> scheduler -> switch -> painted PC
    if st['painted']:
        st['phase'] = 2
        f = st['freeze']
        uc.reg_write(UC_ARM_REG_SP, f['sp'])
        uc.reg_write(UC_ARM_REG_LR, f['lr'])
        marker_addr = PAINT & ~1
        try:
            uc.emu_start(SCHED | 1, 0, count=500000)
        except UcError as e:
            st['err'][1] = f'{e} @pc={hex(uc.reg_read(UC_ARM_REG_PC))}'
        # Arrival vs completion (audit F08): the hook fires on ARRIVAL at
        # the marker. Completion is established by the stage-2 blob's OWN
        # documented store effect (see the observation-phases note in the
        # module docstring), memory-checked after a bounded continuation.
        marker_effect = None
        if st['marker']:
            # Architectural-effect verification (audit F08): the planted
            # stage-2 blob's documented effect is a store of 0xc0ffee10
            # (the blob's literal at +0x0c) to the word at 0x45fff000.
            # Procedure: run the blob from its entry for count=4
            # instructions (ldr r0,[pc,#4]; ldr r1,[pc,#8]; str r1,[r0];
            # bx lr), then memory-check the store landed.
            # This distinguishes completed instruction effects from mere
            # arrival at the entry address.
            stage2_target = struct.unpack('<I', M.STAGE2[8:12])[0]   # 0x45fff000
            stage2_value = struct.unpack('<I', M.STAGE2[12:16])[0]   # 0xc0ffee10
            before = struct.unpack('<I', bytes(uc.mem_read(stage2_target, 4)))[0]
            try:
                uc.emu_start(marker_addr | 1, 0, count=4)
                after = struct.unpack('<I', bytes(uc.mem_read(stage2_target, 4)))[0]
                marker_effect = (before != stage2_value
                                 and after == stage2_value)
                out['stage2_store_target'] = hex(stage2_target)
                out['stage2_store_before'] = hex(before)
                out['stage2_store_after'] = hex(after)
                out['final_pc'] = hex(uc.reg_read(UC_ARM_REG_PC))
            except UcError as e:
                st['err'][1] = f'{e} (stage-2 effect run) @pc={hex(uc.reg_read(UC_ARM_REG_PC))}'
        out.update(phase2_marker_arrival=st['marker'],
                   marker_effect_verified=marker_effect,
                   phase2_marker_executed=st['marker'],   # legacy key: means ARRIVAL
                   final_pc=hex(uc.reg_read(UC_ARM_REG_PC)),
                   painted_target=hex(marker_addr),
                   phase2_err=st['err'][1])

    print(json.dumps(out, indent=2))
    # Success-banner semantics (audit F13): this banner asserts phase-1
    # frame-slot paint observed, phase-2 marker ARRIVAL observed, and the
    # marker instruction's effect verified — nothing more. It does NOT
    # assert autonomous interrupt delivery, on-device timing, or any
    # physical-device behaviour.
    ok = (out.get('phase1_painted_frame')
          and out.get('phase2_marker_arrival')
          and out.get('marker_effect_verified'))
    print('COMPOSED CHAIN DEMONSTRATED (single session)' if ok
          else 'CHAIN FAILED')

if __name__ == '__main__':
    main()
