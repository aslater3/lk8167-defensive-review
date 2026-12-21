#!/usr/bin/env python3
"""Emulate the exact LIDAR Stage-2 reset gadget with hostile registers/SP."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_MODE_THUMB
from unicorn.unicorn import Uc, UcError
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)
from unicorn.unicorn_const import UC_HOOK_MEM_WRITE

LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
BASE = 0x41E00000
ENTRY = 0x41E11DEB
WDT_BASE = 0x10007000
WDT_SWRST = WDT_BASE + 0x14
WDT_MAGIC = 0x1209
PAINT = ENTRY


def main() -> None:
    image = LK.read_bytes()
    assert hashlib.sha256(image).hexdigest() == LK_SHA256

    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(BASE, 0x40000)
    uc.mem_write(BASE, image)
    uc.mem_map(WDT_BASE, 0x1000)

    # Model the scheduler hypothesis pessimistically: every restored register,
    # including SP and LR, contains the uniform FILL word.  SP is intentionally
    # not backed by mapped stack memory, so any stack use faults the emulation.
    regs = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
            UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
            UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
            UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR]
    for reg in regs:
        uc.reg_write(reg, PAINT)

    writes: list[dict[str, int]] = []
    def write_hook(_uc, _access, address, size, value, _user):
        writes.append({'address': address, 'size': size, 'value': value})
        if address == WDT_SWRST and size == 4 and value == WDT_MAGIC:
            _uc.emu_stop()

    uc.hook_add(UC_HOOK_MEM_WRITE, write_hook)
    error = None
    try:
        uc.emu_start(ENTRY, 0, count=16)
    except UcError as exc:
        error = str(exc)

    result = {
        'entry': hex(ENTRY),
        'hostile_sp': hex(PAINT),
        'writes': [{**w, 'address': hex(w['address']), 'value': hex(w['value'])} for w in writes],
        'final_pc': hex(uc.reg_read(UC_ARM_REG_PC)),
        'error': error,
    }
    print(json.dumps(result, indent=2))
    assert error is None
    assert writes == [{'address': WDT_SWRST, 'size': 4, 'value': WDT_MAGIC}]
    print('RESET GADGET VERIFIED: stackless write of 0x1209 to MTK_WDT_SWRST')


if __name__ == '__main__':
    main()
