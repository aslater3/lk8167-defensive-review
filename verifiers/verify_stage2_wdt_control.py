#!/usr/bin/env python3
"""Emulate the exact LIDAR watchdog-disable control under uniform FILL state."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_MODE_THUMB
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
    UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
    UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12, UC_ARM_REG_SP,
)
from unicorn.unicorn import Uc, UcError
from unicorn.unicorn_const import UC_HOOK_MEM_WRITE

LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
BASE = 0x41E00000
ENTRY = 0x41E11CFD
WDT_MODE = 0x10007000
WDT_SWRST = WDT_MODE + 0x14
PAINT = ENTRY


def main() -> None:
    image = LK.read_bytes()
    assert hashlib.sha256(image).hexdigest() == LK_SHA256
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(BASE, 0x40000)
    uc.mem_write(BASE, image)
    uc.mem_map(WDT_MODE, 0x1000)
    uc.mem_write(WDT_MODE, (0x00000001).to_bytes(4, 'little'))

    regs = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
            UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
            UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
            UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR]
    for reg in regs:
        uc.reg_write(reg, PAINT)

    writes: list[dict[str, int]] = []
    def write_hook(_uc, _access, address, size, value, _user):
        writes.append({'address': address, 'size': size, 'value': value})
        if len(writes) >= 3:
            _uc.emu_stop()
    uc.hook_add(UC_HOOK_MEM_WRITE, write_hook)

    error = None
    try:
        uc.emu_start(ENTRY, 0, count=64)
    except UcError as exc:
        error = str(exc)

    result = {
        'entry': hex(ENTRY),
        'hostile_sp': hex(PAINT),
        'hostile_lr': hex(PAINT),
        'writes': [{**w, 'address': hex(w['address']), 'value': hex(w['value'])} for w in writes],
        'final_pc': hex(uc.reg_read(UC_ARM_REG_PC)),
        'error': error,
    }
    print(json.dumps(result, indent=2))
    assert error is None
    assert len(writes) == 3
    assert all(w['address'] == WDT_MODE and w['size'] == 4 for w in writes)
    assert all((w['value'] & 1) == 0 and (w['value'] & 0x22000000) == 0x22000000 for w in writes)
    assert not any(w['address'] == WDT_SWRST for w in writes)
    print('WDT CONTROL VERIFIED: stackless LR-self-loop repeatedly disables watchdog; no SWRST write')


if __name__ == '__main__':
    main()
