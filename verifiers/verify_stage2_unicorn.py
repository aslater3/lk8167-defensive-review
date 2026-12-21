#!/usr/bin/env python3
"""Execute corrected stage-2 to its write-sink boundary in Unicorn."""
import json, struct
from pathlib import Path
from unicorn import UC_ARCH_ARM, UC_MODE_THUMB
from unicorn.unicorn import Uc, UcError
from unicorn.unicorn_const import UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_R0,
    UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4)

BASE=0x44FFF000
ENTRY=0x44FFF061
SINK=0x41E13BFC
STACK=0x45020000
stage=Path('./generated/stage2-corrected.bin').read_bytes()
uc=Uc(UC_ARCH_ARM, UC_MODE_THUMB)
uc.mem_map(0x41E00000,0x40000)
uc.mem_map(BASE,0x20000)
uc.mem_map(STACK,0x10000)
uc.mem_write(BASE+0x60,stage)
uc.reg_write(UC_ARM_REG_SP,STACK+0x8000)
state={}

def hook(uc,address,size,_):
    if address==SINK:
        sp=uc.reg_read(UC_ARM_REG_SP)
        stack=bytes(uc.mem_read(sp,16))
        state.update({
            'pc':address,'r0':uc.reg_read(UC_ARM_REG_R0),'r1':uc.reg_read(UC_ARM_REG_R1),
            'r2':uc.reg_read(UC_ARM_REG_R2),'r3':uc.reg_read(UC_ARM_REG_R3),
            'arg5_src':struct.unpack_from('<I',stack,0)[0],
            'arg6_unused':struct.unpack_from('<I',stack,4)[0],
            'arg7_len_lo':struct.unpack_from('<I',stack,8)[0],
            'arg7_len_hi':struct.unpack_from('<I',stack,12)[0],
        })
        src=state['arg5_src']
        state['marker']=bytes(uc.mem_read(src,21)).decode('ascii')
        uc.emu_stop()

uc.hook_add(UC_HOOK_CODE,hook)
err=None
try:
    uc.emu_start(ENTRY,0,count=100)
except UcError as e:
    err=str(e)
state['error']=err
expected={'pc':SINK,'r0':8,'r1':0,'r2':0x00F00000,'r3':0,
          'arg5_src':0x44FFF094,'arg6_unused':0,'arg7_len_lo':0x200,'arg7_len_hi':0}
expected['sink_literal_thumb'] = 0x41e13bfd
state['sink_literal_thumb'] = int.from_bytes(stage[0x30:0x34], 'little')
expected['sp_at_sink'] = 0x45001ff0
state['sp_at_sink'] = uc.reg_read(UC_ARM_REG_SP)
state['expected']=expected
state['pass']=all(state.get(k)==v for k,v in expected.items()) and state.get('marker','').startswith('LK-PWNED-EXEC-PROOF')
print(json.dumps(state,indent=2))
raise SystemExit(0 if state['pass'] else 1)
