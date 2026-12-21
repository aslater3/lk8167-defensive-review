#!/usr/bin/env python3
"""Host-only Unicorn model of the RCP-36 outer-epilogue consumption path.

Phase 1 (Thumb): execute the shipped outer dispatcher epilogue
  0x41e1e670: add sp, #0x14
  0x41e1e672: pop.w {r4-r11, pc}
with SP = outer_sp (0x41e67178) and the RCP-36 split write assumed to have
placed the free-list sentinel 0x41e3c7a8 in the outer_saved_pc slot
0x41e671ac. Verifies which stack word the pop consumes as PC.

Phase 2 (ARM): the loaded value is even, so architected Thumb->ARM
interworking applies (LDM/POP with PC in Thumb state selects the instruction
set from bit0 of the loaded value); execute from the sentinel and trace the
instruction walk until the mapping end or budget.

Stack/heap contents beyond the pinned epilogue bytes and the LK hash are
RCP-36 model ASSUMPTIONS [I], not a live free() extraction. CPSR flags are
the modeled loop-exit state (N=0 Z=1 C=1 V=0) [I]. Host-only; no device
operation; no claim of physical execution or attacker-selected target."""
import hashlib
import struct
from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE,
                     UC_HOOK_MEM_INVALID, UcError)
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_CPSR, UC_ARM_REG_PC
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB

LK_PATH = "../rea-analysis/lidar2022-lk-payload.bin"
BASE = 0x41E00000
MAP_SIZE = 0x80000
MAP_END = BASE + MAP_SIZE
FORGED_START = 0x41E51560
FORGED_SIZE = 0x4845415C
FREE_SENTINEL = 0x41E3C7A8
OUTER_SAVED_PC = 0x41E671AC
OUTER_EPILOGUE = 0x41E1E670
OUTER_SP_BODY = 0x41E67178
SPLIT_SIZE_WORD = 0x4843E510
BUDGET = 150000

blob = open(LK_PATH, "rb").read()
assert hashlib.sha256(blob).hexdigest() == "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
assert blob[OUTER_EPILOGUE - BASE:OUTER_EPILOGUE - BASE + 6].hex() == "05b0bde8f08f"

mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
mu.mem_map(BASE, MAP_SIZE)
mu.mem_write(BASE, blob)
mu.mem_write(OUTER_SAVED_PC, struct.pack("<I", FREE_SENTINEL))      # split_next [I survival]
mu.mem_write(OUTER_SAVED_PC + 4, struct.pack("<I", FREE_SENTINEL))  # split_prev
mu.mem_write(OUTER_SAVED_PC + 8, struct.pack("<I", SPLIT_SIZE_WORD))# split_size
mu.mem_write(FREE_SENTINEL, struct.pack("<II", FORGED_START, FORGED_START))  # post-coalesce [I]
mu.mem_write(FORGED_START, struct.pack("<III", FREE_SENTINEL, FREE_SENTINEL, FORGED_SIZE))
mu.reg_write(UC_ARM_REG_SP, OUTER_SP_BODY)
mu.reg_write(UC_ARM_REG_CPSR, 0x60000033)  # N=0 Z=1 C=1 V=0 T=1 SVC [I flags]

md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
md_thm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
st = {"n": 0, "phase": 1, "sentinel_hit": False, "modes": [], "first": [],
      "odd": [], "invalid": [], "andeq": 0, "mi": 0, "maxaddr": 0, "last_mode": None}

def hook_code(uc, address, size, user_data):
    st["n"] += 1
    st["maxaddr"] = max(st["maxaddr"], address)
    cpsr = uc.reg_read(UC_ARM_REG_CPSR)
    thumb = (cpsr >> 5) & 1
    mode = "Thumb" if thumb else "ARM"
    if mode != st["last_mode"]:
        st["modes"].append((st["n"], st["phase"], hex(address), mode))
        st["last_mode"] = mode
    if address == FREE_SENTINEL:
        st["sentinel_hit"] = True
    code = bytes(uc.mem_read(address, size))
    ins = list((md_thm if thumb else md_arm).disasm(code, address))
    text = ("%s %s" % (ins[0].mnemonic, ins[0].op_str)) if ins else "UNDECODABLE " + code.hex()
    if st["n"] <= 12 or (st["phase"] == 2 and len(st["first"]) < 44):
        st["first"].append((st["n"], st["phase"], hex(address), mode, text))
    if st["phase"] == 2 and address >= FREE_SENTINEL:
        m = ins[0].mnemonic if ins else "?"
        if m == "andeq":
            st["andeq"] += 1
        elif m.endswith("mi"):
            st["mi"] += 1
        else:
            st["odd"].append((st["n"], hex(address), mode, text, hex(cpsr)))
    if st["n"] >= BUDGET:
        uc.emu_stop()

def hook_invalid(uc, access, address, size, value, user_data):
    st["invalid"].append((st["phase"], hex(address), access, size))
    return False

mu.hook_add(UC_HOOK_CODE, hook_code)
mu.hook_add(UC_HOOK_MEM_INVALID, hook_invalid)

# Phase 1: exactly the two shipped epilogue instructions
err1 = None
try:
    mu.emu_start(OUTER_EPILOGUE | 1, MAP_END, count=2)
except UcError as e:
    err1 = str(e)
pc1 = mu.reg_read(UC_ARM_REG_PC)
print("PHASE 1 (Thumb epilogue): stop=%s PC=%#x SP=%#x CPSR=%#x instrs=%d" % (
    err1 or "count reached", pc1, mu.reg_read(UC_ARM_REG_SP),
    mu.reg_read(UC_ARM_REG_CPSR), st["n"]))
print("  pop consumed PC from slot 0x41e671ac -> %#x (sentinel match: %s)" % (pc1, pc1 == FREE_SENTINEL))

# Phase 2: architected interworking to ARM state (loaded value bit0 == 0)
cpsr1 = mu.reg_read(UC_ARM_REG_CPSR)
mu.reg_write(UC_ARM_REG_CPSR, cpsr1 & ~0x20)
st["phase"] = 2
st["last_mode"] = None
err2 = None
try:
    mu.emu_start(FREE_SENTINEL, MAP_END, count=BUDGET - st["n"])
except UcError as e:
    err2 = str(e)
print()
print("PHASE 2 (ARM landing walk): stop=%s" % (err2 or "budget/until reached"))
print("  instructions total=%d  sentinel fetched=%s  max address=%#x" % (
    st["n"], st["sentinel_hit"], st["maxaddr"]))
print("  andeq no-op words=%d  MI-conditional words=%d  other words=%d" % (
    st["andeq"], st["mi"], len(st["odd"])))
print("  final PC=%#x CPSR=%#x" % (mu.reg_read(UC_ARM_REG_PC), mu.reg_read(UC_ARM_REG_CPSR)))
print("  invalid mem events: %s" % st["invalid"][:4])
print("  mode transitions: %s" % st["modes"][:6])
print()
print("--- instruction trace (first entries) ---")
for row in st["first"][:44]:
    print(row)
print()
print("--- non-andeq/non-MI words encountered at/after sentinel ---")
for row in st["odd"][:25]:
    print(row)
