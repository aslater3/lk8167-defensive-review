#!/usr/bin/env python3
"""Exact-geometry LIDAR sparse/FILL -> IRQ -> scheduler experiment.

The vulnerable parser and every instruction from the ARM IRQ entry through the
hardware-timer callback, tick body, scheduler, context switch, and stage-2 are
from the hash-pinned stock LK or generated payload.  The harness supplies only
peripheral register values, initialized kernel objects, and the interrupt event.
It never starts execution at the scheduler.

Two exact-geometry cases are deliberately separated:

* physical_geometry_positive_payload: the corrupted TCB frame pointer selects a
  deliberately unaligned register frame at the downloaded landing address.  Its
  restored IP selects an embedded stack-repairing Thumb stage-2.
* physical_geometry_negative_payload: byte-identical geometry and transfer path;
  only the final proof store is replaced by a NOP.

The scheduler's unavoidable writes to landing offsets 5..8 are absorbed by the
frame's unused r5 word.  No TCB restoration or scheduler transition is injected.
"""
from __future__ import annotations

import hashlib
import json
import struct
from collections import deque
from pathlib import Path
from typing import Any

from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_HOOK_MEM_INVALID,
    UC_HOOK_MEM_WRITE,
    UC_MODE_THUMB,
)
from unicorn.unicorn import Uc, UcError
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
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
    UC_ARM_REG_SPSR,
)

import target1_multi_lk_emu as sparse

ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
LK_PAYLOAD_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
POSITIVE = ROOT / "generated/stage2-exec-proof.bin"
NEGATIVE = ROOT / "generated/stage2-exec-negative.bin"
REPORT = ROOT / "generated/exact-geometry-self-framing-stage2-report.json"

BASE = 0x41E00000
SPARSE_BLOCK_LO = 0x41E50FE8
SPARSE_BLOCK_HI = 0x41E51034
SPARSE_RETURN = 0x41E51000
LOW_HOLE_HI = 0x41E57164
MT_BOOT_TCB = 0x41E57170
MT_BOOT_STACK_LO = 0x41E571E0
MT_BOOT_STACK_HI = 0x41E5F1E0
MT_BOOT_FRAME = MT_BOOT_STACK_HI - 0x2C
FASTBOOT_TCB = 0x41E50F84
FASTBOOT_STACK_LO = 0x41E5F1EC
FASTBOOT_STACK_HI = FASTBOOT_STACK_LO + 0x8000

ENTRY = 0x41E1E100
FILL_STORE = 0x41E1E324
PARSER_DPRINT = 0x41E1E7D8
IRQ_ENTRY = 0x41E1930C
IRQ_DISPATCH = 0x41E0FE50
HW_TICK = 0x41E0FF0C
TICK_BODY = 0x41E1A294
SCHEDULER = 0x41E19FD0
CONTEXT_SWITCH = 0x41E18EFC
LANDING = 0x44FFF060
STAGE2_OFFSET = 0x2E
STAGE2_ENTRY = LANDING + STAGE2_OFFSET

RUNQ_BITMAP = 0x41E3B1A0
RUNQ_BASE = 0x41E3B1A4
CURRENT_INDIRECT = 0x41E33A8C
QUANTUM_INDIRECT = 0x41E339B0
CURRENT_SLOT = 0x41E3C600
QUANTUM_SLOT = 0x41E3C604
TIMER_CALLBACK = 0x41E3925C
TIMER_DELTA = 0x41E39260
TIMER_ARGUMENT = 0x41E39264
TIMER_CLOCK = 0x41E39268
GICC_IAR = 0x1032000C
IRQ_STACK = 0x41E6F000

INPUT = 0x44FFF000
ARG = 0x43100000
RETURN_SENTINEL = 0x45100000
PROOF_WORD = 0x4381F000
PROOF_VALUE = LANDING | 1
SAFE_SP = 0x45002000
PRIORITY = 0x10

ANCHORS = sparse.V["lidar"]
TRACE_POINTS = {
    IRQ_ENTRY: "irq_entry",
    IRQ_DISPATCH: "irq_dispatch",
    HW_TICK: "hardware_tick",
    TICK_BODY: "tick_body",
    SCHEDULER: "scheduler",
    CONTEXT_SWITCH: "context_switch",
    STAGE2_ENTRY: "stage2_entry",
}
REGISTERS = (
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
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def word(uc: Uc, address: int) -> int:
    return struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]


def put_word(uc: Uc, address: int, value: int) -> None:
    uc.mem_write(address, struct.pack("<I", value))


def initialize_thread(uc: Uc, tcb: int, frame: int, state: int) -> None:
    uc.mem_write(tcb, bytes(0x64))
    put_word(uc, tcb, 0x74687264)  # stock thread magic
    put_word(uc, tcb + 0x14, PRIORITY)
    put_word(uc, tcb + 0x18, state)
    put_word(uc, tcb + 0x1C, 1)
    put_word(uc, tcb + 0x20, 0)
    put_word(uc, tcb + 0x2C, frame)


def initialize_machine(payload: bytes) -> tuple[Uc, dict[str, Any]]:
    image = LK.read_bytes()
    assert sha256(image) == LK_PAYLOAD_SHA256

    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(BASE, 0x80000)
    uc.mem_write(BASE, image)
    uc.mem_map(0x10008000, 0x1000)
    uc.mem_map(0x10320000, 0x1000)
    uc.mem_map(0x43000000, 0x200000)
    uc.mem_map(0x4381F000, 0x1000)
    uc.mem_map(0x44FFF000, 0x6000)
    uc.mem_map(0x45100000, 0x1000)

    # Exact remaining free extent from the derived bootstrap2-cleanup geometry.
    # The real memalign path splits its first 0x4c-byte block
    # [0x41e50fe8,0x41e51034) and returns 0x41e51000.
    sentinel = ANCHORS["THEHEAP"] + 8
    uc.mem_write(
        ANCHORS["THEHEAP"],
        struct.pack(
            "<IIII", SPARSE_BLOCK_LO, LOW_HOLE_HI - SPARSE_BLOCK_LO,
            SPARSE_BLOCK_LO, SPARSE_BLOCK_LO,
        ),
    )
    uc.mem_write(
        SPARSE_BLOCK_LO,
        struct.pack("<III", sentinel, sentinel, LOW_HOLE_HI - SPARSE_BLOCK_LO),
    )
    put_word(uc, ANCHORS["CRIT"], 1)

    # Scheduler state uses the stock two-level current-thread indirection and
    # embedded runqueue node at TCB+0x0c.
    initialize_thread(uc, FASTBOOT_TCB, FASTBOOT_STACK_HI - 0x100, 2)
    initialize_thread(uc, MT_BOOT_TCB, MT_BOOT_FRAME, 1)
    uc.mem_write(MT_BOOT_FRAME, bytes(0x2C))
    put_word(uc, MT_BOOT_FRAME + 0x20, 0x41E1A16D)  # stock initial IP/entry
    put_word(uc, CURRENT_INDIRECT, CURRENT_SLOT)
    put_word(uc, CURRENT_SLOT, FASTBOOT_TCB)
    put_word(uc, QUANTUM_INDIRECT, QUANTUM_SLOT)
    put_word(uc, QUANTUM_SLOT, 1)

    for priority in range(32):
        head = RUNQ_BASE + priority * 8
        uc.mem_write(head, struct.pack("<II", head, head))
    node = MT_BOOT_TCB + 0x0C
    head = RUNQ_BASE + PRIORITY * 8
    uc.mem_write(head, struct.pack("<II", node, node))
    uc.mem_write(node, struct.pack("<II", head, head))
    put_word(uc, RUNQ_BITMAP, 1 << PRIORITY)

    # Timer hardware model: IRQ 0xa4 and the stock timer callback registration
    # that invokes the binary-native scheduler tick body.
    put_word(uc, GICC_IAR, 0xA4)
    put_word(uc, TIMER_CALLBACK, TICK_BODY | 1)
    put_word(uc, TIMER_DELTA, 1)
    put_word(uc, TIMER_ARGUMENT, 0)
    put_word(uc, TIMER_CLOCK, 0)

    image_bytes = sparse.sparse_header(0xFFFFFFC1, 0, 1)
    image_bytes += sparse.fill_chunk(0xFFFFFFC1, LANDING | 1)
    image_bytes = image_bytes.ljust(0x60, b"\0") + payload
    uc.mem_write(INPUT, image_bytes)
    uc.mem_write(ARG, b"unlock\0")
    uc.mem_write(RETURN_SENTINEL, b"\x70\x47\x00\xbf")
    put_word(uc, PROOF_WORD, 0)

    # Parser-only external helpers.  No helper in the IRQ/tick/scheduler path
    # is replaced or intercepted.
    for address in (
        PARSER_DPRINT, ANCHORS["DPRINT"], ANCHORS["IDX"], ANCHORS["OFF"],
        ANCHORS["REG"], ANCHORS["SIZE"], ANCHORS["SINK"],
    ):
        uc.mem_write(address, b"\x70\x47")

    state: dict[str, Any] = {
        "events": [],
        "paint_reached_frame_lr": False,
        "fill_pc": None,
        "fault": None,
        "stage2_arrival": False,
        "stage2_entry_registers": None,
        "proof_store": False,
        "context_switch_registers": None,
        "parser_logs": [],
        "recent_pc": deque(maxlen=32),
    }

    def on_code(machine: Uc, address: int, _size: int, _data: object) -> None:
        recent = state["recent_pc"]
        assert isinstance(recent, deque)
        recent.append(hex(address))
        if address in TRACE_POINTS:
            events = state["events"]
            assert isinstance(events, list)
            events.append(TRACE_POINTS[address])
            if address == STAGE2_ENTRY:
                state["stage2_arrival"] = True
                state["stage2_entry_registers"] = {
                    "r4": hex(machine.reg_read(UC_ARM_REG_R4)),
                    "r5": hex(machine.reg_read(UC_ARM_REG_R5)),
                    "ip": hex(machine.reg_read(UC_ARM_REG_R12)),
                    "sp": hex(machine.reg_read(UC_ARM_REG_SP)),
                }
            elif address == CONTEXT_SWITCH:
                state["context_switch_registers"] = {
                    "old_slot": hex(machine.reg_read(UC_ARM_REG_R0)),
                    "new_frame": hex(machine.reg_read(UC_ARM_REG_R1)),
                    "sp": hex(machine.reg_read(UC_ARM_REG_SP)),
                    "lr": hex(machine.reg_read(UC_ARM_REG_LR)),
                }
        if address in (PARSER_DPRINT, ANCHORS["DPRINT"]):
            logs = state["parser_logs"]
            assert isinstance(logs, list)
            try:
                raw = bytearray()
                pointer = machine.reg_read(UC_ARM_REG_R0)
                while len(raw) < 160:
                    value = machine.mem_read(pointer + len(raw), 1)[0]
                    if value == 0:
                        break
                    raw.append(value)
                if len(logs) < 8:
                    logs.append(raw.decode("ascii", errors="replace"))
            except UcError:
                if len(logs) < 8:
                    logs.append("<unreadable format>")
            machine.reg_write(UC_ARM_REG_R0, 0)
        elif address == ANCHORS["IDX"]:
            machine.reg_write(UC_ARM_REG_R0, 0)
        elif address == ANCHORS["OFF"]:
            machine.reg_write(UC_ARM_REG_R0, 0)
            machine.reg_write(UC_ARM_REG_R1, 0)
        elif address == ANCHORS["REG"]:
            machine.reg_write(UC_ARM_REG_R0, 0)
        elif address == ANCHORS["SIZE"]:
            machine.reg_write(UC_ARM_REG_R0, 0xA00000)
        elif address == ANCHORS["SINK"]:
            machine.reg_write(UC_ARM_REG_R0, 0)

    def on_write(
        machine: Uc, _access: int, address: int, size: int, value: int, _data: object
    ) -> None:
        if (
            address == MT_BOOT_FRAME + 0x28
            and size == 4
            and value == (LANDING | 1)
            and machine.reg_read(UC_ARM_REG_PC) == FILL_STORE
        ):
            state["paint_reached_frame_lr"] = True
            state["fill_pc"] = hex(machine.reg_read(UC_ARM_REG_PC))
            machine.emu_stop()
        elif address == PROOF_WORD and size == 4 and value == PROOF_VALUE:
            state["proof_store"] = True
            machine.emu_stop()

    def on_invalid(
        machine: Uc, access: int, address: int, size: int, value: int, _data: object
    ) -> bool:
        state["fault"] = {
            "access": access,
            "address": hex(address),
            "size": size,
            "value": hex(value),
            "pc": hex(machine.reg_read(UC_ARM_REG_PC)),
        }
        machine.emu_stop()
        return False

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    uc.hook_add(UC_HOOK_MEM_INVALID, on_invalid)
    return uc, state


def inject_irq(uc: Uc) -> None:
    interrupted_pc = uc.reg_read(UC_ARM_REG_PC)
    interrupted_cpsr = uc.reg_read(UC_ARM_REG_CPSR)
    svc_sp = uc.reg_read(UC_ARM_REG_SP)

    # Record the current SVC bank, then establish the IRQ bank and exception
    # return state exactly as the vector would before entering 0x41e1930c.
    uc.reg_write(UC_ARM_REG_CPSR, (interrupted_cpsr & ~0x1F) | 0x13)
    uc.reg_write(UC_ARM_REG_SP, svc_sp)
    uc.reg_write(UC_ARM_REG_CPSR, (interrupted_cpsr & ~0x3F) | 0x92)
    uc.reg_write(UC_ARM_REG_SP, IRQ_STACK)
    uc.reg_write(UC_ARM_REG_LR, interrupted_pc + 4)
    uc.reg_write(UC_ARM_REG_SPSR, interrupted_cpsr)
    uc.reg_write(UC_ARM_REG_PC, IRQ_ENTRY)


def run_case(name: str, payload: bytes) -> dict[str, Any]:
    uc, state = initialize_machine(payload)
    tcb_before = bytes(uc.mem_read(MT_BOOT_TCB, 0x64))

    # Run the stock parser/FILL until the complete 11-word saved frame has been
    # painted.  The hook stops on its LR word at frame+0x28.
    uc.reg_write(UC_ARM_REG_CPSR, 0x33)  # SVC, Thumb, IRQ enabled
    uc.reg_write(UC_ARM_REG_SP, FASTBOOT_STACK_HI - 0x200)
    uc.reg_write(UC_ARM_REG_LR, RETURN_SENTINEL | 1)
    uc.reg_write(UC_ARM_REG_R0, ARG)
    uc.reg_write(UC_ARM_REG_R1, INPUT)
    uc.reg_write(UC_ARM_REG_R2, 0x60 + len(payload))
    parser_error = None
    try:
        uc.emu_start(ENTRY | 1, 0, count=2_000_000)
    except UcError as error:
        parser_error = f"{error} @ {uc.reg_read(UC_ARM_REG_PC):#x}"

    tcb_after_paint = bytes(uc.mem_read(MT_BOOT_TCB, 0x64))
    frame_after_paint = bytes(uc.mem_read(MT_BOOT_FRAME, 0x2C))
    landing_before_irq = bytes(uc.mem_read(LANDING, len(payload)))
    irq_error = None
    if state["paint_reached_frame_lr"]:
        inject_irq(uc)
        try:
            uc.emu_start(IRQ_ENTRY, 0, count=2_000_000)
        except UcError as error:
            irq_error = f"{error} @ {uc.reg_read(UC_ARM_REG_PC):#x}"

    expected_paint = struct.pack("<I", LANDING | 1) * 11
    landing_after_irq = bytes(uc.mem_read(LANDING, len(payload)))
    landing_changed = [
        index
        for index, pair in enumerate(zip(landing_before_irq, landing_after_irq))
        if pair[0] != pair[1]
    ]
    result = {
        "name": name,
        "preserved_tcb_control": False,
        "parser_error": parser_error,
        "parser_logs": state["parser_logs"],
        "paint_reached_frame_lr": state["paint_reached_frame_lr"],
        "fill_pc": state["fill_pc"],
        "tcb_changed_by_fill": tcb_after_paint != tcb_before,
        "tcb_fully_uniform_at_tick": tcb_after_paint == struct.pack("<I", LANDING | 1) * 25,
        "frame_fully_painted": frame_after_paint == expected_paint,
        "stage2_changed_during_irq_path": bool(landing_changed),
        "stage2_changed_offsets": landing_changed,
        "irq_error": irq_error,
        "events": state["events"],
        "fault": state["fault"],
        "stage2_arrival": state["stage2_arrival"],
        "stage2_entry_registers": state["stage2_entry_registers"],
        "context_switch_registers": state["context_switch_registers"],
        "proof_store_observed": state["proof_store"],
        "proof_word": hex(word(uc, PROOF_WORD)),
        "final_pc": hex(uc.reg_read(UC_ARM_REG_PC)),
        "final_sp": hex(uc.reg_read(UC_ARM_REG_SP)),
        "recent_pc": list(state["recent_pc"]),
    }
    return result


def main() -> None:
    positive = POSITIVE.read_bytes()
    negative = NEGATIVE.read_bytes()
    assert len(positive) == len(negative)
    cases = [
        run_case("physical_geometry_positive_payload", positive),
        run_case("physical_geometry_negative_payload", negative),
    ]
    report = {
        "lk_payload_sha256": LK_PAYLOAD_SHA256,
        "geometry": {
            "sparse_block": [hex(SPARSE_BLOCK_LO), hex(SPARSE_BLOCK_HI)],
            "sparse_return_and_paint_start": hex(SPARSE_RETURN),
            "mt_boot_tcb": hex(MT_BOOT_TCB),
            "mt_boot_stack": [hex(MT_BOOT_STACK_LO), hex(MT_BOOT_STACK_HI)],
            "mt_boot_saved_frame": [hex(MT_BOOT_FRAME), hex(MT_BOOT_FRAME + 0x2C)],
        },
        "path": [
            hex(IRQ_ENTRY), hex(IRQ_DISPATCH), hex(HW_TICK), hex(TICK_BODY),
            hex(SCHEDULER), hex(CONTEXT_SWITCH), hex(LANDING | 1),
            hex(STAGE2_ENTRY | 1),
        ],
        "payloads": {
            "positive_sha256": sha256(positive),
            "negative_sha256": sha256(negative),
            "size": len(positive),
        },
        "cases": cases,
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))

    positive_case, negative_case = cases
    expected_events = [
        "irq_entry", "irq_dispatch", "hardware_tick", "tick_body",
        "scheduler", "context_switch", "stage2_entry",
    ]
    for case in cases:
        assert case["tcb_fully_uniform_at_tick"] and case["frame_fully_painted"]
        assert case["events"] == expected_events
        assert case["context_switch_registers"]["new_frame"] == hex(LANDING | 1)
        assert case["stage2_changed_offsets"] == [5, 6, 7, 8]
        assert case["stage2_entry_registers"]["r4"] == hex(PROOF_VALUE)
        assert case["stage2_entry_registers"]["ip"] == hex(STAGE2_ENTRY | 1)
        assert case["stage2_entry_registers"]["sp"] == hex((LANDING | 1) + 0x2C)
        assert case["stage2_arrival"] and case["final_sp"] == hex(SAFE_SP)
        assert case["fault"] is None and case["irq_error"] is None
    assert positive_case["proof_store_observed"]
    assert positive_case["proof_word"] == hex(PROOF_VALUE)
    assert not negative_case["proof_store_observed"]
    assert negative_case["proof_word"] == "0x0"
    print("EXACT_GEOMETRY_SELF_FRAMING_STAGE2_PASS: positive/negative discriminate")


if __name__ == "__main__":
    main()
