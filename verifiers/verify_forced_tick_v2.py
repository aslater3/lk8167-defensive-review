#!/usr/bin/env python3
"""Verify the v2 pair through the stock USB-IRQ/tick/scheduler path."""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)
from unicorn.unicorn import UcError
from unicorn.unicorn_const import UC_HOOK_CODE

import exact_geometry_irq_chain_demo as exact

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "generated"
MANIFEST = OUT / "forced-tick-v2-manifest.json"
REPORT = OUT / "forced-tick-v2-exact-path-report.json"
POSITIVE = OUT / "stage2-forced-tick-v2-positive.bin"
NEGATIVE = OUT / "stage2-forced-tick-v2-negative.bin"
ENTRY = 0x44FFF060
STAGE2_ENTRY = 0x44FFF08E
SAFE_SP = 0x45002000
MARKER_OFFSET = 0x01000000
MARKER_SIZE = 0x200
MARKER = b"LK-STAGE2-USBIRQ-POSITIVE-V2\n"
USB_IRQ = 0x68
USB_ISR = 0x41E12F20
EXPECTED_EVENTS = [
    "irq_entry", "irq_dispatch", "tick_body", "scheduler",
    "context_switch", "stage2_entry",
]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(name: str, payload: bytes, call_offset: int, marker_data_offset: int, positive: bool) -> dict:
    uc, state = exact.initialize_machine(payload)
    exact.put_word(uc, exact.GICC_IAR, USB_IRQ)
    uc.mem_write(USB_ISR, b"\x70\x47")  # bx lr: only unsupported peripheral behavior modeled
    call_address = ENTRY + call_offset
    halt_address = call_address + 2
    observation: dict[str, object] = {
        "write_boundary_reached": False,
        "negative_halt_reached": False,
    }

    def inspect(machine, address, _size, _data):
        if positive and address == call_address:
            sp = machine.reg_read(UC_ARM_REG_SP)
            source, unused, length_low, length_high = struct.unpack(
                "<IIII", bytes(machine.mem_read(sp, 16))
            )
            observation.update({
                "write_boundary_reached": True,
                "pc": hex(address),
                "r0_region": machine.reg_read(UC_ARM_REG_R0),
                "r1_unused": machine.reg_read(UC_ARM_REG_R1),
                "r2_offset_low": hex(machine.reg_read(UC_ARM_REG_R2)),
                "r3_offset_high": machine.reg_read(UC_ARM_REG_R3),
                "source": hex(source),
                "unused": unused,
                "length_low": length_low,
                "length_high": length_high,
                "marker_sha256": digest(bytes(machine.mem_read(source, MARKER_SIZE))),
                "marker_prefix": bytes(machine.mem_read(source, len(MARKER))).decode("ascii"),
                "sp": hex(sp),
            })
            machine.emu_stop()
        elif not positive and address == halt_address:
            observation["negative_halt_reached"] = True
            observation["pc"] = hex(address)
            observation["sp"] = hex(machine.reg_read(UC_ARM_REG_SP))
            machine.emu_stop()

    uc.hook_add(UC_HOOK_CODE, inspect)
    uc.reg_write(UC_ARM_REG_CPSR, 0x33)
    uc.reg_write(UC_ARM_REG_SP, exact.FASTBOOT_STACK_HI - 0x200)
    uc.reg_write(UC_ARM_REG_LR, exact.RETURN_SENTINEL | 1)
    uc.reg_write(UC_ARM_REG_R0, exact.ARG)
    uc.reg_write(UC_ARM_REG_R1, exact.INPUT)
    uc.reg_write(UC_ARM_REG_R2, 0x60 + len(payload))

    parser_error = None
    try:
        uc.emu_start(exact.ENTRY | 1, 0, count=2_000_000)
    except UcError as error:
        parser_error = f"{error} @ {uc.reg_read(UC_ARM_REG_PC):#x}"

    landing_before_irq = bytes(uc.mem_read(exact.LANDING, len(payload)))
    irq_error = None
    if state["paint_reached_frame_lr"]:
        exact.inject_irq(uc)
        try:
            uc.emu_start(exact.IRQ_ENTRY, 0, count=2_000_000)
        except UcError as error:
            irq_error = f"{error} @ {uc.reg_read(UC_ARM_REG_PC):#x}"
    landing_after_irq = bytes(uc.mem_read(exact.LANDING, len(payload)))
    changed = [i for i, pair in enumerate(zip(landing_before_irq, landing_after_irq)) if pair[0] != pair[1]]
    return {
        "name": name,
        "payload_size": len(payload),
        "payload_sha256": digest(payload),
        "parser_error": parser_error,
        "irq_error": irq_error,
        "paint_reached_frame_lr": state["paint_reached_frame_lr"],
        "events": state["events"],
        "stage2_arrival": state["stage2_arrival"],
        "stage2_entry_registers": state["stage2_entry_registers"],
        "context_switch_registers": state["context_switch_registers"],
        "landing_changed_offsets": changed,
        "fault": state["fault"],
        "marker_data_offset": marker_data_offset,
        "marker_sha256": digest(payload[marker_data_offset:marker_data_offset + MARKER_SIZE]),
        "observation": observation,
    }


def main() -> None:
    manifest = json.loads(MANIFEST.read_text())
    positive = POSITIVE.read_bytes()
    negative = NEGATIVE.read_bytes()
    assert len(positive) == len(negative)
    differences = [i for i, pair in enumerate(zip(positive, negative)) if pair[0] != pair[1]]
    assert differences == manifest["positive_negative_changed_offsets"]
    call_offset = differences[0]
    marker_data_offset = positive.index(MARKER)
    assert marker_data_offset == negative.index(MARKER) == manifest["marker"]["data_offset"]

    cases = [
        run("forced_tick_v2_positive", positive, call_offset, marker_data_offset, True),
        run("forced_tick_v2_matched_negative", negative, call_offset, marker_data_offset, False),
    ]
    positive_case, negative_case = cases
    for case in cases:
        assert case["parser_error"] is None and case["irq_error"] is None
        assert case["paint_reached_frame_lr"]
        assert case["events"] == EXPECTED_EVENTS
        assert case["stage2_arrival"]
        assert case["context_switch_registers"]["new_frame"] == hex(ENTRY | 1)
        assert case["stage2_entry_registers"]["ip"] == hex(STAGE2_ENTRY | 1)
        assert case["landing_changed_offsets"] == [5, 6, 7, 8]
        assert case["fault"] is None
        assert case["marker_sha256"] == manifest["marker"]["bytes_sha256"]

    observed = positive_case["observation"]
    assert observed == {
        "write_boundary_reached": True,
        "negative_halt_reached": False,
        "pc": hex(ENTRY + call_offset),
        "r0_region": 8,
        "r1_unused": 0,
        "r2_offset_low": hex(MARKER_OFFSET),
        "r3_offset_high": 0,
        "source": hex(ENTRY + marker_data_offset),
        "unused": 0,
        "length_low": MARKER_SIZE,
        "length_high": 0,
        "marker_sha256": manifest["marker"]["bytes_sha256"],
        "marker_prefix": MARKER.decode("ascii"),
        "sp": hex(SAFE_SP - 16),
    }
    negative_observed = negative_case["observation"]
    assert negative_observed["write_boundary_reached"] is False
    assert negative_observed["negative_halt_reached"] is True
    assert negative_observed["sp"] == hex(SAFE_SP - 16)

    report = {
        "status": "PASS",
        "scope": "conditional host path with only the USB peripheral ISR return modeled",
        "modeled_function": hex(USB_ISR),
        "modeled_instruction": "bx lr",
        "usb_irq": hex(USB_IRQ),
        "physical_usb_irq_proved": False,
        "live_scheduler_eligibility_proved": False,
        "physical_execution_proved": False,
        "write_wrapper_executed": False,
        "positive_negative_changed_offsets": differences,
        "cases": cases,
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    print("FORCED_TICK_V2_EXACT_PATH_PASS: USB IRQ reaches positive boundary; negative does not")


if __name__ == "__main__":
    main()
