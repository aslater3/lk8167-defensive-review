#!/usr/bin/env python3
"""Focused host verification for queue-repair RAM product oracle v4."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from unicorn import UC_HOOK_CODE
from unicorn.unicorn import UcError
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parent
SCRATCH = Path("<cache>/scratch")
SOURCE = ROOT / "stage2_product_oracle_v4.S"
sys.path.insert(0, str(ROOT))
import exact_geometry_irq_chain_demo as exact
import verify_product_oracle_v3 as v3

ENTRY = 0x44FFF060
STAGE2_OFFSET = 0x2E
PRODUCT = v3.PRODUCT
PRODUCT_LAST = v3.PRODUCT_LAST
CURRENT_INDIRECT = v3.CURRENT_INDIRECT
IRQ_DEPTH = v3.IRQ_DEPTH
FASTBOOT_FAIL = v3.FASTBOOT_FAIL
USB_IRQ = v3.USB_IRQ
USB_ISR = v3.USB_ISR
HEAD = exact.RUNQ_BASE + exact.PRIORITY * 8
FASTBOOT_NODE = exact.FASTBOOT_TCB + 0x0C


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build(negative: bool) -> bytes:
    with tempfile.TemporaryDirectory(prefix="hermes-verify-", dir=SCRATCH) as directory:
        temporary = Path(directory)
        obj = temporary / "oracle.o"
        elf = temporary / "oracle.elf"
        binary = temporary / "oracle.bin"
        command = ["arm-none-eabi-as", "-mthumb", "-mcpu=cortex-a7"]
        if negative:
            command += ["--defsym", "NEGATIVE=1"]
        subprocess.run(command + ["-o", str(obj), str(SOURCE)], check=True)
        subprocess.run(["arm-none-eabi-ld", f"-Ttext={ENTRY:#x}", "-o", str(elf), str(obj)], check=True)
        subprocess.run(
            ["arm-none-eabi-objcopy", "-O", "binary", "--only-section=.text", str(elf), str(binary)],
            check=True,
        )
        return binary.read_bytes()


def snapshot(machine, selected_tcb: int | None = None) -> dict[str, object]:
    current_slot = exact.word(machine, CURRENT_INDIRECT)
    current = exact.word(machine, current_slot)
    result: dict[str, object] = {
        "current_slot": hex(current_slot),
        "current_tcb": hex(current),
        "bitmap": hex(exact.word(machine, exact.RUNQ_BITMAP)),
        "head_next": hex(exact.word(machine, HEAD)),
        "head_prev": hex(exact.word(machine, HEAD + 4)),
        "fastboot_next": hex(exact.word(machine, FASTBOOT_NODE)),
        "fastboot_prev": hex(exact.word(machine, FASTBOOT_NODE + 4)),
        "fastboot_state": exact.word(machine, exact.FASTBOOT_TCB + 0x18),
        "product": v3.cstr(machine, PRODUCT).decode(),
        "cpsr": hex(machine.reg_read(UC_ARM_REG_CPSR)),
        "irq_depth": exact.word(machine, IRQ_DEPTH),
    }
    if selected_tcb is not None:
        selected_node = selected_tcb + 0x0C
        result.update({
            "selected_tcb": hex(selected_tcb),
            "selected_next": hex(exact.word(machine, selected_node)),
            "selected_prev": hex(exact.word(machine, selected_node + 4)),
        })
    return result


def prepare(payload: bytes) -> tuple[Any, dict[str, Any]]:
    machine, state = exact.initialize_machine(payload)
    exact.put_word(machine, exact.GICC_IAR, USB_IRQ)
    machine.mem_write(USB_ISR, b"\x70\x47")
    machine.reg_write(UC_ARM_REG_CPSR, 0x33)
    machine.reg_write(UC_ARM_REG_SP, exact.FASTBOOT_STACK_HI - 0x200)
    machine.reg_write(UC_ARM_REG_LR, exact.RETURN_SENTINEL | 1)
    machine.reg_write(UC_ARM_REG_R0, exact.ARG)
    machine.reg_write(UC_ARM_REG_R1, exact.INPUT)
    machine.reg_write(UC_ARM_REG_R2, 0x60 + len(payload))
    machine.emu_start(exact.ENTRY | 1, 0, count=2_000_000)
    assert state["paint_reached_frame_lr"]

    observed: dict[str, Any] = {"stage2": None, "fail_returns": []}

    def hook(current, address: int, _size: int, _data: object) -> None:
        if address == exact.STAGE2_ENTRY:
            current_slot = exact.word(current, CURRENT_INDIRECT)
            selected_tcb = exact.word(current, current_slot)
            observed["stage2"] = snapshot(current, selected_tcb)
        elif address == FASTBOOT_FAIL:
            selected_tcb = None
            if observed["stage2"] is not None:
                selected_tcb = int(observed["stage2"]["selected_tcb"], 16)
            observed["fail_returns"].append(snapshot(current, selected_tcb))
            current.emu_stop()

    machine.hook_add(UC_HOOK_CODE, hook)
    exact.inject_irq(machine)
    machine.emu_start(exact.IRQ_ENTRY, 0, count=3_000_000)
    assert observed["stage2"] is not None
    assert len(observed["fail_returns"]) == 1
    return machine, {"state": state, "observed": observed}


def assert_damaged_queue(stage2: dict[str, object]) -> None:
    selected_tcb = int(str(stage2["selected_tcb"]), 16)
    assert stage2["current_tcb"] == hex(selected_tcb)
    assert stage2["bitmap"] == hex(1 << exact.PRIORITY)
    assert stage2["head_next"] == hex(FASTBOOT_NODE)
    assert stage2["head_prev"] == hex(selected_tcb + 0x0C)
    assert stage2["fastboot_next"] == hex(ENTRY | 1)
    assert stage2["fastboot_prev"] == hex(HEAD)
    assert stage2["selected_next"] == "0x0" and stage2["selected_prev"] == "0x0"
    assert stage2["fastboot_state"] == 1
    assert stage2["cpsr"] == "0xf3" and stage2["irq_depth"] == 2


def assert_repaired_queue(returned: dict[str, object], expected_product: str, first_return: bool) -> None:
    assert returned["current_tcb"] == hex(exact.FASTBOOT_TCB)
    assert returned["head_next"] == returned["head_prev"] == hex(HEAD)
    assert returned["fastboot_next"] == returned["fastboot_prev"] == "0x0"
    assert returned["fastboot_state"] == 2
    assert returned["product"] == expected_product
    assert int(str(returned["cpsr"]), 16) & 0xFF == 0x33
    assert returned["irq_depth"] == 1
    if first_return:
        assert returned["bitmap"] == "0x0"
    else:
        # Unicorn's execution of the stock same-thread bitmap-clear sequence can
        # retain bit 16, but its queue links stay canonical and no fault occurs.
        assert int(str(returned["bitmap"]), 16) & ~(1 << exact.PRIORITY) == 0


def inject_timer(machine, context: dict[str, Any]) -> dict[str, object]:
    observed = context["observed"]
    before = len(observed["fail_returns"])
    exact.put_word(machine, exact.GICC_IAR, 0xA4)
    exact.inject_irq(machine)
    machine.emu_start(exact.IRQ_ENTRY, 0, count=2_000_000)
    assert len(observed["fail_returns"]) == before + 1
    return observed["fail_returns"][-1]


def prove_v3_next_tick_fault() -> dict[str, object]:
    payload = v3.build(False)
    machine, context = prepare(payload)
    stage2 = context["observed"]["stage2"]
    returned = context["observed"]["fail_returns"][0]
    assert_damaged_queue(stage2)
    assert returned["current_tcb"] == hex(exact.FASTBOOT_TCB)
    assert returned["head_next"] == hex(FASTBOOT_NODE)
    assert returned["head_prev"] == stage2["head_prev"]
    assert returned["fastboot_next"] == hex(ENTRY | 1)
    assert returned["fastboot_prev"] == hex(HEAD)
    assert returned["product"] == "LIDAT"

    exact.put_word(machine, exact.GICC_IAR, 0xA4)
    exact.inject_irq(machine)
    error = None
    try:
        machine.emu_start(exact.IRQ_ENTRY, 0, count=1_000_000)
    except UcError as caught:
        error = repr(caught)
    fault = context["state"]["fault"]
    assert error is not None
    assert fault == {
        "access": 20,
        "address": "0x4",
        "size": 4,
        "value": "0x0",
        "pc": "0x41e1a008",
    }
    return {
        "payload_sha256": digest(payload),
        "stage2_queue": stage2,
        "returned_queue": returned,
        "next_tick_error": error,
        "next_tick_fault": fault,
    }


def run_v4_case(name: str, payload: bytes, expected_product: str) -> dict[str, object]:
    machine, context = prepare(payload)
    stage2 = context["observed"]["stage2"]
    first_return = context["observed"]["fail_returns"][0]
    assert_damaged_queue(stage2)
    assert_repaired_queue(first_return, expected_product, True)
    repeated = []
    for _ in range(3):
        returned = inject_timer(machine, context)
        assert_repaired_queue(returned, expected_product, False)
        repeated.append(returned)
    assert context["state"]["fault"] is None
    return {
        "name": name,
        "payload_size": len(payload),
        "payload_sha256": digest(payload),
        "stage2_queue": stage2,
        "first_return": first_return,
        "timer_returns": repeated,
    }


def main() -> None:
    publication = v3.verify_product_publication()
    positive = build(False)
    negative = build(True)
    assert len(positive) == len(negative)
    assert positive[:STAGE2_OFFSET] == negative[:STAGE2_OFFSET]
    changed = [index for index, pair in enumerate(zip(positive, negative)) if pair[0] != pair[1]]
    assert len(changed) == 1
    assert positive[changed[0]] == ord("T") and negative[changed[0]] == ord("R")

    report = {
        "status": "PASS",
        "scope": "conditional exact-path host verification; physical IRQ delivery and scheduler eligibility remain unmeasured",
        "product_publication": publication,
        "v3_reboot_cause": prove_v3_next_tick_fault(),
        "v4_pair": {
            "changed_offsets": changed,
            "positive": run_v4_case("positive_lidat", positive, "LIDAT"),
            "negative": run_v4_case("negative_lidar", negative, "LIDAR"),
        },
        "physical_claim": "NOT_ESTABLISHED",
    }
    print(json.dumps(report, indent=2))
    print("AD_HOC_PRODUCT_ORACLE_V4_QUEUE_REPAIR_PASS")


if __name__ == "__main__":
    main()
