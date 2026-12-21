#!/usr/bin/env python3
"""Focused host verification for return-first RAM product oracle v7."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.unicorn import UcError
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parent
SCRATCH = Path("<cache>/scratch")
SOURCE = ROOT / "stage2_product_oracle_v7.S"
sys.path.insert(0, str(ROOT))
import exact_geometry_irq_chain_demo as exact
import verify_product_oracle_v3 as v3

ENTRY = 0x44FFF060
STAGE2_OFFSET = 0x2C
STAGE2_ENTRY = ENTRY + STAGE2_OFFSET
CONTEXT_RESTORE = 0x41E18F10
CONTEXT_RESTORE_BYTES = bytes.fromhex("f07fd1e8")
DATA_ABORT_STUB = 0x41E1969C
DATA_ABORT_STUB_BYTES = bytes.fromhex("b4240100034a6ff0070108b57a44fff7e3fe00bf")
HALT_FOREVER = 0x41E1003C
HALT_FOREVER_BYTES = bytes.fromhex("08b509f0c2e8fee7")
IRQ_DISABLE = 0x41E191C4
IRQ_DISABLE_BYTES = bytes.fromhex("00000fe1800080e300f021e11eff2fe1")
ARM_ALIGNMENT_REFERENCE = (
    "https://support.arm.com/documentation/ddi0406/c/Application-Level-Architecture/"
    "Application-Level-Memory-Model/Alignment-support/Unaligned-data-access"
)
PRODUCT = v3.PRODUCT
PRODUCT_LAST = v3.PRODUCT_LAST
CURRENT_INDIRECT = v3.CURRENT_INDIRECT
IRQ_DEPTH = v3.IRQ_DEPTH
FASTBOOT_FAIL = v3.FASTBOOT_FAIL
FAIL_PREFIX_LITERAL = 0x41E1CDB4
FAIL_PREFIX_ADD_PC = 0x41E1CDB0
FAIL_FORMAT_LITERAL = 0x41E1CD68
FAIL_FORMAT_ADD_PC = 0x41E1CD48
USB_IRQ = v3.USB_IRQ
USB_ISR = v3.USB_ISR
HEAD = exact.RUNQ_BASE + exact.PRIORITY * 8
FASTBOOT_NODE = exact.FASTBOOT_TCB + 0x0C


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stock_cstr(stock: bytes, address: int) -> bytes:
    offset = address - exact.BASE
    end = stock.index(b"\0", offset)
    return stock[offset:end]


def verify_direct_response_publication() -> dict[str, object]:
    stock = exact.LK.read_bytes()
    prefix_delta = int.from_bytes(
        stock[FAIL_PREFIX_LITERAL - exact.BASE:FAIL_PREFIX_LITERAL - exact.BASE + 4], "little"
    )
    format_delta = int.from_bytes(
        stock[FAIL_FORMAT_LITERAL - exact.BASE:FAIL_FORMAT_LITERAL - exact.BASE + 4], "little"
    )
    prefix = (prefix_delta + FAIL_PREFIX_ADD_PC) & 0xFFFFFFFF
    response_format = (format_delta + FAIL_FORMAT_ADD_PC) & 0xFFFFFFFF
    assert stock_cstr(stock, prefix) == b"FAIL"
    assert stock_cstr(stock, response_format) == b"%s%s"
    return {
        "fastboot_fail_entry": hex(FASTBOOT_FAIL),
        "prefix": {"address": hex(prefix), "value": "FAIL"},
        "format": {"address": hex(response_format), "value": "%s%s"},
        "result": "FAIL + resumed r0 string",
    }


def verify_alignment_fault_and_fix() -> dict[str, object]:
    stock = exact.LK.read_bytes()
    assert digest(stock) == exact.LK_PAYLOAD_SHA256
    offset = CONTEXT_RESTORE - exact.BASE
    assert stock[offset:offset + 4] == CONTEXT_RESTORE_BYTES
    assert stock[
        DATA_ABORT_STUB - exact.BASE:
        DATA_ABORT_STUB - exact.BASE + len(DATA_ABORT_STUB_BYTES)
    ] == DATA_ABORT_STUB_BYTES
    assert stock[
        HALT_FOREVER - exact.BASE:
        HALT_FOREVER - exact.BASE + len(HALT_FOREVER_BYTES)
    ] == HALT_FOREVER_BYTES
    assert stock[
        IRQ_DISABLE - exact.BASE:
        IRQ_DISABLE - exact.BASE + len(IRQ_DISABLE_BYTES)
    ] == IRQ_DISABLE_BYTES
    old_frame = ENTRY | 1
    assert old_frame % 4 == 1
    assert ENTRY % 4 == 0
    return {
        "context_restore": hex(CONTEXT_RESTORE),
        "instruction_bytes": CONTEXT_RESTORE_BYTES.hex(),
        "instruction": "ldmia r1,{r4-r11,ip,sp,lr}^",
        "architectural_requirement": "word aligned; alignment fault for SCTLR.A=0 and SCTLR.A=1",
        "reference": ARM_ALIGNMENT_REFERENCE,
        "data_abort_stub": hex(DATA_ABORT_STUB),
        "terminal_halt": {
            "entry": hex(HALT_FOREVER),
            "irq_disable": hex(IRQ_DISABLE),
            "tail": "blx irq_disable; b .",
        },
        "v3_v4_frame": hex(old_frame),
        "v3_v4_alignment": old_frame % 4,
        "v5_frame": hex(ENTRY),
        "v5_alignment": ENTRY % 4,
    }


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


def verify_generated_artifacts(positive: bytes, negative: bytes) -> dict[str, object]:
    manifest = json.loads((ROOT / "generated/product-oracle-v7-manifest.json").read_text())
    assert manifest["version"] == 7
    report: dict[str, object] = {}
    for name, stage in (("positive", positive), ("negative", negative)):
        entry = manifest[name]
        stage_file = Path(entry["stage2_path"]).read_bytes()
        sparse_file = Path(entry["sparse_path"]).read_bytes()
        assert stage_file == stage
        assert len(stage_file) == entry["stage2_size"]
        assert digest(stage_file) == entry["stage2_sha256"]
        assert len(sparse_file) == entry["sparse_size"]
        assert digest(sparse_file) == entry["sparse_sha256"]
        assert sparse_file[0x60:] == stage
        assert int.from_bytes(sparse_file[0x28:0x2C], "little") == ENTRY
        assert digest(sparse_file) not in set(manifest["denied_sparse_hashes"])
        report[name] = {
            "stage2_size": len(stage_file),
            "stage2_sha256": digest(stage_file),
            "sparse_size": len(sparse_file),
            "sparse_sha256": digest(sparse_file),
            "fill_word": hex(int.from_bytes(sparse_file[0x28:0x2C], "little")),
        }
    return report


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


def prepare(
    payload: bytes,
    frame: int = ENTRY,
    stage2_entry: int = STAGE2_ENTRY,
) -> tuple[Any, dict[str, Any]]:
    machine, state = exact.initialize_machine(payload)
    exact.put_word(machine, exact.INPUT + 0x28, frame)
    exact.put_word(machine, exact.GICC_IAR, USB_IRQ)
    machine.mem_write(USB_ISR, b"\x70\x47")
    paint = {"reached": False}

    def stop_at_frame(current, _access, address: int, size: int, value: int, _data: object) -> None:
        if (
            address == exact.MT_BOOT_FRAME + 0x28
            and size == 4
            and value == frame
            and current.reg_read(UC_ARM_REG_PC) == exact.FILL_STORE
        ):
            paint["reached"] = True
            current.emu_stop()

    machine.hook_add(UC_HOOK_MEM_WRITE, stop_at_frame)
    machine.reg_write(UC_ARM_REG_CPSR, 0x33)
    machine.reg_write(UC_ARM_REG_SP, exact.FASTBOOT_STACK_HI - 0x200)
    machine.reg_write(UC_ARM_REG_LR, exact.RETURN_SENTINEL | 1)
    machine.reg_write(UC_ARM_REG_R0, exact.ARG)
    machine.reg_write(UC_ARM_REG_R1, exact.INPUT)
    machine.reg_write(UC_ARM_REG_R2, 0x60 + len(payload))
    machine.emu_start(exact.ENTRY | 1, 0, count=2_000_000)
    assert paint["reached"] or (
        frame == ENTRY | 1 and state["paint_reached_frame_lr"]
    )

    observed: dict[str, Any] = {"stage2": None, "fail_returns": [], "switches": []}

    def hook(current, address: int, _size: int, _data: object) -> None:
        if address == exact.CONTEXT_SWITCH:
            new_frame = current.reg_read(UC_ARM_REG_R1)
            observed["switches"].append({
                "frame": hex(new_frame),
                "word_aligned": new_frame % 4 == 0,
                "ip": hex(exact.word(current, new_frame + 0x20)),
            })
        elif address == stage2_entry:
            current_slot = exact.word(current, CURRENT_INDIRECT)
            selected_tcb = exact.word(current, current_slot)
            observed["stage2"] = snapshot(current, selected_tcb)
        elif address == FASTBOOT_FAIL:
            selected_tcb = None
            if observed["stage2"] is not None:
                selected_tcb = int(observed["stage2"]["selected_tcb"], 16)
            returned = snapshot(current, selected_tcb)
            message = current.reg_read(UC_ARM_REG_R0)
            returned.update({
                "fail_message_ptr": hex(message),
                "fail_message": v3.cstr(current, message).decode(),
            })
            observed["fail_returns"].append(returned)
            current.emu_stop()

    machine.hook_add(UC_HOOK_CODE, hook)
    exact.inject_irq(machine)
    machine.emu_start(exact.IRQ_ENTRY, 0, count=3_000_000)
    assert observed["stage2"] is not None
    assert len(observed["fail_returns"]) == 1
    assert observed["switches"][0] == {
        "frame": hex(frame),
        "word_aligned": frame % 4 == 0,
        "ip": hex(stage2_entry | 1),
    }
    return machine, {"state": state, "observed": observed}


def assert_damaged_queue(stage2: dict[str, object], frame: int) -> None:
    selected_tcb = int(str(stage2["selected_tcb"]), 16)
    assert stage2["current_tcb"] == hex(selected_tcb)
    assert stage2["bitmap"] == hex(1 << exact.PRIORITY)
    assert stage2["head_next"] == hex(FASTBOOT_NODE)
    assert stage2["head_prev"] == hex(selected_tcb + 0x0C)
    assert stage2["fastboot_next"] == hex(frame)
    assert stage2["fastboot_prev"] == hex(HEAD)
    assert stage2["selected_next"] == "0x0" and stage2["selected_prev"] == "0x0"
    assert stage2["fastboot_state"] == 1
    assert stage2["cpsr"] == "0xf3" and stage2["irq_depth"] == 2


def assert_return_first(returned: dict[str, object], stage2: dict[str, object], expected_product: str) -> None:
    assert returned["current_tcb"] == hex(exact.FASTBOOT_TCB)
    assert returned["head_next"] == hex(FASTBOOT_NODE)
    assert returned["head_prev"] == stage2["head_prev"]
    assert returned["fastboot_next"] == hex(ENTRY)
    assert returned["fastboot_prev"] == hex(HEAD)
    assert returned["fastboot_state"] == 2
    assert returned["product"] == expected_product
    assert returned["fail_message"] == expected_product
    assert ENTRY <= int(str(returned["fail_message_ptr"]), 16) < ENTRY + 0x1000
    assert int(str(returned["cpsr"]), 16) & 0xFF == 0x33
    assert returned["irq_depth"] == 1
    assert returned["bitmap"] == hex(1 << exact.PRIORITY)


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
    machine, context = prepare(payload, ENTRY | 1, exact.STAGE2_ENTRY)
    stage2 = context["observed"]["stage2"]
    returned = context["observed"]["fail_returns"][0]
    assert_damaged_queue(stage2, ENTRY | 1)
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


def run_v7_case(name: str, payload: bytes, expected_product: str) -> dict[str, object]:
    machine, context = prepare(payload)
    stage2 = context["observed"]["stage2"]
    first_return = context["observed"]["fail_returns"][0]
    assert_damaged_queue(stage2, ENTRY)
    assert_return_first(first_return, stage2, expected_product)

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
        "name": name,
        "payload_size": len(payload),
        "payload_sha256": digest(payload),
        "stage2_queue": stage2,
        "first_return": first_return,
        "post_response_next_tick_error": error,
        "post_response_next_tick_fault": fault,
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
        "direct_response_publication": verify_direct_response_publication(),
        "generated_artifacts": verify_generated_artifacts(positive, negative),
        "v3_v4_alignment_fault": verify_alignment_fault_and_fix(),
        "conditional_v3_post_stage2_queue_fault": prove_v3_next_tick_fault(),
        "v7_pair": {
            "changed_offsets": changed,
            "positive": run_v7_case("positive_lidat", positive, "LIDAT"),
            "negative": run_v7_case("negative_lidar", negative, "LIDAR"),
        },
        "physical_claim": "NOT_ESTABLISHED",
    }
    print(json.dumps(report, indent=2))
    print("AD_HOC_PRODUCT_ORACLE_V7_RETURN_FIRST_PASS")


if __name__ == "__main__":
    main()
