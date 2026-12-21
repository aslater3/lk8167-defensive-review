#!/usr/bin/env python3
"""Focused host verification for the RAM product-ID PC oracle."""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP

ROOT = Path(__file__).resolve().parent
SCRATCH = Path("<cache>/scratch")
SOURCE = ROOT / "stage2_product_oracle_v3.S"
sys.path.insert(0, str(ROOT))
import exact_geometry_irq_chain_demo as exact

ENTRY = 0x44FFF060
STAGE2_OFFSET = 0x2E
PRODUCT = 0x41E2BDB0
PRODUCT_LAST = PRODUCT + 4
CURRENT_INDIRECT = 0x41E33A8C
IRQ_DEPTH = 0x41E32C74
FASTBOOT_FAIL = 0x41E1CDA8
PARSER_ERROR_EXIT = 0x41E1E132
ERROR_STRING = 0x41E2E380
SWITCH_TRAMPOLINE = 0x41E22091
USB_IRQ = 0x68
USB_ISR = 0x41E12F20
STOCK = Path("../rea-analysis/lidar2022-lk-payload.bin")
STOCK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build(negative: bool) -> bytes:
    with tempfile.TemporaryDirectory(prefix="hermes-verify-", dir=SCRATCH) as td:
        temporary = Path(td)
        obj = temporary / "oracle.o"
        elf = temporary / "oracle.elf"
        binary = temporary / "oracle.bin"
        command = ["arm-none-eabi-as", "-mthumb", "-mcpu=cortex-a7"]
        if negative:
            command += ["--defsym", "NEGATIVE=1"]
        subprocess.run(command + ["-o", str(obj), str(SOURCE)], check=True)
        subprocess.run(["arm-none-eabi-ld", f"-Ttext={ENTRY:#x}", "-o", str(elf), str(obj)], check=True)
        subprocess.run([
            "arm-none-eabi-objcopy", "-O", "binary", "--only-section=.text",
            str(elf), str(binary),
        ], check=True)
        return binary.read_bytes()


def cstr(machine, address: int) -> bytes:
    out = bytearray()
    while len(out) < 128:
        value = machine.mem_read(address + len(out), 1)[0]
        if value == 0:
            return bytes(out)
        out.append(value)
    raise AssertionError("unterminated string")


def verify_product_publication() -> dict[str, object]:
    stock = STOCK.read_bytes()
    assert digest(stock) == STOCK_SHA256
    assert stock[PRODUCT - 0x41E00000:PRODUCT - 0x41E00000 + 6] == b"LIDAR\0"

    # Registration at 0x41e1d120 computes key/value through PC-relative adds.
    key_delta = struct.unpack_from("<I", stock, 0x1D2E0)[0]
    value_delta = struct.unpack_from("<I", stock, 0x1D2E4)[0]
    key = 0x41E1D128 + key_delta
    value = 0x41E1D12A + value_delta
    assert key == 0x41E2D6C2 and stock[key - 0x41E00000:key - 0x41E00000 + 8] == b"product\0"
    assert value == PRODUCT

    # Registration stores the value pointer at node+8. Every getvar lookup loads
    # key/value from node+4/+8 and reloads node+8 for response construction.
    assert stock[0x1CBEC:0x1CBF6] == bytes.fromhex("20606660a760c4f80c80")
    assert stock[0x1CE7E:0x1CE86] == bytes.fromhex("d9f80410d9f80820")
    assert stock[0x1CEAC:0x1CEB0] == bytes.fromhex("d9f80820")
    return {
        "stock_sha256": STOCK_SHA256,
        "registration": "0x41e1d120..0x41e1d128",
        "key": hex(key),
        "value_pointer": hex(value),
        "node_value_offset": 8,
        "request_time_value_reload": "0x41e1ceac",
    }


def run_case(name: str, payload: bytes, expected_product: bytes) -> dict[str, object]:
    uc, state = exact.initialize_machine(payload)
    exact.put_word(uc, exact.GICC_IAR, USB_IRQ)
    uc.mem_write(USB_ISR, b"\x70\x47")  # model only unsupported USB peripheral ISR
    uc.reg_write(UC_ARM_REG_CPSR, 0x33)
    uc.reg_write(UC_ARM_REG_SP, exact.FASTBOOT_STACK_HI - 0x200)
    uc.reg_write(UC_ARM_REG_LR, exact.RETURN_SENTINEL | 1)
    uc.reg_write(UC_ARM_REG_R0, exact.ARG)
    uc.reg_write(UC_ARM_REG_R1, exact.INPUT)
    uc.reg_write(UC_ARM_REG_R2, 0x60 + len(payload))
    uc.emu_start(exact.ENTRY | 1, 0, count=2_000_000)
    assert state["paint_reached_frame_lr"]

    observed: dict[str, object] = {"stage2": None, "fail": None, "switches": [], "halt": None, "post_stage2_trace": []}

    def hook(machine, address: int, _size: int, _data: object) -> None:
        if observed["stage2"] is not None and len(observed["post_stage2_trace"]) < 300:
            observed["post_stage2_trace"].append(hex(address))
        if address == exact.CONTEXT_SWITCH:
            frame = machine.reg_read(UC_ARM_REG_R1)
            observed["switches"].append({
                "old_slot": hex(machine.reg_read(UC_ARM_REG_R0)),
                "new_frame": hex(frame),
                "new_ip": hex(exact.word(machine, frame + 0x20)),
                "sp": hex(machine.reg_read(UC_ARM_REG_SP)),
            })
        elif address == 0x44FFF0C2:
            observed["halt"] = {"pc": hex(address), "product": cstr(machine, PRODUCT).decode()}
            machine.emu_stop()
        elif address == exact.STAGE2_ENTRY:
            old_slot = machine.reg_read(UC_ARM_REG_R0)
            current_slot = exact.word(machine, CURRENT_INDIRECT)
            observed["stage2"] = {
                "old_slot": hex(old_slot),
                "old_tcb": hex(old_slot - 0x2C),
                "selected_tcb": hex(exact.word(machine, current_slot)),
                "product": cstr(machine, PRODUCT).decode(),
                "cpsr": hex(machine.reg_read(UC_ARM_REG_CPSR)),
                "irq_depth": exact.word(machine, IRQ_DEPTH),
            }
        elif address == FASTBOOT_FAIL:
            current_slot = exact.word(machine, CURRENT_INDIRECT)
            message = cstr(machine, machine.reg_read(UC_ARM_REG_R0))
            observed["fail"] = {
                "product": cstr(machine, PRODUCT).decode(),
                "message": message.decode(),
                "current_tcb": hex(exact.word(machine, current_slot)),
                "cpsr": hex(machine.reg_read(UC_ARM_REG_CPSR)),
                "irq_depth": exact.word(machine, IRQ_DEPTH),
            }
            machine.emu_stop()

    uc.hook_add(UC_HOOK_CODE, hook)
    exact.inject_irq(uc)
    try:
        uc.emu_start(exact.IRQ_ENTRY, 0, count=3_000_000)
    except Exception as error:
        print({"case": name, "error": repr(error), "state_fault": state["fault"],
               "observed": observed,
               "pc": hex(uc.reg_read(exact.UC_ARM_REG_PC)),
               "sp": hex(uc.reg_read(exact.UC_ARM_REG_SP)),
               "recent": list(state["recent_pc"])})
        raise

    assert observed["stage2"] is not None
    if observed["fail"] is None:
        print({"case": name, "observed": observed, "state_fault": state["fault"],
               "pc": hex(uc.reg_read(exact.UC_ARM_REG_PC)),
               "sp": hex(uc.reg_read(exact.UC_ARM_REG_SP)),
               "recent": list(state["recent_pc"])})
    assert observed["fail"] is not None
    stage2 = observed["stage2"]
    fail = observed["fail"]
    assert isinstance(stage2, dict) and isinstance(fail, dict)
    assert stage2["old_tcb"] == hex(exact.FASTBOOT_TCB)
    assert stage2["selected_tcb"] == hex(exact.MT_BOOT_TCB)
    assert stage2["cpsr"] == "0xf3" and stage2["irq_depth"] == 2
    assert fail["product"] == expected_product.decode()
    assert fail["message"] == "Bogus chunk size for chunk type FILL"
    assert fail["current_tcb"] == hex(exact.FASTBOOT_TCB)
    assert int(fail["cpsr"], 16) & 0xFF == 0x33
    assert fail["irq_depth"] == 1  # stock baseline restored
    assert state["fault"] is None
    return {"name": name, "sha256": digest(payload), "size": len(payload), "observed": observed}


def main() -> None:
    publication = verify_product_publication()
    positive = build(False)
    negative = build(True)
    assert len(positive) == len(negative)
    assert positive[:STAGE2_OFFSET] == negative[:STAGE2_OFFSET]
    assert positive[1 + 8 * 4:1 + 9 * 4] == struct.pack("<I", exact.STAGE2_ENTRY | 1)
    changed = [i for i, pair in enumerate(zip(positive, negative)) if pair[0] != pair[1]]
    assert len(changed) == 1
    cases = [
        run_case("positive_lidat", positive, b"LIDAT"),
        run_case("negative_lidar", negative, b"LIDAR"),
    ]
    report = {
        "status": "PASS",
        "scope": "focused conditional host verification; USB IRQ delivery and live scheduler eligibility remain modeled",
        "product_registration": {
            **publication,
            "literal": hex(PRODUCT),
            "last_byte": hex(PRODUCT_LAST),
            "positive": "LIDAT",
            "negative": "LIDAR",
        },
        "parser_resume": {
            "return_pc": hex(PARSER_ERROR_EXIT),
            "error_string": hex(ERROR_STRING),
            "switch_trampoline": hex(SWITCH_TRAMPOLINE),
        },
        "positive_negative_changed_offsets": changed,
        "cases": cases,
    }
    print(json.dumps(report, indent=2))
    print("AD_HOC_STAGE2_PRODUCT_ORACLE_PASS")


if __name__ == "__main__":
    main()
