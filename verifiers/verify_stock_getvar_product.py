#!/usr/bin/env python3
"""Host-only execution check for the stock named getvar product response.

Run with the pinned recipe:
  uv run --with unicorn --with capstone python3 verify_stock_getvar_product.py

This executes shipped LK Thumb instructions for the registered getvar handler,
string compare, named node lookup, OKAY selection, common response formatter,
and snprintf core. It models only a synthetic product node/list, response state,
unlock-state query, and the final USB queue boundary. It does NOT execute a
stage-2 payload, mutate a live device, or prove physical execution/clean return.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_MODE_THUMB,
    Uc,
    UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parent
IMAGE_PATH = Path(
    "../rea-analysis/lidar2022-lk-payload.bin"
)
IMAGE_BASE = 0x41E00000
EXPECTED_IMAGE_SHA256 = (
    "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
)
HANDLER = 0x41E1D631
COMPARE = 0x41E1F406
UNLOCK_STATE_QUERY = 0x41E0DDFC
RESPONSE_COMMON = 0x41E1CD20
OKAY_HELPER = 0x41E1CF54
SNPRINTF_WRAPPER = 0x41E1F17C
FORMAT_CORE = 0x41E1EDF0
STRLEN = 0x41E1F480
USB_QUEUE = 0x41E1CCB4
RETURN_SENTINEL = 0x50001001
STACK_BASE = 0x50100000
STACK_SIZE = 0x10000
NODE = 0x50200000
REQUEST = 0x50201000
LIST_HEAD = 0x41E47044
RESPONSE_STATE_PTR = 0x41E3B354
RESPONSE_BUFFER = 0x50202000

# Exact shipped bytes for all code regions that this test intends to execute.
REGIONS = {
    "getvar_handler": (0x41E1D630, 0x41E1D6C4),
    "okay_helper": (0x41E1CF54, 0x41E1CF60),
    "response_common": (0x41E1CD20, 0x41E1CD60),
    "compare": (0x41E1F406, 0x41E1F422),
    "strlen": (0x41E1F480, 0x41E1F490),
    "snprintf_wrapper": (0x41E1F17C, 0x41E1F196),
    "format_core": (0x41E1EDF0, 0x41E1F170),
    "format_number_helper": (0x41E1ED4A, 0x41E1EDF0),
}
REGION_SHA256 = {
    name: hashlib.sha256(
        IMAGE_PATH.read_bytes()[start - IMAGE_BASE : end - IMAGE_BASE]
    ).hexdigest()
    for name, (start, end) in REGIONS.items()
}


def u32(image: bytes, address: int) -> int:
    return struct.unpack_from("<I", image, address - IMAGE_BASE)[0]


def buffer_u32(buffer: bytes, offset: int) -> int:
    return struct.unpack_from("<I", buffer, offset)[0]


def put32(uc: Uc, address: int, value: int) -> None:
    uc.mem_write(address, struct.pack("<I", value & 0xFFFFFFFF))


def cstring(uc: Uc, address: int, limit: int = 256) -> bytes:
    data = bytes(uc.mem_read(address, limit))
    return data.split(b"\0", 1)[0]


def check_static(image: bytes) -> dict:
    assert hashlib.sha256(image).hexdigest() == EXPECTED_IMAGE_SHA256
    assert image[0x41E2BDB0 - IMAGE_BASE : 0x41E2BDB6 - IMAGE_BASE] == b"LIDAR\0"
    assert u32(image, 0x41E339DC) == HANDLER
    assert u32(image, 0x41E33B0C) == LIST_HEAD
    assert u32(image, 0x41E339D4) == RESPONSE_STATE_PTR
    assert image[0x41E2CD86 - IMAGE_BASE : 0x41E2CD8B - IMAGE_BASE] == b"%s%s\0"
    assert image[0x41E2D60E - IMAGE_BASE : 0x41E2D613 - IMAGE_BASE] == b"OKAY\0"
    assert image[0x41E2D674 - IMAGE_BASE : 0x41E2D67C - IMAGE_BASE] == b"getvar:\0"
    assert image[0x41E2D9B1 - IMAGE_BASE : 0x41E2D9B5 - IMAGE_BASE] == b"all\0"
    # Registered command prefix and handler are loaded before command publication.
    assert image[0x41E1D066 - IMAGE_BASE : 0x41E1D06E - IMAGE_BASE] == bytes.fromhex(
        "7844114602920122"
    )
    assert image[0x41E1D06E - IMAGE_BASE : 0x41E1D072 - IMAGE_BASE] == bytes.fromhex(
        "fff781fd"
    )
    # Named match reloads value node+8 and branches to the common OKAY call.
    assert image[0x41E1D6A8 - IMAGE_BASE : 0x41E1D6AC - IMAGE_BASE] == bytes.fromhex(
        "a068e4e7"
    )
    # OKAY helper moves value to r1, materializes OKAY, and tail-enters response.
    assert image[0x41E1CF54 - IMAGE_BASE : 0x41E1CF60 - IMAGE_BASE] == bytes.fromhex(
        "014602487844fff7e1be00bf"
    )
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    decoded = {}
    for name, (start, end) in REGIONS.items():
        instructions = list(md.disasm(image[start - IMAGE_BASE : end - IMAGE_BASE], start))
        assert instructions, name
        coverage_end = instructions[-1].address + instructions[-1].size
        assert coverage_end == end, (name, hex(coverage_end), hex(end))
        decoded[name] = {
            "start": hex(start),
            "end": hex(end),
            "instruction_count": len(instructions),
            "sha256": REGION_SHA256[name],
        }
    return {
        "image_sha256": EXPECTED_IMAGE_SHA256,
        "registered_handler": hex(HANDLER),
        "regions": decoded,
        "static_checks": "PASS",
    }


def run_case(image: bytes, final_byte: int, request: bytes, expected: bytes | None) -> dict:
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(IMAGE_BASE, 0x40000)
    uc.mem_write(IMAGE_BASE, image[:0x40000])
    uc.mem_map(0x41E40000, 0x10000)
    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.mem_map(0x50200000, 0x10000)
    uc.mem_map(RETURN_SENTINEL & ~0xFFF, 0x1000)

    # One faithfully shaped 16-byte getvar node: next/key/value/visible.
    put32(uc, NODE + 0x0, 0)
    put32(uc, NODE + 0x4, REQUEST + 0x100)
    put32(uc, NODE + 0x8, 0x41E2BDB0)
    put32(uc, NODE + 0xC, 1)
    uc.mem_write(REQUEST + 0x100, b"product\0")
    uc.mem_write(REQUEST, request + b"\0")
    put32(uc, LIST_HEAD, NODE)
    put32(uc, RESPONSE_STATE_PTR, 1)
    # Only the final product byte differs between the matched positive/negative.
    uc.mem_write(0x41E2BDB4, bytes([final_byte]))

    trace: list[int] = []
    stubs: list[dict] = []
    stop_reason = "instruction_limit"

    def hook_code(uc: Uc, address: int, size: int, _: object) -> None:
        nonlocal stop_reason
        pc = address & ~1
        trace.append(pc)
        if len(trace) > 20000:
            uc.emu_stop()
            return
        if pc == USB_QUEUE:
            stop_reason = "usb_queue_boundary"
            stubs.append(
                {
                    "address": hex(pc),
                    "buffer": uc.reg_read(UC_ARM_REG_R0),
                    "buffer_hex": hex(uc.reg_read(UC_ARM_REG_R0)),
                    "length": uc.reg_read(UC_ARM_REG_R1),
                    "bytes": cstring(uc, uc.reg_read(UC_ARM_REG_R0)).decode("ascii"),
                }
            )
            uc.emu_stop()
            return
        if pc == UNLOCK_STATE_QUERY:
            # Model only the external state result needed for a visible node.
            stubs.append({"address": hex(pc), "modeled_return": 1})
            uc.reg_write(UC_ARM_REG_R0, 1)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return
        if pc == (RETURN_SENTINEL & ~0xFFF):
            stop_reason = "returned"
            uc.emu_stop()

    uc.hook_add(UC_HOOK_CODE, hook_code)
    sp = STACK_BASE + STACK_SIZE - 0x100
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_R0, REQUEST)
    uc.reg_write(UC_ARM_REG_LR, RETURN_SENTINEL)
    error = None
    try:
        uc.emu_start(HANDLER, RETURN_SENTINEL + 0x1000, count=20000)
    except UcError as exc:
        error = str(exc)
        stop_reason = "unicorn_error"

    queue = next((s for s in stubs if s["address"] == hex(USB_QUEUE)), None)
    observed = queue["bytes"].encode("ascii") if queue else None
    required = {HANDLER & ~1, COMPARE, OKAY_HELPER, RESPONSE_COMMON, SNPRINTF_WRAPPER, FORMAT_CORE, STRLEN}
    executed = required.intersection(trace)
    result = {
        "request": request.decode("ascii"),
        "product_final_byte": chr(final_byte),
        "stop_reason": stop_reason,
        "error": error,
        "observed_response_body": observed.decode("ascii") if observed else None,
        "expected_response_body": expected.decode("ascii") if expected else None,
        "response_match": observed == expected if expected is not None else None,
        "queue_call": queue,
        "stubs": stubs,
        "required_stock_addresses_executed": [hex(x) for x in sorted(executed)],
        "required_stock_addresses_missing": [hex(x) for x in sorted(required - executed)],
        "trace_instruction_count": len(trace),
        "trace_addresses": [hex(x) for x in trace],
        "trace_sha256": hashlib.sha256(
            b"".join(struct.pack("<I", x) for x in trace)
        ).hexdigest(),
        "node_value_pointer": hex(buffer_u32(bytes(uc.mem_read(NODE, 16)), 8)),
        "response_state": buffer_u32(bytes(uc.mem_read(RESPONSE_STATE_PTR, 4)), 0),
        "physical_execution_proved": False,
        "scope": "host-only stock named-getvar formatting path; no stage-2 payload execution",
    }
    if expected is not None:
        assert error is None, result
        assert stop_reason == "usb_queue_boundary", result
        assert observed == expected, result
        assert not result["required_stock_addresses_missing"], result
        assert STACK_BASE <= queue["buffer"] < STACK_BASE + STACK_SIZE, result
    return result


def main() -> None:
    image = IMAGE_PATH.read_bytes()
    report = {
        "verifier": Path(__file__).name,
        "verifier_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "static": check_static(image),
        "cases": [
            run_case(image, ord("R"), b"product", b"OKAYLIDAR"),
            run_case(image, ord("T"), b"product", b"OKAYLIDAT"),
            run_case(image, ord("T"), b"not_product", b"OKAY"),
        ],
        "physical_execution_proved": False,
        "stage2_payload_executed": False,
        "hardware_sent": False,
    }
    assert report["cases"][0]["observed_response_body"] != report["cases"][1]["observed_response_body"]
    report["verdict"] = "PASS"
    output = json.dumps(report, indent=2, sort_keys=True) + "\nAD_HOC_STOCK_GETVAR_PRODUCT_HOST_PASS\n"
    print(output, end="")


if __name__ == "__main__":
    main()
