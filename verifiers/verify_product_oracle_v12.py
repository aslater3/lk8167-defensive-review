#!/usr/bin/env python3
"""Host-only v12 write-and-return + stock named-getvar outcome verifier.

Run exactly:
  uv run --with unicorn --with capstone python3 verify_product_oracle_v12.py

Phase A executes the hash-pinned stock parser/FILL, real IRQ entry/dispatch,
real timer tick/scheduler/context-switch/IRQ epilogue, and the generated v12
payload. v12 itself retargets the saved IRQ PC to the stock fastboot entry; the
verifier never writes PC/SP to produce that return.

Phase B starts the already-verified stock named-getvar handler in the SAME
Unicorn address space after Phase A returns. Its request/LR setup is explicitly
harness-directed. The handler/formatter execute shipped bytes and the response
is captured at the real USB queue-function ENTRY (0x41e1ccb4). This is a
formatted-body comparison, not execution of the USB transport or a physical
command round trip. Only the external unlock-state query is stubbed in Phase B.

No device/USB/storage I/O. physical_execution_proved remains false.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import exact_geometry_irq_chain_demo as geometry
import verify_stock_getvar_product as stock
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE, UcError
from unicorn.arm_const import (
    UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
    UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parent
GENERATED = ROOT / "generated"
ENTRY = 0x44FFF060
STAGE2 = ENTRY + 0x2C
USB_IRQ = 0x68
USB_ISR = 0x41E12F20
FASTBOOT_ENTRY = 0x41E1CDB8
PARSER_ERROR_EXIT = 0x41E1E132
SAVED_IRQ_PC = 0x41E66F80
IRQ_DEPTH = 0x41E32C74
PRODUCT_NODE = 0x41E5028C
PRODUCT_KEY = 0x41E2D6C2
PRODUCT_VALUE = 0x41E2BDB0
GETVAR_LIST_HEAD = 0x41E47044
RESPONSE_STATE = 0x41E3B354
GETVAR_REQUEST = 0x43120000
POST_RETURN_STACK = 0x43130000
POST_RETURN_SENTINEL = 0x43140001
EXPECTED_LK = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def put32(uc, address: int, value: int) -> None:
    uc.mem_write(address, struct.pack("<I", value & 0xFFFFFFFF))


def word(uc, address: int) -> int:
    return struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]


def cstring(uc, address: int, limit: int = 128) -> bytes:
    return bytes(uc.mem_read(address, limit)).split(b"\0", 1)[0]


def check_artifacts() -> dict:
    lk = geometry.LK.read_bytes()
    assert sha256(lk) == EXPECTED_LK
    assert lk[PRODUCT_VALUE-geometry.BASE:PRODUCT_VALUE-geometry.BASE+6] == b"LIDAR\0"
    assert lk[PRODUCT_KEY-geometry.BASE:PRODUCT_KEY-geometry.BASE+8] == b"product\0"
    assert stock.u32(lk, 0x41E339DC) == stock.HANDLER
    assert stock.u32(lk, 0x41E33B0C) == GETVAR_LIST_HEAD
    static = stock.check_static(lk)
    manifest = json.loads((GENERATED / "product-oracle-v12-manifest.json").read_text())
    assert manifest["version"] == 12
    assert manifest["source_sha256"] == sha256((ROOT / "stage2_product_oracle_v12.S").read_bytes())
    assert manifest["builder_sha256"] == sha256((ROOT / "build_product_oracle_v12.py").read_bytes())
    assert len(manifest["cases"]) == 2
    for name, case in manifest["cases"].items():
        payload = Path(case["stage2_path"]).read_bytes()
        sparse = Path(case["sparse_path"]).read_bytes()
        assert sha256(payload) == case["stage2_sha256"]
        assert sha256(sparse) == case["sparse_sha256"]
        assert sparse[0x60:] == payload
    positive = Path(manifest["cases"]["positive_lidat"]["stage2_path"]).read_bytes()
    negative = Path(manifest["cases"]["negative_lidar"]["stage2_path"]).read_bytes()
    changed = [i for i, pair in enumerate(zip(positive, negative)) if pair[0] != pair[1]]
    assert changed == manifest["changed_offsets"] == [190]
    assert positive[190] == ord("T") and negative[190] == ord("R")
    return {"lk_sha256": EXPECTED_LK, "stock_static": static,
            "manifest": manifest, "matched_payload_difference_offsets": changed}


def run_return_phase(payload: bytes, label: str, enforce_return_contract: bool = True) -> tuple[object, dict]:
    uc, old_state = geometry.initialize_machine(payload)
    # Remove the demo's observation/stop hooks. The replacement hooks below
    # preserve parser external-helper behavior but do not alter return PC/SP.
    for handle in list(uc._callbacks):
        uc.hook_del(handle)
    put32(uc, geometry.INPUT + 0x28, ENTRY)
    put32(uc, geometry.GICC_IAR, USB_IRQ)
    uc.mem_write(USB_ISR, b"\x70\x47")

    # Install only parser external-helper behavior needed before the IRQ. The
    # stock parser/IRQ/scheduler/return instructions themselves are untouched.
    parser_helpers = {
        geometry.PARSER_DPRINT, geometry.ANCHORS["DPRINT"],
        geometry.ANCHORS["IDX"], geometry.ANCHORS["OFF"],
        geometry.ANCHORS["REG"], geometry.ANCHORS["SIZE"], geometry.ANCHORS["SINK"],
    }
    observed = {"label": label, "trace": [], "events": [], "faults": [],
                "parser_errors": [], "hook_register_writes": [], "painted": False}

    def parser_code(machine, address, size, data):
        if address not in parser_helpers:
            return
        # Preserve the established parser harness's external-helper semantics.
        if address in (geometry.PARSER_DPRINT, geometry.ANCHORS["DPRINT"]):
            machine.reg_write(UC_ARM_REG_R0, 0)
        elif address == geometry.ANCHORS["IDX"]:
            machine.reg_write(UC_ARM_REG_R0, 0)
        elif address == geometry.ANCHORS["OFF"]:
            machine.reg_write(UC_ARM_REG_R0, 0)
            machine.reg_write(UC_ARM_REG_R1, 0)
        elif address == geometry.ANCHORS["REG"]:
            machine.reg_write(UC_ARM_REG_R0, 0)
        elif address == geometry.ANCHORS["SIZE"]:
            machine.reg_write(UC_ARM_REG_R0, 0xA00000)
        elif address == geometry.ANCHORS["SINK"]:
            machine.reg_write(UC_ARM_REG_R0, 0)
        observed["hook_register_writes"].append({"phase": "parser_external_helper",
                                                  "pc": hex(address)})

    def on_write(machine, access, address, size, value, data):
        if (address == geometry.MT_BOOT_FRAME + 0x28 and size == 4
                and value == ENTRY and machine.reg_read(UC_ARM_REG_PC) == geometry.FILL_STORE):
            observed["painted"] = True
            machine.emu_stop()

    def on_invalid(machine, access, address, size, value, data):
        observed["faults"].append({"access": access, "address": hex(address),
                                   "size": size, "value": hex(value),
                                   "pc": hex(machine.reg_read(UC_ARM_REG_PC))})
        machine.emu_stop()
        return False

    uc.hook_add(UC_HOOK_CODE, parser_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    uc.hook_add(UC_HOOK_MEM_INVALID, on_invalid)
    uc.reg_write(UC_ARM_REG_CPSR, 0x33)
    uc.reg_write(UC_ARM_REG_SP, geometry.FASTBOOT_STACK_HI - 0x200)
    uc.reg_write(UC_ARM_REG_LR, geometry.RETURN_SENTINEL | 1)
    uc.reg_write(UC_ARM_REG_R0, geometry.ARG)
    uc.reg_write(UC_ARM_REG_R1, geometry.INPUT)
    uc.reg_write(UC_ARM_REG_R2, 0x60 + len(payload))
    try:
        uc.emu_start(geometry.ENTRY | 1, 0, count=2_000_000)
    except UcError as error:
        observed["parser_errors"].append(str(error))
    assert observed["painted"], observed
    assert not observed["faults"], observed

    # Remove parser write hook so it cannot stop later writes. Keep invalid
    # detection; install continuation observation after deleting all old hooks
    # and re-adding a common invalid hook.
    for handle in list(uc._callbacks):
        uc.hook_del(handle)
    uc.hook_add(UC_HOOK_MEM_INVALID, on_invalid)

    def return_code(machine, address, size, data):
        pc = address & ~1
        observed["trace"].append(pc)
        event = None
        if address == geometry.CONTEXT_SWITCH:
            observed["events"].append({"event": "context_switch",
                                       "r0": hex(machine.reg_read(UC_ARM_REG_R0)),
                                       "r1": hex(machine.reg_read(UC_ARM_REG_R1)),
                                       "sp": hex(machine.reg_read(UC_ARM_REG_SP))})
        elif address == STAGE2:
            event = "stage2_entry"
            observed["events"].append({"event": event,
                                       "r0": hex(machine.reg_read(UC_ARM_REG_R0)),
                                       "sp": hex(machine.reg_read(UC_ARM_REG_SP)),
                                       "saved_irq_pc_before": hex(word(machine, SAVED_IRQ_PC))})
        elif address == 0x41E19368:
            observed["events"].append({"event": "stock_irq_exception_restore",
                                       "sp": hex(machine.reg_read(UC_ARM_REG_SP)),
                                       "saved_pc": hex(word(machine, SAVED_IRQ_PC))})
        elif pc == FASTBOOT_ENTRY:
            observed["events"].append({"event": "stock_fastboot_entry_reached",
                                       "sp": hex(machine.reg_read(UC_ARM_REG_SP)),
                                       "cpsr": hex(machine.reg_read(UC_ARM_REG_CPSR)),
                                       "product": cstring(machine, PRODUCT_VALUE, 6).decode("ascii")})
            machine.emu_stop()
        elif pc == PARSER_ERROR_EXIT:
            observed["events"].append({"event": "unexpected_parser_error_return"})
            machine.emu_stop()
        if len(observed["trace"]) > 100000:
            machine.emu_stop()

    uc.hook_add(UC_HOOK_CODE, return_code)
    put32(uc, geometry.GICC_IAR, USB_IRQ)
    geometry.inject_irq(uc)
    error = None
    try:
        uc.emu_start(geometry.IRQ_ENTRY, 0, count=3_000_000)
    except UcError as exc:
        error = str(exc)

    switches = [e for e in observed["events"] if e["event"] == "context_switch"]
    stage2 = [e for e in observed["events"] if e["event"] == "stage2_entry"]
    restores = [e for e in observed["events"] if e["event"] == "stock_irq_exception_restore"]
    entries = [e for e in observed["events"] if e["event"] == "stock_fastboot_entry_reached"]
    unexpected = [e for e in observed["events"] if e["event"] == "unexpected_parser_error_return"]
    result = {
        "label": label,
        "payload_sha256": sha256(payload),
        "parser_paint_observed": observed["painted"],
        "context_switch_count": len(switches),
        "stage2_entry_count": len(stage2),
        "stock_irq_restore_count": len(restores),
        "fastboot_entry_count": len(entries),
        "unexpected_parser_error_returns": unexpected,
        "events": observed["events"],
        "faults": observed["faults"],
        "emulator_error": error,
        "final_pc": hex(uc.reg_read(UC_ARM_REG_PC)),
        "final_sp": hex(uc.reg_read(UC_ARM_REG_SP)),
        "final_cpsr": hex(uc.reg_read(UC_ARM_REG_CPSR)),
        "saved_irq_pc": hex(word(uc, SAVED_IRQ_PC)),
        "irq_depth": word(uc, IRQ_DEPTH),
        "current_tcb": hex(word(uc, word(uc, geometry.CURRENT_INDIRECT))),
        "runq_bitmap": hex(word(uc, geometry.RUNQ_BITMAP)),
        "product": cstring(uc, PRODUCT_VALUE, 6).decode("ascii"),
        "trace_instruction_count": len(observed["trace"]),
        "trace_sha256": sha256(b"".join(struct.pack("<I", pc) for pc in observed["trace"])),
        "hook_register_writes_during_parser": observed["hook_register_writes"],
        "hook_pc_or_sp_writes_during_return": [],
        "scope": "host-only real parser/IRQ/scheduler/epilogue plus generated v12 payload",
    }
    if enforce_return_contract:
        assert error is None, result
        assert not observed["faults"] and not unexpected, result
        assert len(switches) == 2 and len(stage2) == 1, result
        assert len(restores) == 1 and len(entries) == 1, result
        assert stage2[0]["saved_irq_pc_before"] == hex(geometry.FILL_STORE), result
        assert restores[0]["saved_pc"] == hex(FASTBOOT_ENTRY), result
        assert word(uc, SAVED_IRQ_PC) == FASTBOOT_ENTRY, result
        assert word(uc, IRQ_DEPTH) == 1, result
        assert word(uc, word(uc, geometry.CURRENT_INDIRECT)) == geometry.FASTBOOT_TCB, result
        assert word(uc, geometry.RUNQ_BITMAP) == 0, result
        assert (uc.reg_read(UC_ARM_REG_PC) & ~1) == FASTBOOT_ENTRY, result
    return uc, result


def run_stock_getvar_on_post_return_state(uc, request: bytes, expected: bytes, label: str) -> dict:
    """Harness-directed named-handler call in the post-return address space."""
    # Delete return-phase hooks. No return PC/SP is changed in this function;
    # only the documented named-handler request/LR call setup is performed.
    for handle in list(uc._callbacks):
        uc.hook_del(handle)
    # A faithfully shaped real-allocation product node. Its value pointer points
    # to the exact post-return product bytes written by the v12 payload.
    put32(uc, PRODUCT_NODE + 0x0, 0)
    put32(uc, PRODUCT_NODE + 0x4, PRODUCT_KEY)
    put32(uc, PRODUCT_NODE + 0x8, PRODUCT_VALUE)
    put32(uc, PRODUCT_NODE + 0xC, 1)
    put32(uc, GETVAR_LIST_HEAD, PRODUCT_NODE)
    put32(uc, RESPONSE_STATE, 1)
    uc.mem_write(GETVAR_REQUEST, request + b"\0")

    trace = []
    stubs = []
    queue = []
    stop_reason = "instruction_limit"
    faults = []

    def invalid(machine, access, address, size, value, data):
        faults.append({"access": access, "address": hex(address), "pc": hex(machine.reg_read(UC_ARM_REG_PC))})
        machine.emu_stop()
        return False

    def code(machine, address, size, data):
        nonlocal stop_reason
        pc = address & ~1
        trace.append(pc)
        if pc == stock.USB_QUEUE:
            stop_reason = "usb_queue_entry_capture_boundary"
            queue.append({"address": hex(pc), "buffer": hex(machine.reg_read(UC_ARM_REG_R0)),
                          "length": machine.reg_read(UC_ARM_REG_R1),
                          "bytes": cstring(machine, machine.reg_read(UC_ARM_REG_R0)).decode("ascii")})
            machine.emu_stop()
        elif pc == stock.UNLOCK_STATE_QUERY:
            stubs.append({"address": hex(pc), "modeled_return": 1,
                          "reason": "external platform visibility state"})
            machine.reg_write(UC_ARM_REG_R0, 1)
            machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))
        elif pc == (POST_RETURN_SENTINEL & ~1):
            stop_reason = "handler_returned_without_queue"
            machine.emu_stop()
        if len(trace) > 20000:
            machine.emu_stop()

    uc.hook_add(UC_HOOK_MEM_INVALID, invalid)
    uc.hook_add(UC_HOOK_CODE, code)
    uc.reg_write(UC_ARM_REG_SP, POST_RETURN_STACK)
    uc.reg_write(UC_ARM_REG_R0, GETVAR_REQUEST)
    uc.reg_write(UC_ARM_REG_LR, POST_RETURN_SENTINEL)
    error = None
    try:
        uc.emu_start(stock.HANDLER, POST_RETURN_SENTINEL + 0x1000, count=20000)
    except UcError as exc:
        error = str(exc)
        stop_reason = "unicorn_error"
    observed = queue[0]["bytes"].encode("ascii") if queue else None
    required = {stock.HANDLER & ~1, stock.COMPARE, stock.OKAY_HELPER,
                stock.RESPONSE_COMMON, stock.SNPRINTF_WRAPPER,
                stock.FORMAT_CORE, stock.STRLEN}
    result = {
        "label": label, "request": request.decode("ascii"),
        "handler_invocation": "harness-directed after payload return; not payload-dispatched USB",
        "product_at_handler_entry": cstring(uc, PRODUCT_VALUE, 6).decode("ascii"),
        "node_value_pointer": hex(word(uc, PRODUCT_NODE + 8)),
        "stop_reason": stop_reason, "error": error, "faults": faults,
        "observed_response_body": observed.decode("ascii") if observed is not None else None,
        "expected_response_body": expected.decode("ascii"),
        "response_match": observed == expected,
        "queue_entry_capture": queue, "stubs": stubs,
        "required_stock_addresses_executed": [hex(x) for x in sorted(required.intersection(trace))],
        "required_stock_addresses_missing": [hex(x) for x in sorted(required - set(trace))],
        "trace_instruction_count": len(trace),
        "trace_sha256": sha256(b"".join(struct.pack("<I", pc) for pc in trace)),
        "usb_transport_executed": False,
        "physical_command_round_trip": False,
    }
    assert error is None and not faults, result
    assert stop_reason == "usb_queue_entry_capture_boundary", result
    assert observed == expected, result
    assert not result["required_stock_addresses_missing"], result
    assert word(uc, PRODUCT_NODE + 8) == PRODUCT_VALUE, result
    return result


def run_return_store_negative_control(positive_payload: bytes) -> dict:
    """Replace only the saved-PC store with a branch to payload return_fail."""
    payload = bytearray(positive_payload)
    assert len(payload) == 244
    assert payload[0xC6:0xC8] == bytes.fromhex("8a65")  # str r2, [r1, #0x58]
    # b.n from 0x44fff126 to return_fail 0x44fff130: imm11 = 3.
    payload[0xC6:0xC8] = bytes.fromhex("03e0")
    assert len(payload) == len(positive_payload)
    assert [i for i, pair in enumerate(zip(positive_payload, payload)) if pair[0] != pair[1]] == [0xC6, 0xC7]
    _, result = run_return_phase(bytes(payload), "return_store_removed_negative",
                                 enforce_return_contract=False)
    result["mutation"] = "str r2,[r1,#0x58] -> b.n return_fail; only offsets 0xc6/0xc7"
    result["mutated_payload_sha256"] = sha256(bytes(payload))
    assert result["emulator_error"] is None and not result["faults"], result
    assert result["stage2_entry_count"] == 1, result
    assert result["context_switch_count"] == 1, result
    assert result["stock_irq_restore_count"] == 0, result
    assert result["fastboot_entry_count"] == 0, result
    assert result["product"] == "LIDAT", result  # write still occurred
    assert result["runq_bitmap"] == "0x0", result  # queue repair still occurred
    assert result["saved_irq_pc"] == hex(geometry.FILL_STORE), result
    assert result["final_pc"] == "0x44fff130", result
    result["negative_control_pass"] = True
    return result


def main() -> None:
    artifacts = check_artifacts()
    manifest = artifacts["manifest"]
    cases = []
    machines = {}
    for name, expected_product, expected_response in [
        ("positive_lidat", "LIDAT", b"OKAYLIDAT"),
        ("negative_lidar", "LIDAR", b"OKAYLIDAR"),
    ]:
        payload = Path(manifest["cases"][name]["stage2_path"]).read_bytes()
        uc, return_result = run_return_phase(payload, name)
        assert return_result["product"] == expected_product, return_result
        machines[name] = uc
        response = run_stock_getvar_on_post_return_state(uc, b"product", expected_response, name)
        cases.append({"name": name, "return_phase": return_result, "stock_getvar_phase": response})
    # Nonmatching-name control uses the already mutated positive post-return state.
    mismatch = run_stock_getvar_on_post_return_state(machines["positive_lidat"], b"not_product", b"OKAY", "positive_mismatched_name")
    positive_payload = Path(manifest["cases"]["positive_lidat"]["stage2_path"]).read_bytes()
    return_negative = run_return_store_negative_control(positive_payload)
    report = {
        "verifier": Path(__file__).name,
        "verifier_sha256": sha256(Path(__file__).read_bytes()),
        "verdict": "PASS",
        "scope": "HOST-ONLY: v12 payload write/return plus harness-directed stock named-getvar formatting on post-return memory",
        "artifacts": artifacts,
        "matched_cases": cases,
        "mismatched_name_control": mismatch,
        "return_store_negative_control": return_negative,
        "matched_response_distinction": cases[0]["stock_getvar_phase"]["observed_response_body"] != cases[1]["stock_getvar_phase"]["observed_response_body"],
        "physical_execution_proved": False,
        "hardware_sent": False,
        "hardware_readiness": "NOT ESTABLISHED: host model only; physical timing/stack aliasing/USB behavior unverified",
        "limitations": [
            "Phase B handler entry and request/LR setup are harness-directed; v12 is not claimed to issue a USB getvar command.",
            "Responses are captured at real USB queue-function entry 0x41e1ccb4; USB transport/callback completion is not executed in Phase B.",
            "The stock queue-entry capture is sufficient for formatted-body comparison only.",
            "Exact stack aliasing and interrupt timing are host-fixture observations, not physical-silicon verification.",
            "No device command, flash, fastboot payload, or other hardware I/O was performed.",
        ],
    }
    assert report["matched_response_distinction"]
    output = json.dumps(report, indent=2, sort_keys=True) + "\nPRODUCT_ORACLE_V12_HOST_PASS\n"
    destination = GENERATED / "product-oracle-v12-verification.json"
    destination.write_text(output)
    print(output, end="")
    print(f"PRODUCT_ORACLE_V12_REPORT={destination}")


if __name__ == "__main__":
    main()
