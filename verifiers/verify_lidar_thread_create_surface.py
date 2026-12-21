#!/usr/bin/env python3
"""Byte-pin the full thread-creation surface in the LIDAR LK image.

Host-only bounded check for asynchronous heap mutators. It inventories every
resolved direct thread_create call, identifies the sole indirect call in the
boot init path, and pins the complete static app descriptor table consumed by
that call. It does not prove the absence of arbitrary computed callers.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
BASE = 0x41E00000
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
OUT = Path(__file__).with_name("generated") / "lidar-thread-create-surface.json"
THREAD_CREATE = 0x41E1A0C0
APP_INIT = 0x41E1A898
APP_TABLE_START = 0x41E2F524
APP_TABLE_END = 0x41E2F534
EXPECTED_DIRECT_SITES = [0x41E19D5C, 0x41E19F4E, 0x41E1A8FC, 0x41E1D23E]
EXPECTED_SITE_BYTES_SHA256 = "4f0beb9e6a37fc24e6eecf3cce292d970204324bf69bb0dffe03e5f5ff66bc74"


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def direct_calls(blob: bytes, target: int) -> list[dict[str, object]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    rows = []
    for offset in range(0, len(blob) - 4, 2):
        address = BASE + offset
        decoded = list(md.disasm(blob[offset : offset + 4], address, count=1))
        if not decoded or decoded[0].address != address or decoded[0].size != 4:
            continue
        insn = decoded[0]
        if (
            insn.mnemonic in ("bl", "blx")
            and insn.operands
            and insn.operands[0].type == ARM_OP_IMM
            and (insn.operands[0].imm & ~1) == target
        ):
            rows.append({
                "site": address,
                "bytes": blob[offset : offset + 4].hex(),
                "instruction": f"{insn.mnemonic} {insn.op_str}",
            })
    return rows


def c_string(blob: bytes, address: int) -> str:
    offset = address - BASE
    end = blob.find(b"\0", offset, offset + 64)
    assert end > offset
    raw = blob[offset:end]
    assert all(0x20 <= byte < 0x7F for byte in raw)
    return raw.decode("ascii")


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_LK_SHA256

    calls = direct_calls(blob, THREAD_CREATE)
    assert [row["site"] for row in calls] == EXPECTED_DIRECT_SITES
    site_bytes = b"".join(bytes.fromhex(str(row["bytes"])) for row in calls)
    site_hash = hashlib.sha256(site_bytes).hexdigest()
    if EXPECTED_SITE_BYTES_SHA256:
        assert site_hash == EXPECTED_SITE_BYTES_SHA256

    # app_init walks fixed 16-byte descriptors: name, entry, flags, reserved.
    app_body = cut(blob, APP_INIT, 0x41E1A910)
    assert hashlib.sha256(app_body).hexdigest() == "7b3c0b511003e8cc44c778feab6d7ca46c6b8800f337b2a033a29f88a79a120f"
    assert cut(blob, 0x41E1A8B2, 0x41E1A8BA).hex() == "696809b128468847"
    assert cut(blob, 0x41E1A8F8, 0x41E1A906).hex() == "2a461023fff7e0fb08b1fff79ffc"

    table = cut(blob, APP_TABLE_START, APP_TABLE_END)
    assert len(table) == 16
    name_ptr, entry_ptr, flags, reserved = struct.unpack("<IIII", table)
    assert name_ptr == 0x41E2D358
    assert entry_ptr == 0x41E1C715
    assert flags == 0 and reserved == 0
    name = c_string(blob, name_ptr)
    assert name == "mt_boot"

    # Direct sites: deferred worker, bootstrap2, mt_boot, fastboot. The sole
    # dynamic app descriptor resolves to mt_boot, so no hidden app/thread entry
    # exists in the complete table range.
    roles = {
        0x41E19D5C: "deferred_worker",
        0x41E19F4E: "bootstrap2",
        0x41E1A8FC: "app_descriptor_mt_boot",
        0x41E1D23E: "fastboot",
    }
    for row in calls:
        row["role"] = roles[int(row["site"])]
        row["site"] = hex(int(row["site"]))

    report = {
        "lk_sha256": EXPECTED_LK_SHA256,
        "thread_create": hex(THREAD_CREATE),
        "direct_call_count": len(calls),
        "direct_calls": calls,
        "site_bytes_sha256": site_hash,
        "app_init": {
            "entry": hex(APP_INIT),
            "body_sha256": "7b3c0b511003e8cc44c778feab6d7ca46c6b8800f337b2a033a29f88a79a120f",
            "indirect_entry_call": "0x41e1a8b8: blx r1",
            "descriptor_table_range": [hex(APP_TABLE_START), hex(APP_TABLE_END)],
            "descriptor_count": 1,
            "descriptors": [{
                "address": hex(APP_TABLE_START),
                "name_pointer": hex(name_ptr),
                "name": name,
                "entry_pointer": hex(entry_ptr),
                "flags": flags,
                "reserved": reserved,
            }],
        },
        "verdict": {
            "additional_static_app_thread_descriptor_found": False,
            "additional_resolved_direct_thread_creator_found": False,
            "new_steady_fastboot_asynchronous_heap_mutator_found": False,
            "selected_control_target_found": False,
            "physical_execution_proved": False,
        },
        "bounded_conclusion": (
            "The exact LK image has four decoded direct thread_create sites: deferred worker, "
            "bootstrap2, mt_boot, and fastboot. The boot app walker contains one indirect entry "
            "call, but its complete fixed descriptor table has one entry only, mt_boot. Existing "
            "lifetime evidence already accounts for all four threads. This closes the unresolved "
            "static app-descriptor/thread-creation candidate as an additional asynchronous heap "
            "mutator during steady flash:unlock processing. Arbitrary computed callers outside "
            "decoded direct branches and this complete descriptor table remain out of scope."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_THREAD_CREATE_SURFACE_PASS")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
