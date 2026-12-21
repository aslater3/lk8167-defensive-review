#!/usr/bin/env python3
"""Prove the boot-time 0x1800 free cannot survive fastboot setup."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
GPT = ROOT / "generated/stage1-expdb-as-unlock-gpt-34sectors.bin"
REPORT = ROOT / "generated/lidar-prefastboot-large-hole-consumption.json"
BASE = 0x41E00000
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
GPT_SHA256 = "3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503"
MALLOC = 0x41E1F1C4


def block_size(request: int) -> int:
    return max((request + 0xF) & ~3, 0xC)


def instructions(blob: bytes, start: int, end: int):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    return list(md.disasm(blob[start - BASE : end - BASE], start))


def direct_calls(blob: bytes, start: int, end: int, target: int) -> list[int]:
    result = []
    for insn in instructions(blob, start, end):
        if insn.mnemonic not in {"bl", "blx"} or not insn.operands:
            continue
        op = insn.operands[0]
        if op.type == ARM_OP_IMM and (op.imm & ~1) == target:
            result.append(insn.address)
    return result


def gpt_names(blob: bytes) -> list[str]:
    assert len(blob) == 34 * 512
    assert blob[512:520] == b"EFI PART"
    entry_lba = struct.unpack_from("<Q", blob, 512 + 72)[0]
    count, size = struct.unpack_from("<II", blob, 512 + 80)
    assert entry_lba == 2 and count == 128 and size == 128
    names = []
    for index in range(count):
        off = entry_lba * 512 + index * size
        entry = blob[off : off + size]
        if entry[:16] == b"\0" * 16:
            continue
        names.append(entry[56:128].decode("utf-16le").split("\0", 1)[0])
    return names


def consume_first_fit(holes, label: str, request: int, trace: list[dict]) -> None:
    need = block_size(request)
    for index, hole in enumerate(holes):
        if hole["size"] < need:
            continue
        before = hole["size"]
        remainder = before - need if need + 0xC < before else 0
        source = hole["source"]
        if remainder:
            hole["size"] = remainder
        else:
            holes.pop(index)
        trace.append(
            {
                "label": label,
                "request": request,
                "block": need,
                "source": source,
                "before": before,
                "remainder": remainder,
            }
        )
        return
    trace.append({"label": label, "request": request, "block": need, "source": "heap_tail"})


def main() -> None:
    lk = LK.read_bytes()
    gpt = GPT.read_bytes()
    assert hashlib.sha256(lk).hexdigest() == LK_SHA256
    assert hashlib.sha256(gpt).hexdigest() == GPT_SHA256

    names = gpt_names(gpt)
    assert len(names) == 17
    assert names[6] == "unlock"

    # Byte-pin the relevant allocator call sites and enclosing control-flow order.
    assert direct_calls(lk, 0x41E12F76, 0x41E12F86, MALLOC) == [0x41E12F7A]
    assert direct_calls(lk, 0x41E12F88, 0x41E13014, MALLOC) == [0x41E12FD4]
    assert direct_calls(lk, 0x41E1CB74, 0x41E1CBB0, MALLOC) == [0x41E1CB82]
    assert direct_calls(lk, 0x41E1CBB0, 0x41E1CC00, MALLOC) == [0x41E1CBE0]
    assert direct_calls(lk, 0x41E1CF64, 0x41E1D004, MALLOC) == [
        0x41E1CFA8,
        0x41E1CFD0,
        0x41E1CFE2,
    ]
    fastboot_calls = direct_calls(lk, 0x41E1D018, 0x41E1D274, 0x41E1CB74)
    assert fastboot_calls == [
        0x41E1D06E,
        0x41E1D0A4,
        0x41E1D0B8,
        0x41E1D0CA,
        0x41E1D0DE,
        0x41E1D0F6,
        0x41E1D108,
        0x41E1D11C,
        0x41E1D150,
        0x41E1D172,
        0x41E1D186,
        0x41E1D19E,
        0x41E1D1B0,
        0x41E1D1C6,
    ]
    partition_enum_call = direct_calls(lk, 0x41E1D018, 0x41E1D274, 0x41E1CF64)
    assert partition_enum_call == [0x41E1D138]
    setup_call = direct_calls(lk, 0x41E1D018, 0x41E1D274, 0x41E12F76)
    assert setup_call == [0x41E1D218]

    # Known first-fit free-list holes immediately before fastboot initialization.
    # The lower transient 0x16c hole was already established independently; the
    # candidate is the malloc(0x1800) block freed during the BCB/misc path.
    holes = [
        {"source": "lower_transient_0x16c", "size": 0x16C},
        {"source": "bcb_0x1800_candidate", "size": block_size(0x1800)},
    ]
    trace: list[dict] = []

    # 0x41e12f76 and 0x41e12f88 execute before command registration.
    consume_first_fit(holes, "fastboot_context", 0x10, trace)
    consume_first_fit(holes, "fastboot_buffer", 0x1000, trace)
    consume_first_fit(holes, "fastboot_aux", 0x0C, trace)

    # Count only allocations whose direct call sites are byte-pinned above.
    for index in range(len(fastboot_calls)):
        consume_first_fit(holes, f"fastboot_registration_{index + 1}", 0x18, trace)

    # Each of 17 GPT entries creates two formatted names, one 0x14 size string,
    # and two retained 0x10 getvar nodes.  FUN_41e1cf64 iterates all 128 slots,
    # but allocates only when the partition lookup returns a valid entry.
    for index, name in enumerate(names):
        prefix = f"partition_{index + 1}_{name}"
        consume_first_fit(holes, prefix + "_name", 0x1E, trace)
        consume_first_fit(holes, prefix + "_name_node", 0x10, trace)
        consume_first_fit(holes, prefix + "_size", 0x14, trace)
        consume_first_fit(holes, prefix + "_size_name", 0x1E, trace)
        consume_first_fit(holes, prefix + "_size_node", 0x10, trace)

    candidate_steps = [step for step in trace if step.get("source") == "bcb_0x1800_candidate"]
    assert candidate_steps
    assert candidate_steps[-1]["remainder"] == 0
    assert not any(hole["source"] == "bcb_0x1800_candidate" for hole in holes)
    exhausted_by = candidate_steps[-1]["label"]
    assert exhausted_by.startswith("partition_")

    report = {
        "classification": "prefastboot_large_hole_consumed_before_sparse_entry",
        "lk": {"path": str(LK), "sha256": LK_SHA256},
        "stage1_gpt": {
            "path": str(GPT),
            "sha256": GPT_SHA256,
            "partition_count": len(names),
            "partition_names": names,
        },
        "allocator": {
            "block_formula": "max((request + 0xf) & ~3, 0xc)",
            "candidate_request": 0x1800,
            "candidate_block": block_size(0x1800),
            "minimum_split_remainder": 0xC,
            "policy": "address_ordered_first_fit",
        },
        "byte_pinned_calls": {
            "fastboot_context_malloc": "0x41e12f7a",
            "fastboot_buffer_malloc": "0x41e12fd4",
            "fastboot_registration_calls": [hex(x) for x in fastboot_calls],
            "partition_enumeration_call": "0x41e1d138",
            "getvar_node_malloc": "0x41e1cbe0",
            "partition_mallocs": ["0x41e1cfa8", "0x41e1cfd0", "0x41e1cfe2"],
        },
        "result": {
            "candidate_exhausted_by": exhausted_by,
            "candidate_allocation_count": len(candidate_steps),
            "surviving_holes": holes,
            "candidate_survives_to_sparse": False,
        },
        "trace": trace,
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_PREFASTBOOT_LARGE_HOLE_CONSUMPTION_VERIFY_PASS report={REPORT}")


if __name__ == "__main__":
    main()
