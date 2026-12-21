#!/usr/bin/env python3
"""Pin sparse-size dataflow and the initialized lower eMMC write chain.

Host-only. This verifies shipped bytes and arithmetic; it does not identify the
physical controller error observed on the device.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
GPT = Path(__file__).with_name("generated") / "stage1-expdb-as-unlock-gpt-34sectors.bin"
OUT = Path(__file__).with_name("generated") / "lidar-sparse-dataflow-and-lower-write.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
GPT_SHA256 = "3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503"


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def require(blob: bytes, start: int, expected_hex: str, label: str) -> None:
    expected = bytes.fromhex(expected_hex)
    actual = cut(blob, start, start + len(expected))
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def u32(blob: bytes, address: int) -> int:
    return struct.unpack_from("<I", blob, address - BASE)[0]


def s32(blob: bytes, address: int) -> int:
    return struct.unpack_from("<i", blob, address - BASE)[0]


def pic(blob: bytes, pool: int, add_pc: int) -> int:
    return (s32(blob, pool) + add_pc) & 0xFFFFFFFF


def alloc_request(block_size: int) -> int:
    return ((block_size + 0x3F) & 0xFFFFFFFF) & ~0x3F


def fill_extent(block_size: int) -> int:
    return block_size & ~3


def fill_callback_count(block_size: int, chunk_blocks: int) -> int | None:
    if block_size == 0:
        return None
    product = (block_size * chunk_blocks) & 0xFFFFFFFF
    return product // block_size


def gpt_unlock(blob: bytes) -> dict[str, int | str]:
    assert len(blob) == 34 * 512 and blob[512:520] == b"EFI PART"
    entries_lba = struct.unpack_from("<Q", blob, 512 + 72)[0]
    count, size = struct.unpack_from("<II", blob, 512 + 80)
    start = entries_lba * 512
    for index in range(count):
        entry = blob[start + index * size : start + (index + 1) * size]
        name = entry[56:128].decode("utf-16le").split("\0", 1)[0]
        if name == "unlock":
            first_lba, last_lba = struct.unpack_from("<QQ", entry, 32)
            return {
                "index": index,
                "name": name,
                "first_lba": first_lba,
                "last_lba": last_lba,
                "bytes": (last_lba - first_lba + 1) * 512,
            }
    raise AssertionError("unlock GPT entry not found")


def main() -> None:
    lk = LK.read_bytes()
    gpt = GPT.read_bytes()
    assert hashlib.sha256(lk).hexdigest() == LK_SHA256
    assert hashlib.sha256(gpt).hexdigest() == GPT_SHA256

    # One header field supplies three distinct arithmetic paths.
    require(lk, 0x41E1E1F2, "e16840203f3121f03f0100f0e5ff8346", "allocation dataflow")
    require(lk, 0x41E1E258, "e16872680c28a8f54a4988bfa0f10c03a9f1c10c88bfff1801fb02fa", "chunk product")
    require(lk, 0x41E1E308, "e6685046d7f80080d946314603f01efc26f003010beb0103994502d0", "FILL extent setup")
    require(lk, 0x41E1E330, "b5422ed0e268dde9", "FILL callback-loop entry")
    require(lk, 0x41E1E334, "e268dde90489cdf800b00292cdf80ca0", "FILL callback count forwarding")
    require(lk, 0x41E1E344, "e2fb05890a9842464b46f5f755fc", "offset and write call")
    require(lk, 0x41E1E358, "414508bf904202d0", "exact callback return gate")
    require(lk, 0x41E13BFC, "f7b504460a9d16461f4605f03df90095324601943b4608994469a047c11703b0f0bd", "write wrapper")

    # Runtime registration resolves the callbacks that looked dynamic at parser level.
    require(lk, 0x41E18E00, "216911b9184a7a442261636913b9174878446061a16911b9154a7a44a261", "block-device callback installation")
    assert pic(lk, 0x41E18E6C, 0x41E18E14) == 0x41E18905
    assert pic(lk, 0x41E18E74, 0x41E18E2C) == 0x41E3B170
    assert pic(lk, 0x41E18E78, 0x41E18E3A) == 0x41E3B16C
    assert u32(lk, 0x41E33944) == 0x41E17A13
    assert u32(lk, 0x41E33B74) == 0x41E15709

    # Byte writer and lower wrappers: aligned input bypasses bounce allocation;
    # any lower error collapses to -1 sectors and then -5 bytes.
    require(lk, 0x41E17A12, "f8b5144607460e461d460698fff7a7ff3846314622462b46fff701fa00280cbf20464ff0ff30f8bd", "lower sector wrapper")
    require(lk, 0x41E16E5C, "580adbf8041000fb0af78f426bd8", "start-sector capacity check")
    require(lk, 0x41E16EE8, "2046029942462b46e66fb04780b9", "controller callback")
    require(lk, 0x41E18A60, "ab07814648d0", "aligned direct-write selection")
    require(lk, 0x41E18AF8, "1d98494642462b4600900598a76eb847", "aligned direct-write call")
    require(lk, 0x41E18B08, "4045edd1", "lower exact-sector-count gate")
    require(lk, 0x41E18AE8, "6ff00400", "byte-writer error collapse to -5")
    require(lk, 0x41E18B92, "1c9813b0bde8f08f", "byte-writer successful byte-count return")

    unlock = gpt_unlock(gpt)
    assert unlock == {
        "index": 6,
        "name": "unlock",
        "first_lba": 30720,
        "last_lba": 51199,
        "bytes": 10 * 1024 * 1024,
    }

    cases = []
    for block_size in (0x100000, 0x200000, 0xFFFFFFC1):
        count = fill_callback_count(block_size, 1)
        cases.append(
            {
                "block_size": hex(block_size),
                "allocation_request": hex(alloc_request(block_size)),
                "fill_extent": hex(fill_extent(block_size)),
                "fill_callbacks_for_chunk_blocks_1": count,
                "per_callback_write_bytes": hex(block_size),
                "callback_can_pass_signed_exact_gate": block_size < 0x80000000,
            }
        )
    assert cases[0]["allocation_request"] == "0x100000"
    assert cases[1]["allocation_request"] == "0x200000"
    assert cases[2]["allocation_request"] == "0x0"
    assert cases[2]["callback_can_pass_signed_exact_gate"] is False

    ordinary = [
        {"chunk_blocks": c, "callbacks": fill_callback_count(0x1000, c)}
        for c in (0, 1, 2, 3)
    ]
    assert ordinary == [
        {"chunk_blocks": 0, "callbacks": 0},
        {"chunk_blocks": 1, "callbacks": 1},
        {"chunk_blocks": 2, "callbacks": 2},
        {"chunk_blocks": 3, "callbacks": 3},
    ]

    report = {
        "classification": "host-only shipped-byte and arithmetic verification",
        "lk_sha256": LK_SHA256,
        "gpt_sha256": GPT_SHA256,
        "sparse_fill_dataflow": {
            "allocation": "A = ((B + 0x3f) mod 2^32) & ~0x3f",
            "fill_extent": "F = B & ~3",
            "low_product": "P = (B * chunk_blocks) mod 2^32",
            "callback_count_nonzero_B": "Q = floor(P / B)",
            "per_callback_write_bytes": "B",
            "ordinary_chunk_block_cases": ordinary,
            "lever_cases": cases,
            "bounded_conclusion": (
                "Allocation size, FILL extent, and per-callback write length share header blk_sz B. "
                "Chunk blocks can vary callback repetition and aggregate storage traffic, but not "
                "the allocation request, FILL destination/extent, or each callback's byte count."
            ),
        },
        "lower_write_chain": {
            "singleton_pointer_cell": "0x41e3b170",
            "retained_fallback_pointer_cell": "0x41e3b16c",
            "byte_write_callback": "0x41e18905",
            "sector_write_wrapper": "0x41e17a13",
            "controller_dispatch": "0x41e16e30",
            "controller_write_callback": "0x41e15709",
            "selector": "GPT entry+8; current user-region value 8",
            "aligned_small_buffer": "0x41e67200; direct path, no bounce allocation",
            "one_mib": {"start_lba": 30720, "sector_count": 2048, "last_lba": 32767},
            "two_mib": {"start_lba": 30720, "sector_count": 4096, "last_lba": 34815},
            "both_fit_unlock_gpt_entry": True,
            "capacity_check": "starting sector only against runtime card capacity",
            "error_collapse": "controller/status/capacity error -> nonzero -> -1 sectors -> -5 bytes -> sparse failure",
            "physical_failure_cause_established": False,
        },
        "bounded_conclusion": (
            "The 1 MiB and 2 MiB requests are sector aligned, use an aligned direct buffer, and fit "
            "the current 10 MiB GPT entry. Static code has no deterministic size/GPT rejection for "
            "them. Their identical device-visible error is an outer collapse of a lower runtime "
            "capacity, region-state, controller-command, FIFO-transfer, stop, or status failure; "
            "the available run records do not identify which branch fired."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_SPARSE_DATAFLOW_AND_LOWER_WRITE_PASS report={OUT}")


if __name__ == "__main__":
    main()
