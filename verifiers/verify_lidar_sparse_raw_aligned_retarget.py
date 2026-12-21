#!/usr/bin/env python3
"""Pin a sector-aligned sparse RAW retarget with decoupled lengths.

Host-only. This verifies parser arithmetic and computes the destination against
the hash-pinned synthetic GPT. It does not authorize or perform a device write.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

BASE = 0x41E00000
MASK = 0xFFFFFFFF
SECTOR_SIZE = 0x200
USER_SECTORS = 0xE90000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
GPT = Path(__file__).with_name("generated") / "stage1-expdb-as-unlock-gpt-34sectors.bin"
OUT = Path(__file__).with_name("generated") / "lidar-sparse-raw-aligned-retarget.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
GPT_SHA256 = "3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503"


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def require(blob: bytes, start: int, expected_hex: str, label: str) -> None:
    expected = bytes.fromhex(expected_hex)
    actual = cut(blob, start, start + len(expected))
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def alloc_request(block_size: int) -> int:
    return ((block_size + 0x3F) & MASK) & ~0x3F


def gpt_partitions(blob: bytes) -> list[dict[str, int | str]]:
    assert len(blob) == 34 * SECTOR_SIZE
    assert blob[SECTOR_SIZE : SECTOR_SIZE + 8] == b"EFI PART"
    entries_lba = struct.unpack_from("<Q", blob, SECTOR_SIZE + 72)[0]
    count, size = struct.unpack_from("<II", blob, SECTOR_SIZE + 80)
    parts: list[dict[str, int | str]] = []
    for index in range(count):
        entry_start = entries_lba * SECTOR_SIZE + index * size
        entry = blob[entry_start : entry_start + size]
        if entry[:16] == b"\0" * 16:
            continue
        first_lba, last_lba = struct.unpack_from("<QQ", entry, 32)
        parts.append(
            {
                "index": index,
                "name": entry[56:128].decode("utf-16le").split("\0", 1)[0],
                "first_lba": first_lba,
                "last_lba": last_lba,
                "start": first_lba * SECTOR_SIZE,
                "end": (last_lba + 1) * SECTOR_SIZE,
            }
        )
    return parts


def main() -> None:
    lk = LK.read_bytes()
    gpt = GPT.read_bytes()
    assert hashlib.sha256(lk).hexdigest() == LK_SHA256
    assert hashlib.sha256(gpt).hexdigest() == GPT_SHA256

    # RAW validates total_sz against the low-32-bit block product, forwards that
    # product as its callback byte count, and requires an exact callback return.
    require(lk, 0x41E1E258, "e16872680c28a8f54a4988bfa0f10c03a9f1c10c88bfff1801fb02fa", "chunk low-product and dispatch")
    require(lk, 0x41E1E298, "b2685044824202d05c48784445e7", "RAW total-size validation")
    require(lk, 0x41E1E2A6, "dde9048952460f98e1fb05896943cde9088900f08efa", "RAW offset and length setup")
    require(lk, 0x41E1E2BC, "002352469946cde9022300970a98dde90823f5f795fc", "RAW callback arguments")
    require(lk, 0x41E1E2D2, "494508bf504552d0", "RAW exact return gate")
    require(lk, 0x41E1E22E, "0e98294600f0d1fa76682e44079d0135079535463e46", "DONT_CARE cursor and count update")
    require(lk, 0x41E13BFC, "f7b504460a9d16461f4605f03df90095324601943b4608994469a047c11703b0f0bd", "block-write wrapper")

    parts = gpt_partitions(gpt)
    unlock = next(part for part in parts if part["name"] == "unlock")
    misc = next(part for part in parts if part["name"] == "misc")

    # B=1 makes storage offsets and RAW lengths independently selectable in
    # bytes. Skipping exactly the nominal partition span lands on the next GPT
    # boundary, while a 0x200-block RAW chunk requests one aligned sector.
    block_size = 1
    leading_blocks = int(unlock["end"]) - int(unlock["start"])
    raw_blocks = SECTOR_SIZE
    compensation_blocks = (-leading_blocks - raw_blocks) & MASK
    write_length = (block_size * raw_blocks) & MASK
    byte_offset = int(unlock["start"]) + block_size * leading_blocks
    end_offset = byte_offset + write_length

    assert leading_blocks == 0xA00000
    assert raw_blocks == 0x200
    assert compensation_blocks == 0xFF5FFE00
    assert alloc_request(block_size) == 0x40
    assert write_length == SECTOR_SIZE
    assert (leading_blocks + raw_blocks + compensation_blocks) & MASK == 0
    assert byte_offset == int(unlock["end"]) == int(misc["start"]) == 0x1900000
    assert byte_offset % SECTOR_SIZE == 0
    assert end_offset <= int(misc["end"])
    assert (end_offset - 1) // SECTOR_SIZE < USER_SECTORS

    # Three chunks, no FILL: skip to the boundary, emit one RAW sector, and
    # compensate the low-32-bit final block count back to header total_blks=0.
    candidate = struct.pack(
        "<IHHHHIIII"
        "HHII"
        "HHII"
        "512s"
        "HHII",
        0xED26FF3A,
        1,
        0,
        28,
        12,
        block_size,
        0,
        3,
        0,
        0xCAC3,
        0,
        leading_blocks,
        12,
        0xCAC1,
        0,
        raw_blocks,
        12 + write_length,
        b"A" * write_length,
        0xCAC3,
        0,
        compensation_blocks,
        12,
    )
    assert len(candidate) == 576

    report = {
        "classification": "host-only shipped-byte and modular-arithmetic verification",
        "lk_sha256": LK_SHA256,
        "gpt_sha256": GPT_SHA256,
        "candidate": {
            "blk_sz": hex(block_size),
            "allocation_request": hex(alloc_request(block_size)),
            "chunks": [
                {"type": "DONT_CARE", "chunk_sz": hex(leading_blocks), "storage_bytes": 0},
                {"type": "RAW", "chunk_sz": hex(raw_blocks), "storage_bytes": hex(write_length)},
                {"type": "DONT_CARE", "chunk_sz": hex(compensation_blocks), "storage_bytes": 0},
            ],
            "final_block_count_low32": hex((leading_blocks + raw_blocks + compensation_blocks) & MASK),
            "ram_fill_bytes": 0,
            "raw_callback_bytes": hex(write_length),
            "candidate_file_bytes": len(candidate),
        },
        "retarget": {
            "nominal_partition": "unlock",
            "nominal_partition_start": hex(int(unlock["start"])),
            "nominal_partition_end": hex(int(unlock["end"])),
            "byte_offset": hex(byte_offset),
            "write_end_exclusive": hex(end_offset),
            "first_sector": hex(byte_offset // SECTOR_SIZE),
            "last_sector": hex((end_offset - 1) // SECTOR_SIZE),
            "offset_mod_sector": hex(byte_offset % SECTOR_SIZE),
            "landed_gpt_partition": str(misc["name"]),
            "at_next_partition_boundary": True,
            "outside_unlock_partition": True,
            "within_attested_user_capacity": True,
        },
        "verdict": {
            "allocation_fill_write_lengths_decoupled": True,
            "sector_aligned_storage_retarget_found": True,
            "physical_write_success_proved": False,
            "control_transfer_proved": False,
            "small_fill_failure_explained": False,
            "device_probe_justified": False,
        },
        "bounded_conclusion": (
            "The shipped sparse RAW arithmetic admits a sector-aligned, in-capacity retarget with a "
            "small write. With blk_sz 1, the scratch allocation request is 0x40, no FILL chunk executes, "
            "and a 0xa00000-block DONT_CARE advances from the synthetic unlock start to its exact end. "
            "A RAW chunk of 0x200 blocks requests 0x200 callback bytes at byte offset 0x1900000, the "
            "hash-pinned misc partition start; a final DONT_CARE restores the parser's low-32-bit block "
            "count to zero. This proves parser-level aligned retargeting only. It does not establish that "
            "the lower device stack accepts the write, does not identify a control-transfer consumer, and "
            "does not explain the previously rejected 1 MiB/2 MiB FILL writes. No device operation is "
            "justified by this host-only result."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_SPARSE_RAW_ALIGNED_RETARGET_PASS report={OUT}")


if __name__ == "__main__":
    main()
