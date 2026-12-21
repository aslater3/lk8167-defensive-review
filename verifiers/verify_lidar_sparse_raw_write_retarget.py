#!/usr/bin/env python3
"""Pin a sparse RAW path that separates allocation, RAM FILL, and write size.

Host-only. This verifies parser arithmetic and computes the target against the
hash-pinned synthetic GPT. It does not authorize or perform a device write.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

BASE = 0x41E00000
MASK = 0xFFFFFFFF
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
GPT = Path(__file__).with_name("generated") / "stage1-expdb-as-unlock-gpt-34sectors.bin"
OUT = Path(__file__).with_name("generated") / "lidar-sparse-raw-write-retarget.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
GPT_SHA256 = "3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503"
USER_SECTORS = 0xE90000
SECTOR_SIZE = 0x200


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def require(blob: bytes, start: int, expected_hex: str, label: str) -> None:
    expected = bytes.fromhex(expected_hex)
    actual = cut(blob, start, start + len(expected))
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def alloc_request(block_size: int) -> int:
    return ((block_size + 0x3F) & MASK) & ~0x3F


def gpt_partitions(blob: bytes) -> list[dict[str, int | str]]:
    assert len(blob) == 34 * SECTOR_SIZE and blob[SECTOR_SIZE : SECTOR_SIZE + 8] == b"EFI PART"
    entries_lba = struct.unpack_from("<Q", blob, SECTOR_SIZE + 72)[0]
    count, size = struct.unpack_from("<II", blob, SECTOR_SIZE + 80)
    parts: list[dict[str, int | str]] = []
    for index in range(count):
        entry = blob[entries_lba * SECTOR_SIZE + index * size : entries_lba * SECTOR_SIZE + (index + 1) * size]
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

    # RAW validates total_sz == chunk_hdr_sz + low32(blk_sz * chunk_sz),
    # then passes exactly that low product as the callback byte count.
    require(lk, 0x41E1E258, "e16872680c28a8f54a4988bfa0f10c03a9f1c10c88bfff1801fb02fa", "chunk low-product and dispatch")
    require(lk, 0x41E1E298, "b2685044824202d05c48784445e7", "RAW total-size validation")
    require(lk, 0x41E1E2A6, "dde9048952460f98e1fb05896943cde9088900f08efa", "RAW offset and length setup")
    require(lk, 0x41E1E2BC, "002352469946cde9022300970a98dde90823f5f795fc", "RAW callback arguments")
    require(lk, 0x41E1E2D2, "494508bf504552d0", "RAW exact return gate")
    require(lk, 0x41E1E22E, "0e98294600f0d1fa76682e44079d0135079535463e46", "DONT_CARE cursor and count update")

    # Wrapper forwards a 64-bit byte offset, callback length, source pointer,
    # and selector to the registered block-device byte writer.
    require(lk, 0x41E13BFC, "f7b504460a9d16461f4605f03df90095324601943b4608994469a047c11703b0f0bd", "block-write wrapper")

    # Pick the established full-wrap block size so sparse allocation request is
    # zero, while modular inversion gives a 0x200-byte RAW low product.
    block_size = 0xFFFFFFC1
    write_length = SECTOR_SIZE
    assert block_size & 1
    raw_blocks = (write_length * pow(block_size, -1, 1 << 32)) & MASK
    compensation_blocks = (-1 - raw_blocks) & MASK
    assert raw_blocks == 0x08208200
    assert compensation_blocks == 0xF7DF7DFF
    assert alloc_request(block_size) == 0
    assert (block_size * raw_blocks) & MASK == write_length
    assert (1 + raw_blocks + compensation_blocks) & MASK == 0

    # Three chunks: DONT_CARE advances current block by one, RAW performs the
    # small write, final DONT_CARE restores the low-32-bit final block count.
    # No FILL chunk is present, so RAM FILL length is zero.
    candidate = struct.pack(
        "<IHHHHIIII"  # sparse header
        "HHII"        # DONT_CARE(1)
        "HHII"        # RAW header
        "512s"        # RAW payload
        "HHII",       # compensating DONT_CARE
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
        1,
        12,
        0xCAC1,
        0,
        raw_blocks,
        12 + write_length,
        b"R" * write_length,
        0xCAC3,
        0,
        compensation_blocks,
        12,
    )
    assert len(candidate) == 28 + 12 + 12 + write_length + 12

    parts = gpt_partitions(gpt)
    unlock = next(part for part in parts if part["name"] == "unlock")
    byte_offset = int(unlock["start"]) + block_size
    end_offset = byte_offset + write_length
    target = next(part for part in parts if int(part["start"]) <= byte_offset < int(part["end"]))
    first_sector = byte_offset // SECTOR_SIZE
    last_sector = (end_offset - 1) // SECTOR_SIZE

    assert byte_offset == 0x100EFFFC1
    assert target["name"] == "userdata"
    assert byte_offset >= int(unlock["end"])
    assert last_sector < USER_SECTORS
    assert byte_offset % 4 == 1
    assert byte_offset % SECTOR_SIZE == 0x1C1

    report = {
        "classification": "host-only shipped-byte and modular-arithmetic verification",
        "lk_sha256": LK_SHA256,
        "gpt_sha256": GPT_SHA256,
        "candidate": {
            "blk_sz": hex(block_size),
            "allocation_request": hex(alloc_request(block_size)),
            "chunks": [
                {"type": "DONT_CARE", "chunk_sz": hex(1), "storage_bytes": 0},
                {"type": "RAW", "chunk_sz": hex(raw_blocks), "storage_bytes": hex(write_length)},
                {"type": "DONT_CARE", "chunk_sz": hex(compensation_blocks), "storage_bytes": 0},
            ],
            "final_block_count_low32": hex((1 + raw_blocks + compensation_blocks) & MASK),
            "ram_fill_bytes": 0,
            "raw_callback_bytes": hex(write_length),
            "candidate_file_bytes": len(candidate),
        },
        "retarget": {
            "nominal_partition": "unlock",
            "nominal_partition_start": hex(int(unlock["start"])),
            "byte_offset": hex(byte_offset),
            "write_end_exclusive": hex(end_offset),
            "first_sector": hex(first_sector),
            "last_sector": hex(last_sector),
            "offset_mod_sector": hex(byte_offset % SECTOR_SIZE),
            "landed_gpt_partition": str(target["name"]),
            "beyond_unlock_partition": True,
            "within_attested_user_capacity": True,
        },
        "verdict": {
            "allocation_fill_write_lengths_decoupled": True,
            "storage_offset_retargeted_outside_unlock": True,
            "control_transfer_proved": False,
            "small_fill_failure_explained": False,
            "device_probe_justified": False,
        },
        "bounded_conclusion": (
            "The sparse RAW path is a verified decoupling surface not covered by ordinary FILL coupling. "
            "With blk_sz 0xffffffc1 the allocation request wraps to zero; a one-block DONT_CARE advances "
            "the 64-bit storage offset by 0xffffffc1, a modularly chosen RAW chunk has low product 0x200 "
            "and therefore requests only 512 callback bytes, and a final DONT_CARE restores the parser's "
            "low-32-bit final block count to zero. No RAM FILL occurs. Against the hash-pinned synthetic "
            "GPT, the resulting byte offset 0x100efffc1 lies in userdata and within attested USER capacity, "
            "but it is unaligned. This establishes host-only retargeting arithmetic, not physical write "
            "success or control transfer. The byte writer's verified unaligned-source bounce path does not "
            "make this unaligned destination deterministic; lower runtime errors remain subject to the "
            "existing observability bound."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_SPARSE_RAW_WRITE_RETARGET_PASS report={OUT}")


if __name__ == "__main__":
    main()
