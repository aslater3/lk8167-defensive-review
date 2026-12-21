#!/usr/bin/env python3
"""Pin the static lower path for the aligned sparse RAW retarget.

Host-only. This proves deterministic parser/byte-writer alignment and capacity
arithmetic. It does not authorize or perform the destructive storage write.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

BASE = 0x41E00000
SECTOR_SIZE = 0x200
USER_SECTORS = 0xE90000
DOWNLOAD_BUFFER = 0x44FFF000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
GPT = Path(__file__).with_name("generated") / "stage1-expdb-as-unlock-gpt-34sectors.bin"
ALIGNED_REPORT = Path(__file__).with_name("generated") / "lidar-sparse-raw-aligned-retarget.json"
LOWER_REPORT = Path(__file__).with_name("generated") / "lidar-sparse-dataflow-and-lower-write.json"
OUT = Path(__file__).with_name("generated") / "lidar-sparse-raw-aligned-lower-path.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
GPT_SHA256 = "3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503"
ALIGNED_REPORT_SHA256 = "6670d2c71e5bb15073c05f8d58c5f8f9b5543c7316cd1166396bb07bc2a12bf1"
LOWER_REPORT_SHA256 = "e68f118aec57e9d58217e9730266f117a75bb1a14c80638af2603d5def47a016"


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def require(blob: bytes, start: int, expected_hex: str, label: str) -> None:
    expected = bytes.fromhex(expected_hex)
    actual = cut(blob, start, start + len(expected))
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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
    assert sha256(ALIGNED_REPORT) == ALIGNED_REPORT_SHA256
    assert sha256(LOWER_REPORT) == LOWER_REPORT_SHA256

    aligned = json.loads(ALIGNED_REPORT.read_text())
    lower = json.loads(LOWER_REPORT.read_text())
    assert aligned["retarget"]["byte_offset"] == "0x1900000"
    assert aligned["candidate"]["raw_callback_bytes"] == "0x200"
    assert aligned["candidate"]["candidate_file_bytes"] == 576
    assert lower["lower_write_chain"]["byte_write_callback"] == "0x41e18905"
    assert lower["lower_write_chain"]["sector_write_wrapper"] == "0x41e17a13"
    assert lower["lower_write_chain"]["controller_dispatch"] == "0x41e16e30"

    # Parser entry keeps the sparse image base in r4, derives the first chunk
    # cursor from file_hdr_sz, and uses total_blks=0 in the initial span check.
    require(lk, 0x41E1E100, "2de9f04f91b006460c46", "sparse entry and image-base retention")
    require(lk, 0x41E1E176, "2269e368a3fb02239f4208bf964202d2", "zero-total-block partition-span gate")
    require(lk, 0x41E1E18C, "278992481c2f04eb0706784484bf1c3ff619", "first chunk cursor derivation")
    require(lk, 0x41E1E244, "63690798984280f0a480608906f10c07", "chunk loop and payload cursor")
    require(lk, 0x41E1E258, "e16872680c28a8f54a4988bfa0f10c03a9f1c10c88bfff1801fb02fa", "chunk product and dispatch")
    require(lk, 0x41E1E288, "1100000059000000a7ffffffe3000000", "RAW/FILL/DONT_CARE jump table")
    require(lk, 0x41E1E298, "b2685044824202d05c48784445e7", "RAW total-size validation")
    require(lk, 0x41E1E2A6, "dde9048952460f98e1fb05896943cde9088900f08efa", "RAW offset and length setup")
    require(lk, 0x41E1E2BC, "002352469946cde9022300970a98dde90823f5f795fc", "RAW callback arguments")
    require(lk, 0x41E1E2D2, "494508bf504552d0", "RAW exact return gate")

    # The configured fastboot download base is 0x44fff000. The RAW payload in
    # this three-chunk image starts at file offset 28+12+12 = 0x34.
    assert struct.unpack_from("<I", lk, 0x41E2FF88 - BASE)[0] == DOWNLOAD_BUFFER
    assert struct.unpack_from("<I", lk, 0x41E2FF90 - BASE)[0] == DOWNLOAD_BUFFER
    raw_payload_file_offset = 28 + 12 + 12
    raw_source = DOWNLOAD_BUFFER + raw_payload_file_offset
    assert raw_payload_file_offset == 0x34
    assert raw_source == 0x44FFF034
    assert raw_source % 4 == 0

    # Block-write wrapper forwards the source, 64-bit byte offset, byte count,
    # and selector to the byte writer. The byte writer's direct-path test is on
    # source_pointer&3; this candidate therefore bypasses the bounce path.
    require(lk, 0x41E13BFC, "f7b504460a9d16461f4605f03df90095324601943b4608994469a047c11703b0f0bd", "block-write wrapper")
    require(lk, 0x41E18A22, "d4f814a0dde9020194f81890daf1000763eb03033840194083460e46", "aligned byte-range setup")
    require(lk, 0x41E18A3E, "dde90e014a46b0eb0b0061eb060109f024f98046002864d0", "full-sector count derivation")
    require(lk, 0x41E18A56, "4a465846314609f01cf9ab07814648d0", "LBA derivation and source-alignment gate")
    require(lk, 0x41E18AF8, "1d98494642462b4600900598a76eb847", "aligned direct sector-write call")
    require(lk, 0x41E18B08, "4045edd1", "exact sector-count return gate")
    require(lk, 0x41E18AE8, "6ff00400", "lower error collapse to minus five")
    require(lk, 0x41E18B92, "1c9813b0bde8f08f", "successful byte-count return")

    # Lower wrapper discards selector status and the dispatcher checks only the
    # start LBA against card+4 before invoking the controller callback.
    require(lk, 0x41E17A12, "f8b5144607460e461d460698fff7a7ff3846314622462b46fff701fa00280cbf20464ff0ff30f8bd", "sector wrapper")
    require(lk, 0x41E16E5C, "580adbf8041000fb0af78f426bd8", "dispatcher start-LBA capacity gate")
    require(lk, 0x41E16EE8, "2046029942462b46e66fb04780b9", "controller callback dispatch")

    parts = gpt_partitions(gpt)
    unlock = next(part for part in parts if part["name"] == "unlock")
    misc = next(part for part in parts if part["name"] == "misc")
    byte_offset = int(misc["start"])
    write_length = SECTOR_SIZE
    start_lba = byte_offset // SECTOR_SIZE
    sector_count = write_length // SECTOR_SIZE
    last_lba = start_lba + sector_count - 1
    assert byte_offset == int(unlock["end"]) == 0x1900000
    assert byte_offset % SECTOR_SIZE == 0
    assert write_length % SECTOR_SIZE == 0
    assert start_lba == 0xC800
    assert sector_count == 1
    assert last_lba == 0xC800
    assert last_lba < USER_SECTORS
    assert byte_offset + write_length <= int(misc["end"])

    report = {
        "classification": "host-only shipped-byte lower-path verification",
        "evidence": {
            "lk_sha256": LK_SHA256,
            "gpt_sha256": GPT_SHA256,
            "aligned_retarget_report_sha256": ALIGNED_REPORT_SHA256,
            "lower_write_report_sha256": LOWER_REPORT_SHA256,
        },
        "candidate": {
            "download_buffer": hex(DOWNLOAD_BUFFER),
            "raw_payload_file_offset": hex(raw_payload_file_offset),
            "raw_source_pointer": hex(raw_source),
            "raw_source_mod_4": raw_source % 4,
            "byte_offset": hex(byte_offset),
            "write_length": hex(write_length),
            "start_lba": hex(start_lba),
            "sector_count": sector_count,
            "last_lba": hex(last_lba),
            "selector": 8,
            "within_attested_user_capacity": True,
            "lands_at_misc_start": True,
        },
        "static_path": {
            "parser_partition_span_check_bypassed_by_total_blks_zero": True,
            "raw_payload_pointer_derived_from_image_cursor": True,
            "source_alignment_selects_direct_path": True,
            "bounce_allocation_used": False,
            "destination_and_length_sector_aligned": True,
            "byte_writer_computed_lba": hex(start_lba),
            "byte_writer_computed_sector_count": sector_count,
            "sector_wrapper_reached": "0x41e17a13",
            "controller_dispatch_reached": "0x41e16e30",
            "controller_callback_reached_if_runtime_state_valid": "0x41e15709",
            "gpt_partition_boundary_enforced_by_lower_writer": False,
            "deterministic_static_alignment_rejection": False,
            "deterministic_static_physical_capacity_rejection": False,
            "runtime_card_capacity_and_region_state_captured": False,
        },
        "verdict": {
            "aligned_raw_retarget_statically_traverses_lower_direct_path": True,
            "physical_write_success_proved": False,
            "control_transfer_proved": False,
            "small_fill_failure_explained": False,
            "device_probe_justified": False,
        },
        "bounded_conclusion": (
            "The aligned sparse RAW construction is not rejected by any deterministic parser-span, "
            "source-alignment, destination-alignment, GPT-boundary, or exact-unit physical-capacity "
            "check visible in the shipped path. Its payload pointer is 0x44fff034, so the byte writer "
            "takes the direct path and derives one sector at USER LBA 0xc800, the synthetic misc start. "
            "The lower writer does not re-enforce the nominal unlock GPT boundary. Physical acceptance "
            "is still unproved because the live card+4 capacity, region-switch result, and controller/FIFO/" 
            "stop/status outcomes are not captured; those failures still collapse to -5. This does not "
            "identify a control-transfer consumer or explain the prior small-FILL rejection, and it does "
            "not justify a destructive device write."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_SPARSE_RAW_ALIGNED_LOWER_PATH_PASS report={OUT}")


if __name__ == "__main__":
    main()
