#!/usr/bin/env python3
"""Bound observability of lower small-write failures in the pinned LIDAR LK."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

BASE = 0x41E00000
ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
LOWER_REPORT = ROOT / "generated/lidar-sparse-dataflow-and-lower-write.json"
ONE_MIB_RESULT = ROOT / "device-runs/20261216T004247Z-persistent-stage2-shrunkfill/result.json"
TWO_MIB_RESULT = ROOT / "device-runs/20261216T021747Z-persistent-stage2-2miblever/result.json"
OUT = ROOT / "generated/lidar-lower-write-discriminator-bound.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
EXPECTED_RUN_SHA256 = {
    ONE_MIB_RESULT: "dd60352f864cf7b78eab6c6fa39681f09aed85a20a9c288edfde9c4c3d7b37df",
    TWO_MIB_RESULT: "6ecc15ddc9492e043b370683e31d9068565ea114d79cbeabe2feae2c7010a2ec",
}


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def require(blob: bytes, start: int, expected_hex: str, label: str) -> None:
    actual = cut(blob, start, start + len(bytes.fromhex(expected_hex)))
    assert actual.hex() == expected_hex, f"{label}: {actual.hex()} != {expected_hex}"


def main() -> None:
    lk = LK.read_bytes()
    assert hashlib.sha256(lk).hexdigest() == EXPECTED_LK_SHA256
    lower = json.loads(LOWER_REPORT.read_text())
    assert lower["lower_write_chain"]["physical_failure_cause_established"] is False
    assert lower["lower_write_chain"]["both_fit_unlock_gpt_entry"] is True

    # Region selection is called, but its return is discarded: the wrapper restores
    # the write arguments and calls the dispatcher unconditionally.
    require(
        lk,
        0x41E17A12,
        "f8b5144607460e461d460698fff7a7ff3846314622462b46fff701fa00280cbf20464ff0ff30f8bd",
        "sector wrapper and discarded region result",
    )

    # The capacity branch and concrete controller/status path return only an integer.
    # No fastboot response/INFO call occurs inside these pinned ranges.
    require(lk, 0x41E16E5C, "580adbf8041000fb0af78f426bd8", "capacity rejection")
    require(
        lk,
        0x41E16EE8,
        "2046029942462b46e66fb04780b9e8e7079bda0507d4204659463246fff764fc0028f5d01ee0c3f343210729f3d00de020f00801022912d00c2810d0012811d0039a12b100200390b2e758b9059fb9eb0509aa44b84497d18ae7052002e00fb90127ede709b0",
        "controller status retry and final return",
    )

    # Controller command/FIFO/stop errors remain numerically distinct at this level,
    # but are returned through r0 without an outward message discriminator.
    require(
        lk,
        0x41E15762,
        "28466946079402920896fff7e0fe044600bbc5f870d0284659460afb07f2fff7b9fb0446b9f1000f19d0d8f80470b7b928466946fff7eafe24b128460121fff702ff0ae008b900200ce02846fff72ef8042007e02846fff729f8204602e0002cf1d0eae70bb0",
        "controller writer return routing",
    )
    require(
        lk,
        0x41E14EF6,
        "70b5856aeb681c04eb602dd45e042dd49c062dd4db0401d512b923e0002af1d06c69c4f30743002becd17f2a94bf134680231e46032b01dccc1807e00c46043b54f8041ba9610ad02146f3e7a14203d011f8013b2b76f9e74ff0ff33f4e7921b2146cfe7144606e0022402e0012400e00c24fff751fc204670bd",
        "fifo return codes",
    )

    # The sparse parser checks only exact success. Every lower failure selects one
    # literal string and one fastboot-fail call, then frees the scratch.
    require(
        lk,
        0x41E1E358,
        "414508bf904202d02f48784412e00135e2e729460b9800f033fa6189b2688a4202d02a48784405e0766857442e4458e727487844fef70cfd11e0",
        "single sparse failure response",
    )

    physical = []
    for path, expected_sha in EXPECTED_RUN_SHA256.items():
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha
        result = json.loads(raw)
        assert result["command_returncode"] == 1
        assert result["timed_out"] is False
        assert result["fastboot_disconnected"] is False
        assert result["fastboot_reappeared"] is False
        assert "FAILED (remote: 'sparse image write failure')" in result["stderr"]
        physical.append(
            {
                "stage": result["stage"],
                "result_sha256": expected_sha,
                "outward_response": "sparse image write failure",
                "timed_out": result["timed_out"],
                "fastboot_disconnected": result["fastboot_disconnected"],
            }
        )

    report = {
        "classification": "current_observation_channel_is_non_discriminating",
        "lk_sha256": EXPECTED_LK_SHA256,
        "verified_properties": {
            "region_switch_return_discarded": True,
            "lower_numeric_errors_collapse_before_sparse_parser": True,
            "sparse_parser_emits_one_failure_string_for_all_lower_errors": True,
            "existing_physical_records_capture_only_outer_fastboot_response": True,
            "passive_fastboot_transcript_can_identify_exact_lower_branch": False,
        },
        "candidate_branches_still_merged": [
            "runtime start-capacity rejection",
            "region-selection failure followed by a write in stale region state",
            "controller command/response failure",
            "FIFO interrupt failure",
            "stop-command failure",
            "post-write card-status failure",
        ],
        "physical_records": physical,
        "bounded_conclusion": (
            "The existing small-write evidence channel cannot distinguish the lower failure. "
            "Region-selection errors are discarded, later lower errors become a generic nonzero "
            "dispatcher result, the sector wrapper maps that to -1, the byte writer maps it to -5, "
            "and the sparse parser emits one fixed failure response. The two pinned physical records "
            "contain only that outer response and liveness fields. Therefore another unchanged "
            "small-write fastboot run cannot identify the branch; fresh runtime state capture or "
            "explicit instrumentation is required before device work can be discriminating."
        ),
        "host_only_next_evidence": [
            "recover any pre-existing RAM/card-state dump containing runtime capacity and PARTITION_CONFIG",
            "otherwise define a separately authorized instrumented observation that records the first lower nonzero code",
        ],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_LOWER_WRITE_DISCRIMINATOR_BOUND_PASS report={OUT}")


if __name__ == "__main__":
    main()
