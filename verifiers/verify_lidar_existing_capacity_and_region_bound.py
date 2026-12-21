#!/usr/bin/env python3
"""Pin exact-unit USER capacity and bound the small-write capacity/region branch.

Host-only. This combines shipped LK bytes with a hash-pinned prior read-only
exact-unit attestation. It does not claim to recover the LK runtime card struct.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

BASE = 0x41E00000
ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
ATTESTATION = ROOT / "expdb-runs/20261214T232349Z-readonly-boot-diagnosis/transport/exact-unit-attestation.json"
LOWER_REPORT = ROOT / "generated/lidar-sparse-dataflow-and-lower-write.json"
OUT = ROOT / "generated/lidar-existing-capacity-and-region-bound.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
ATTESTATION_SHA256 = "a9ad0342f3798af243ce46a27be4ff79fd334f2d0fa99588584315fdecfd9bf3"


def sha256(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def require(blob: bytes, start: int, expected_hex: str, label: str) -> None:
    expected = bytes.fromhex(expected_hex)
    actual = cut(blob, start, start + len(expected))
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def main() -> None:
    lk = LK.read_bytes()
    attestation_raw = ATTESTATION.read_bytes()
    assert sha256(lk) == LK_SHA256
    assert sha256(attestation_raw) == ATTESTATION_SHA256

    attestation = json.loads(attestation_raw)
    assert attestation["historical_labels_not_live"]["serial"] == "<serial>"
    assert attestation["live_sector_bytes"] == 512
    assert attestation["live_user_bytes"] == 7_818_182_656
    assert attestation["transport"]["meid_sha256"] == "de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d"

    sector_bytes = attestation["live_sector_bytes"]
    user_bytes = attestation["live_user_bytes"]
    assert user_bytes % sector_bytes == 0
    user_sectors = user_bytes // sector_bytes
    assert user_sectors == 0xE90000

    lower = json.loads(LOWER_REPORT.read_text())
    one_mib = lower["lower_write_chain"]["one_mib"]
    two_mib = lower["lower_write_chain"]["two_mib"]
    assert one_mib == {"start_lba": 30720, "sector_count": 2048, "last_lba": 32767}
    assert two_mib == {"start_lba": 30720, "sector_count": 4096, "last_lba": 34815}
    assert one_mib["last_lba"] < user_sectors
    assert two_mib["last_lba"] < user_sectors

    # Device-index getters return fixed host/card structures. The dispatcher reads
    # the card structure's +4 field for its start-capacity comparison.
    require(lk, 0x41E163B4, "024b7b4403ebc0107047", "host-structure getter")
    require(lk, 0x41E163C4, "034b4ff437727b4402fb00307047", "card-structure getter")
    require(
        lk,
        0x41E16E3E,
        "fff7b9fa04462846fff7bdfa22698346236c0492b9f1000f01d1002077e0580adbf8041000fb0af78f426bd8",
        "dispatcher card+4 start-capacity check",
    )

    # Selector 8 maps to EXT_CSD PARTITION_CONFIG access 0 (USER). The routine
    # compares/updates card+0xff and never rewrites card+4. Its errors are returned,
    # but the sector wrapper below discards that return before dispatching the write.
    require(
        lk,
        0x41E17970,
        "73b504460020fef725fd05460020fef719fd064675b3eb69db0701d400202ae095f80c010228f9d9082c05d0012c04d0022c02d0e4b200e0002495f8ff1001f007029442ead021f0070330461c432946e4b20122b3230094fef75cff58b930462946fef7a0ff30b995f8ff50a542d5d0042000e0052002b070bd",
        "region selector: 8->USER, switch/verify, no capacity rewrite",
    )
    require(
        lk,
        0x41E17A12,
        "f8b5144607460e461d460698fff7a7ff3846314622462b46fff701fa00280cbf20464ff0ff30f8bd",
        "sector wrapper discards selector result",
    )

    report = {
        "classification": "host-only exact-unit capacity and shipped-byte bound",
        "lk_sha256": LK_SHA256,
        "attestation": {
            "path": str(ATTESTATION.relative_to(ROOT)),
            "sha256": ATTESTATION_SHA256,
            "serial": attestation["historical_labels_not_live"]["serial"],
            "meid_sha256": attestation["transport"]["meid_sha256"],
            "sector_bytes": sector_bytes,
            "user_bytes": user_bytes,
            "user_sectors": user_sectors,
            "user_sectors_hex": hex(user_sectors),
        },
        "small_requests": {
            "one_mib": one_mib,
            "two_mib": two_mib,
            "both_inside_exact_unit_user_capacity": True,
        },
        "static_region_and_capacity_flow": {
            "selector_8_maps_to_user_access_0": True,
            "region_selector_state_field": "card+0xff low three PARTITION_CONFIG access bits",
            "dispatcher_capacity_field": "card+4",
            "region_selector_rewrites_dispatcher_capacity_field": False,
            "region_selector_return_discarded_by_sector_wrapper": True,
        },
        "verified_conclusion": (
            "The exact unit has 0xe90000 512-byte USER sectors, so starts/ends "
            "30720/32767 and 30720/34815 are within physical USER capacity. The "
            "shipped selector maps value 8 to USER access 0 and does not rewrite "
            "the dispatcher card+4 capacity field."
        ),
        "bounded_non_conclusion": (
            "No hash-pinned capture of the LK runtime card+4 field or its live "
            "PARTITION_CONFIG byte was recovered. Therefore this excludes a true "
            "physical USER-capacity shortage, but does not prove which merged lower "
            "branch rejected the writes. A failed/discarded region switch followed "
            "by controller/status failure remains possible; a corrupt/stale runtime "
            "card+4 value also remains unexcluded without runtime state."
        ),
        "physical_failure_cause_established": False,
        "runtime_card_capacity_captured": False,
        "runtime_partition_config_captured": False,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_EXISTING_CAPACITY_AND_REGION_BOUND_PASS report={OUT}")


if __name__ == "__main__":
    main()
