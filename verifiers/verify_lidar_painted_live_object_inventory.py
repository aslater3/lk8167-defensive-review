#!/usr/bin/env python3
"""Bound the modeled live control objects intersecting the sparse paint band.

Host-only composition of hash-pinned permanent geometry/eligibility reports.
This does not claim completeness for computed or otherwise unmodelled runtime
allocations.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPORT = ROOT / "generated/lidar-painted-live-object-inventory.json"
PAINT_START = 0x41E51000
DRAM_EDGE = 0x45000000

SOURCES = {
    "geometry": (
        ROOT / "generated/lidar-bootstrap-hole-sparse-placement.json",
        "a521124745a475b026186dcc1a6f6a1b69b78392767fdb0e5d3aa3cd4360e9b0",
    ),
    "usb": (
        ROOT / "generated/lidar-usb-callback-eligibility.json",
        "3e8c21c3ece9b0d7fb22443eff34d950e0bdd7879415b49665be2ee4e94600cb",
    ),
    "timer": (
        ROOT / "generated/lidar-timer-eligibility.json",
        "9fa7b6eb2c6e5dde610c76de2bc046ab860d14f24cdf05a254c600393b14c654",
    ),
    "stack_abort": (
        ROOT / "generated/lidar-abort-stack-eligibility.json",
        "c04c18ef3902a3a25b49bfa6784f73135bc83c4d6006acd5b34add41beb2df64",
    ),
    "allocator_metadata": (
        ROOT / "generated/lidar-sparse-allocator-metadata-retarget.json",
        "2b0083ca190514b5cb6b1aab6c9074de0a43581a02c721150338cb3efaeb2dd8",
    ),
}


def load_pinned(path: Path, expected_sha256: str) -> dict:
    raw = path.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    assert actual == expected_sha256, (path, actual, expected_sha256)
    return json.loads(raw)


def interval(row: dict) -> tuple[int, int]:
    lo, hi = row["block_range"]
    return int(lo, 16), int(hi, 16)


def main() -> None:
    source = {name: load_pinned(*spec) for name, spec in SOURCES.items()}
    geometry = source["geometry"]
    placement = geometry["placement"]
    assert int(placement["sparse_return"], 16) == PAINT_START
    assert placement["mt_boot_objects_live_during_flash"] is False

    setup = geometry["fastboot_setup_allocations"]
    assert len(setup) == 110
    intersecting = []
    below = []
    for row in setup:
        lo, hi = interval(row)
        assert lo < hi <= DRAM_EDGE
        classified = {
            "label": row["label"],
            "block_range": row["block_range"],
            "return": row["return"],
        }
        if hi > PAINT_START:
            intersecting.append(classified)
        else:
            below.append(classified)

    assert [row["label"] for row in intersecting] == ["fastboot_stack"]
    stack_lo, stack_hi = (int(value, 16) for value in placement["fastboot_stack_range"])
    assert (stack_lo, stack_hi) == (0x41E5F1EC, 0x41E671EC)
    assert interval(setup[-1]) == (0x41E5F1E0, 0x41E671EC)
    assert max(interval(row)[1] for row in setup[:-1]) == 0x41E50FE8 < PAINT_START

    usb = source["usb"]
    assert int(usb["fastboot_request"]["callback_field"], 16) < PAINT_START
    assert usb["verdict"]["live_painted_usb_callback_field_during_flash"] is False

    timer = source["timer"]
    assert timer["verdict"]["live_painted_timer_node_during_flash"] is False
    assert timer["verdict"]["live_painted_wait_link_during_flash"] is False

    stack_abort = source["stack_abort"]
    assert stack_abort["verdict"]["live_fastboot_stack_is_painted"] is True
    assert stack_abort["verdict"]["pre_reset_control_transfer_from_painted_stack"] is False
    assert stack_abort["verdict"]["lane_closed"] is True

    metadata = source["allocator_metadata"]
    assert metadata["post_parser_free_effect"]["first_derived_write_target"] == "0x48454154"
    assert metadata["post_parser_free_effect"]["target_above_known_dram_edge"] is True

    report = {
        "evidence_class": "HASH_PINNED_PERMANENT_REPORT_COMPOSITION",
        "source_reports": {
            name: {"path": str(path.relative_to(ROOT)), "sha256": digest}
            for name, (path, digest) in SOURCES.items()
        },
        "scope": {
            "paint_band": [hex(PAINT_START), hex(DRAM_EDGE)],
            "modeled_objects": (
                "exact fastboot-init retained heap allocations, live timer/wait objects, "
                "USB callback objects, active fastboot stack, and sparse free metadata"
            ),
            "excluded": (
                "computed/asynchronous allocations or consumers not represented by the pinned inventories"
            ),
        },
        "retained_fastboot_allocations": {
            "count": len(setup),
            "strictly_below_paint_count": len(below),
            "intersecting_paint_count": len(intersecting),
            "intersecting": intersecting,
            "highest_non_stack_end": hex(max(interval(row)[1] for row in setup[:-1])),
        },
        "control_sensitive_consumers": {
            "painted_live_usb_callback_field": False,
            "painted_live_timer_node": False,
            "painted_live_wait_link": False,
            "painted_live_stack": True,
            "painted_stack_control_transfer_lane_closed_by_c16": True,
            "sparse_free_metadata_first_target": "0x48454154",
            "sparse_free_metadata_target_in_known_dram": False,
        },
        "bounded_conclusion": (
            "Within the hash-pinned retained-fastboot, timer/wait, USB, active-stack, and sparse-free "
            "inventories, the fastboot stack is the only live allocation intersecting the paint band. "
            "Its control-transfer lane is already closed by C16; all modeled live callback/wait fields "
            "are below paint, and the separately verified sparse-free metadata effect targets an address "
            "above known DRAM. This bounded inventory finds no X1 mechanism and does not reopen any closed "
            "route. Computed or otherwise unmodelled asynchronous objects remain outside the proof."
        ),
        "new_control_transfer_mechanism_found": False,
        "physical_execution_proved": False,
        "device_probe_justified": False,
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_PAINTED_LIVE_OBJECT_INVENTORY_PASS")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
