#!/usr/bin/env python3
"""Host-only A/B test of v12's scheduler fixture against steady fastboot.

The positive control is the existing v12 verifier path. The matched case changes
only the scheduler lifetime fixture: mt_boot is not queued, matching the
hash-pinned bootstrap/mt_boot cleanup report. Paint, payload, IRQ injection,
stock IRQ/dispatcher/tick/scheduler instructions, and the shared observation
hooks remain the same. The steady case adds one observation-only hook that stops
at parser resume `0x41e1e328`; its negative is scoped to arrival at that boundary,
not to identical observation boundaries or subsequent execution. No device or
storage I/O is performed.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any

import exact_geometry_irq_chain_demo as geometry
import verify_product_oracle_v12 as v12
from unicorn import UC_HOOK_CODE
from unicorn.unicorn import Uc

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "generated/product-oracle-v12-fixture-ab.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
PLACEMENT_SHA256 = "a521124745a475b026186dcc1a6f6a1b69b78392767fdb0e5d3aa3cd4360e9b0"
EXPECTED_HASHES = {
    "exact_geometry_irq_chain_demo.py": "0c709e10d559b39fce65feffd606bf3afc48f864ef0e5639b597463b390faf2c",
    "verify_product_oracle_v12.py": "ed2d36dc20646ccd861ece5ffa214c5ae9ab174827ee916271904c4f1b779ab5",
    "verify_lidar_bootstrap_hole_sparse_placement.py": "eaa13624b77da27be7c007580460ea031038aba61ec0161c275aeaa171b5c733",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def put32(uc, address: int, value: int) -> None:
    uc.mem_write(address, struct.pack("<I", value))


def main() -> None:
    assert sha256(geometry.LK.read_bytes()) == LK_SHA256
    for name, expected in EXPECTED_HASHES.items():
        actual = sha256((ROOT / name).read_bytes())
        assert actual == expected, (name, actual, expected)

    placement_path = ROOT / "generated/lidar-bootstrap-hole-sparse-placement.json"
    assert sha256(placement_path.read_bytes()) == PLACEMENT_SHA256
    placement = json.loads(placement_path.read_text())
    assert placement["placement"]["mt_boot_objects_live_during_flash"] is False
    assert placement["result"]["scheduler_context_route"] == "closed: mt_boot returned and was cleaned before flash"

    manifest = json.loads((ROOT / "generated/product-oracle-v12-manifest.json").read_text())
    payload = Path(manifest["cases"]["positive_lidat"]["stage2_path"]).read_bytes()
    assert sha256(payload) == manifest["cases"]["positive_lidat"]["stage2_sha256"]

    original_initialize = geometry.initialize_machine
    original_inject = geometry.inject_irq
    resume_pcs: list[int] = []

    try:
        # Unmodified v12 fixture: expected to reproduce its conditional PASS.
        _, seeded = v12.run_return_phase(payload, "v12_seeded_mt_boot_control", enforce_return_contract=True)
        assert seeded["stage2_entry_count"] == 1
        assert seeded["context_switch_count"] == 2
        assert seeded["fastboot_entry_count"] == 1
        assert seeded["product"] == "LIDAT"

        def steady_initialize(payload_bytes: bytes) -> tuple[Uc, dict[str, Any]]:
            uc, state = original_initialize(payload_bytes)
            # Documented steady-fastboot state: mt_boot has returned and been
            # cleaned. Its memory remains paintable, but no live queue references
            # it. Do not alter the payload, paint, current thread, or IRQ model.
            head = geometry.RUNQ_BASE + geometry.PRIORITY * 8
            put32(uc, head, head)
            put32(uc, head + 4, head)
            put32(uc, geometry.RUNQ_BITMAP, 0)
            put32(uc, geometry.MT_BOOT_TCB + 0x18, 0)
            put32(uc, geometry.MT_BOOT_TCB + 0x0C, 0)
            put32(uc, geometry.MT_BOOT_TCB + 0x10, 0)
            state["fixture_change"] = "mt_boot queue entry removed; documented steady-fastboot lifetime"
            return uc, state

        def steady_inject(uc: Uc) -> None:
            original_inject(uc)

            def stop_at_parser_resume(machine, address, size, data) -> None:
                pc = address & ~1
                if pc == geometry.FILL_STORE + 4:
                    resume_pcs.append(pc)
                    machine.emu_stop()

            uc.hook_add(UC_HOOK_CODE, stop_at_parser_resume)

        geometry.initialize_machine = steady_initialize
        geometry.inject_irq = steady_inject
        _, steady = v12.run_return_phase(payload, "documented_steady_fastboot_queue", enforce_return_contract=False)
    finally:
        geometry.initialize_machine = original_initialize
        geometry.inject_irq = original_inject

    assert resume_pcs == [geometry.FILL_STORE + 4], resume_pcs
    assert steady["stage2_entry_count"] == 0, steady
    assert steady["context_switch_count"] == 0, steady
    assert steady["stock_irq_restore_count"] == 1, steady
    assert steady["fastboot_entry_count"] == 0, steady
    assert steady["product"] == "LIDAR", steady
    assert steady["emulator_error"] is None, steady
    assert not steady["faults"], steady
    assert (int(steady["final_pc"], 16) & ~1) == geometry.FILL_STORE + 4, steady

    report = {
        "classification": "HOST-ONLY scheduler-lifetime fixture A/B with a steady-only parser-resume observation boundary; not physical verification",
        "observation_boundary": {
            "shared": "Existing v12 return-phase hooks observe context switches, stage-2 entry, IRQ restore, fastboot entry and parser error exit.",
            "steady_only_addition": "An observation-only UC_HOOK_CODE stops at parser resume 0x41e1e328 (FILL_STORE+4).",
            "negative_scope": "Zero context switches/stage-2 entries/fastboot entries before that stop; no claim about execution after the boundary or identical observation boundaries.",
        },
        "lk_sha256": LK_SHA256,
        "payload_sha256": sha256(payload),
        "placement_report": str(placement_path),
        "placement_report_sha256": sha256(placement_path.read_bytes()),
        "placement_mt_boot_objects_live_during_flash": placement["placement"]["mt_boot_objects_live_during_flash"],
        "seeded_control": seeded,
        "steady_fastboot": steady,
        "steady_parser_resume_pcs": [hex(pc) for pc in resume_pcs],
        "verdict": {
            "seeded_fixture_reaches_stage2": True,
            "steady_fixture_reaches_stage2": False,
            "v12_pass_depends_on_artificial_mt_boot_queue": True,
            "physical_execution_proved": False,
            "hardware_send_justified": False,
        },
        "bounded_conclusion": (
            "With the documented steady-fastboot queue, the same paint and injected IRQ reach the added "
            "parser-resume observation at 0x41e1e328 without a context switch or stage-2 entry before "
            "that boundary. The existing v12 PASS requires its hand-seeded mt_boot queue entry, whose "
            "lifetime the static/allocation-model placement report excludes before flash commands. This "
            "invalidates v12 as a hardware candidate; it does not reopen C4, establish behavior after "
            "the observation boundary, or establish behavior on physical silicon."
        ),
    }
    OUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({
        "verdict": report["verdict"],
        "seeded": {k: seeded[k] for k in ("stage2_entry_count", "context_switch_count", "fastboot_entry_count", "product")},
        "steady": {k: steady[k] for k in ("stage2_entry_count", "context_switch_count", "stock_irq_restore_count", "fastboot_entry_count", "product", "final_pc")},
        "report": str(OUT),
        "report_sha256": sha256(OUT.read_bytes()),
    }, indent=2))
    print("PRODUCT_ORACLE_V12_FIXTURE_AB_PASS")


if __name__ == "__main__":
    main()
