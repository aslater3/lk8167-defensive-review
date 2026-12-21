#!/usr/bin/env python3
"""Build a checked host-only X1/X3 mechanism matrix from pinned reports.

This is a synthesis/verification artifact, not independent review, physical
validation, or authorization for a device operation.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
GENERATED = ROOT / 'generated'
OUT = GENERATED / 'lidar-x1-x3-mechanism-matrix.json'
LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(name: str) -> dict:
    return json.loads((GENERATED / name).read_text())


def main() -> None:
    assert sha256(LK) == LK_SHA256
    x3_path = GENERATED / 'lidar-x3-alignment-fidelity.json'
    zero_path = GENERATED / 'zero-callback-alignment-audit.json'
    sink_path = GENERATED / 'real-sink-alignment-audit.json'
    baseline_zero_path = GENERATED / 'zero-callback-oracle-verification.json'
    x3 = load(x3_path.name)
    zero = load(zero_path.name)
    sink = load(sink_path.name)
    baseline_zero = load(baseline_zero_path.name)

    report_checks = {
        'x3_all_checks_pass': all(x3['checks'].values()),
        'zero_callback_guard_all_checks_pass': all(zero['checks'].values()),
        'real_sink_guard_all_checks_pass': all(sink['checks'].values()),
        'baseline_zero_callback_verdict_preserved': baseline_zero.get('verdict') == 'ZERO_CALLBACK_ORACLE_BOUNDARY_MODEL_PASS',
        'all_physical_execution_flags_remain_false': all(
            report.get('physical_execution_proved') is False
            for report in (x3, zero, sink, baseline_zero)
        ),
        'x3_rejects_odd_base_ldm': x3.get('verdict') == 'X3_RESOLVED_ARCHITECTURE_REJECTS_ODD_BASE_LDM__RAW_UNICORN_DIVERGES',
        'zero_callback_guard_verdict': zero.get('verdict') == 'ZERO_CALLBACK_ALIGNMENT_GUARD_PASS',
        'real_sink_guard_verdict': sink.get('verdict') == 'REAL_SINK_ALIGNMENT_GUARD_PASS',
    }
    assert all(report_checks.values()), report_checks

    artifacts = {
        'x3_verifier': {'path': 'verify_lidar_x3_alignment.py', 'sha256': sha256(ROOT / 'verify_lidar_x3_alignment.py')},
        'x3_report': {'path': 'generated/lidar-x3-alignment-fidelity.json', 'sha256': sha256(x3_path)},
        'zero_callback_alignment_verifier': {'path': 'verify_lidar_zero_callback_alignment.py', 'sha256': sha256(ROOT / 'verify_lidar_zero_callback_alignment.py')},
        'zero_callback_alignment_report': {'path': 'generated/zero-callback-alignment-audit.json', 'sha256': sha256(zero_path)},
        'real_sink_alignment_verifier': {'path': 'verify_lidar_real_sink_alignment.py', 'sha256': sha256(ROOT / 'verify_lidar_real_sink_alignment.py')},
        'real_sink_alignment_report': {'path': 'generated/real-sink-alignment-audit.json', 'sha256': sha256(sink_path)},
        'baseline_zero_callback_report': {'path': 'generated/zero-callback-oracle-verification.json', 'sha256': sha256(baseline_zero_path)},
    }
    routes = [
        {
            'route': 'painted mt_boot scheduler frame with odd-base LDM',
            'status': 'REJECTED_FOR_ARMV7_A__DOCUMENTED_ROUTE_ALREADY_CLOSED',
            'evidence': ['RCP-35/C4', 'RCP-97/X3', 'generated/lidar-x3-alignment-fidelity.json'],
            'boundary': 'Raw Unicorn accepts the odd base, but ARM Table A3-2 requires an alignment fault for both SCTLR.A values; no physical fault or non-selection is observed. Do not retry this construction.',
        },
        {
            'route': 'fixed allocator sentinel and direct metadata values',
            'status': 'BOUNDED_NEGATIVE',
            'evidence': ['RCP-37', 'RCP-38', 'generated/lidar-sentinel-landing-emulation-20261218.txt', 'generated/lidar-allocator-write-surface.json'],
            'boundary': 'The fixed sentinel does not chain to a payload-selected target; direct metadata values are fixed sentinels or even derived sizes. Dereferenced unlink behavior remains separately scoped.',
        },
        {
            'route': 'pre-callback or sink indirect call through BSS global G',
            'status': 'CONDITIONAL_HOST_MODEL__ATTACKER_CONTROL_NOT_ESTABLISHED',
            'evidence': ['RCP-51 through RCP-94'],
            'boundary': 'Control of *(G) is sufficient in the focused host model, but no attacker write to G or its runtime struct fields is established. This is not a payload-ready mechanism.',
        },
        {
            'route': 'real-sink FILL -> corrupted sparse frame -> epilogue -> free -> V',
            'status': 'HOST_EMULATION_PASS_UNDER_EXPLICIT_FIXTURE__ALIGNMENT_GUARD_PASS',
            'evidence': ['RCP-95', 'generated/real-sink-alignment-audit.json'],
            'boundary': 'The shipped lower path and epilogue execute under the stated allocator/helper/read/controller fixture. Live card/controller state, steady-fastboot reachability, and physical execution remain unproved.',
        },
        {
            'route': 'zero-callback FILL -> aligned sparse epilogue -> free -> stage-2',
            'status': 'HOST_MECHANISM_IDENTIFIED__ALIGNMENT_GUARD_PASS__PHYSICAL_REACHABILITY_UNPROVED',
            'evidence': ['RCP-96', 'generated/zero-callback-oracle-verification.json', 'generated/zero-callback-alignment-audit.json'],
            'boundary': 'The aligned host chain reaches stage-2 and its deliberate halt with zero sink calls and zero alignment events. The fixture is hand-seeded; live heap/frame state, USB command completion, clean return, recovery, and physical execution are not established.',
        },
        {
            'route': 'physical device execution or reboot cause',
            'status': 'NOT_ESTABLISHED',
            'evidence': ['RCP-96 positive-01', 'RCP-96 positive-02', 'C18'],
            'boundary': 'Both final download attempts ended in NO_OBSERVATION; USB disconnect/re-enumeration and reset timing do not identify execution or reset cause. No new device operation was performed for this matrix.',
        },
    ]
    report = {
        'verifier': 'verify_lidar_x1_x3_mechanism_matrix.py',
        'classification': 'host-only evidence synthesis with report checks; not independent review or physical validation',
        'host_only': True,
        'device_operation': 'none',
        'lk_sha256': LK_SHA256,
        'physical_execution_proved': False,
        'control_transfer_proved': 'host-emulation-only',
        'hardware_readiness': 'NOT_ESTABLISHED',
        'x1_status': 'HOST_MECHANISM_IDENTIFIED__PHYSICAL_REACHABILITY_UNPROVED',
        'x3_status': 'RESOLVED_ARCHITECTURE_REJECTS_ODD_BASE_LDM',
        'routes': routes,
        'artifacts': artifacts,
        'checks': report_checks,
        'verdict': 'X1_HOST_MECHANISM_MATRIX_PASS__X3_RESOLVED__PHYSICAL_GATE_OPEN',
        'remaining_gate': (
            'Validate or replace the hand-seeded LK runtime heap/frame/peripheral fixture with '
            'exact-unit runtime evidence, then use a separately authorized discriminating observation '
            'channel. Static Ghidra snapshots and preloader SRAM captures do not satisfy this gate.'
        ),
        'no_closed_route_reopened': True,
    }
    OUT.write_text(json.dumps(report, indent=2) + '\n')
    print('CHECKS=' + json.dumps(report_checks, sort_keys=True))
    print('VERDICT=' + report['verdict'])
    print('REPORT=' + str(OUT))


if __name__ == '__main__':
    main()
