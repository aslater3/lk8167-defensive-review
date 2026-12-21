#!/usr/bin/env python3
"""Additive host-only X1/X3 fidelity synthesis from pinned verification reports.

This is author-run evidence synthesis, not independent review or physical
validation. No device, USB, storage, reset, or recovery operation is performed.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
GENERATED = ROOT / 'generated'
OUT = GENERATED / 'lidar-x1-x3-fidelity-matrix.json'
LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(name: str) -> dict:
    return json.loads((GENERATED / name).read_text())


def artifact(script: str, report: str) -> dict:
    return {
        'verifier': {'path': script, 'sha256': sha256(ROOT / script)},
        'report': {'path': f'generated/{report}', 'sha256': sha256(GENERATED / report)},
    }


def main() -> None:
    assert sha256(LK) == LK_SHA256
    names = [
        'lidar-x1-x3-mechanism-matrix.json',
        'lidar-x3-alignment-fidelity.json',
        'zero-callback-alignment-audit.json',
        'real-sink-alignment-audit.json',
        'real-usb-queue.json',
        'zero-callback-real-usb.json',
        'zero-callback-transport-faults.json',
        'lidar-abort-path-fidelity.json',
        'zero-callback-oracle-verification.json',
    ]
    reports = {name: load(name) for name in names}
    prior = reports['lidar-x1-x3-mechanism-matrix.json']
    x3 = reports['lidar-x3-alignment-fidelity.json']
    zero_alignment = reports['zero-callback-alignment-audit.json']
    sink_alignment = reports['real-sink-alignment-audit.json']
    queue = reports['real-usb-queue.json']
    real_usb = reports['zero-callback-real-usb.json']
    transport = reports['zero-callback-transport-faults.json']
    abort = reports['lidar-abort-path-fidelity.json']
    baseline = reports['zero-callback-oracle-verification.json']

    checks = {
        'prior_x1_x3_matrix_preserved': (
            all(prior['checks'].values())
            and prior['verdict'] == 'X1_HOST_MECHANISM_MATRIX_PASS__X3_RESOLVED__PHYSICAL_GATE_OPEN'
        ),
        'x3_alignment_resolution_preserved': (
            all(x3['checks'].values())
            and x3['verdict'] == 'X3_RESOLVED_ARCHITECTURE_REJECTS_ODD_BASE_LDM__RAW_UNICORN_DIVERGES'
        ),
        'aligned_host_chains_preserved': (
            all(zero_alignment['checks'].values())
            and all(sink_alignment['checks'].values())
            and baseline.get('verdict') == 'ZERO_CALLBACK_ORACLE_BOUNDARY_MODEL_PASS'
        ),
        'real_usb_queue_pass': (
            all(queue['checks'].values())
            and queue['verdict'] == 'REAL_USB_QUEUE_PASS__TRANSPORT_STILL_SYNTHETIC'
        ),
        'zero_callback_real_usb_pass': (
            all(real_usb['checks'].values())
            and real_usb['verdict'] == 'ZERO_CALLBACK_REAL_USB_QUEUE_PASS__TRANSPORT_STILL_SYNTHETIC'
        ),
        'transport_fault_matrix_pass': (
            all(transport['checks'].values())
            and transport['verdict'] == 'TRANSPORT_FAULT_MATRIX_PASS__TRANSFER_INDEPENDENT_OF_RESPONSE_SUCCESS_IN_FIXTURE__PHYSICAL_GATE_OPEN'
        ),
        'matched_negative_oracle_discrimination_preserved': (
            transport['checks']['negative_success_discriminates_oracle_attempt']
            and transport['checks']['negative_wrap_error_preserves_negative_oracle_discrimination']
        ),
        'abort_paths_pass': (
            all(abort['checks'].values())
            and abort['verdict'] == 'ABORT_PATHS_PASS__C16_LABEL_CORRECTION__TERMINAL_HALT_CONFIRMED'
        ),
        'c16_label_corrected_terminal_conclusion_retained': (
            abort['checks']['data_vector_and_stub_are_correct']
            and abort['checks']['prefetch_vector_and_stub_are_correct']
            and abort['checks']['no_return_to_faulting_context']
            and abort['checks']['both_reach_real_halt_loop']
        ),
        'all_physical_execution_flags_remain_false': all(
            report.get('physical_execution_proved') is False
            for report in reports.values()
        ),
        'no_closed_route_reopened': prior['no_closed_route_reopened'] is True,
    }
    assert all(checks.values()), checks

    artifacts = {
        'prior_matrix': artifact('verify_lidar_x1_x3_mechanism_matrix.py', 'lidar-x1-x3-mechanism-matrix.json'),
        'x3_alignment': artifact('verify_lidar_x3_alignment.py', 'lidar-x3-alignment-fidelity.json'),
        'zero_callback_alignment': artifact('verify_lidar_zero_callback_alignment.py', 'zero-callback-alignment-audit.json'),
        'real_sink_alignment': artifact('verify_lidar_real_sink_alignment.py', 'real-sink-alignment-audit.json'),
        'real_usb_queue': artifact('verify_lidar_real_usb_queue.py', 'real-usb-queue.json'),
        'zero_callback_real_usb': artifact('verify_lidar_zero_callback_real_usb.py', 'zero-callback-real-usb.json'),
        'transport_faults': artifact('verify_lidar_zero_callback_transport_faults.py', 'zero-callback-transport-faults.json'),
        'abort_paths': artifact('verify_lidar_abort_paths.py', 'lidar-abort-path-fidelity.json'),
    }
    routes = list(prior['routes']) + [
        {
            'route': 'real pinned USB response queue in the aligned host chain',
            'status': 'REAL_QUEUE_LOGIC_PASS__TRANSPORT_COMPLETION_STILL_SYNTHETIC',
            'evidence': ['generated/real-usb-queue.json', 'generated/zero-callback-real-usb.json'],
            'boundary': (
                'The queue at 0x41e1ccb4 executes its real request construction, error paths, '
                'write call, event wait, and return epilogue. USB controller/PHY/DMA/interrupt '
                'completion and timing remain synthetic; BSS fixture state is hand-seeded.'
            ),
        },
        {
            'route': 'USB response failure versus aligned sparse-epilogue transfer',
            'status': 'HOST_MODEL_TRANSFER_INDEPENDENT_OF_QUEUE_SUCCESS__PHYSICAL_REACHABILITY_UNPROVED',
            'evidence': ['generated/zero-callback-transport-faults.json'],
            'boundary': (
                'Wrap/final write and event errors leave stage-2 arrival and deliberate halt '
                'unchanged in the fixture. The real response callers discard the queue return '
                'value. The matched negative still suppresses the OKAYRCP96 attempt. This does '
                'not establish physical transport behavior, execution, recovery, or reboot cause.'
            ),
        },
        {
            'route': 'data-abort and prefetch-abort exception paths',
            'status': 'C16_LABEL_CORRECTED__TERMINAL_HALT_CONFIRMED__ROUTE_REMAINS_CLOSED',
            'evidence': ['generated/lidar-abort-path-fidelity.json'],
            'boundary': (
                'The older C16 verifier labeled the prefetch path as data abort. The actual data '
                'path is vector 0x10 -> 0x41e192ec -> 0x41e22070 -> 0x41e196a0; prefetch is '
                'vector 0x0c -> 0x41e192d0 -> 0x41e22078 -> 0x41e196b4. Both execute the real '
                'reporter, disable IRQs, and reach 0x41e10042 without returning in the synthetic '
                'exception fixture. C16’s terminal-route conclusion is retained.'
            ),
        },
    ]
    report = {
        'verifier': 'verify_lidar_x1_x3_fidelity_matrix.py',
        'classification': 'additive host-only evidence synthesis with report checks; not independent review or physical validation',
        'host_only': True,
        'device_operation': 'none',
        'lk_sha256': LK_SHA256,
        'physical_execution_proved': False,
        'physical_reboot_reproduced': False,
        'control_transfer_proved': 'host-emulation-only',
        'hardware_readiness': 'NOT_ESTABLISHED',
        'research_scope': 'HOST_ONLY_X1_X3_RESEARCH_COMPLETE__PHYSICAL_EXECUTION_REMAINS_UNPROVED',
        'x1_status': 'HOST_MECHANISM_IDENTIFIED__QUEUE_SUCCESS_NOT_REQUIRED_IN_FIXTURE__PHYSICAL_REACHABILITY_UNPROVED',
        'x3_status': 'RESOLVED_ARCHITECTURE_REJECTS_ODD_BASE_LDM',
        'abort_path_status': 'DATA_PREFETCH_LABELS_CORRECTED__BOTH_TERMINAL_IN_REAL_LK_PATH_MODEL',
        'c16_disposition': 'LABEL_CORRECTED__TERMINAL_CONCLUSION_RETAINED__NO_ROUTE_REOPENED',
        'routes': routes,
        'artifacts': artifacts,
        'checks': checks,
        'verdict': 'X1_X3_FIDELITY_MATRIX_PASS__PHYSICAL_RUNTIME_GATE_OPEN',
        'remaining_gate': (
            'Host-only analysis cannot validate the hand-seeded exact-unit LK heap/frame/peripheral '
            'fixture or physical reachability. That gate requires exact-unit runtime evidence and a '
            'separately authorized discriminating observation channel; static Ghidra snapshots and '
            'preloader SRAM captures do not satisfy it.'
        ),
        'no_closed_route_reopened': True,
    }
    OUT.write_text(json.dumps(report, indent=2) + '\n')
    print('CHECKS=' + json.dumps(checks, sort_keys=True))
    print('VERDICT=' + report['verdict'])
    print('REPORT=' + str(OUT))


if __name__ == '__main__':
    main()
