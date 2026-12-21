#!/usr/bin/env python3
"""Host-only transport-fault matrix for the aligned zero-callback chain.

Run with:
  uv run --with unicorn --with capstone python verify_lidar_zero_callback_transport_faults.py

The real pinned USB queue executes. USB write completion, event waiting, and the
larger heap/frame/peripheral fixture remain synthetic. No device is accessed.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

import verify_lidar_zero_callback_real_usb as base

ROOT = Path(__file__).resolve().parent
GENERATED = ROOT / 'generated'
OUT = GENERATED / 'zero-callback-transport-faults.json'
QUEUE_REPORT = GENERATED / 'real-usb-queue.json'
DEFAULT_REPORT = GENERATED / 'zero-callback-real-usb.json'
DEFAULT_REPORT_SHA256 = 'caa50c31a2f7ce902d809de5135f364129dd2a9e8ed03a7f433cd2a7c237c35d'
LK = Path('../rea-analysis/lidar2022-lk-payload.bin')
LK_SHA256 = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
BASE_ADDRESS = 0x41E00000


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path: Path) -> dict:
    return json.loads(path.read_text())


def static_caller_evidence() -> dict[str, object]:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    instructions = {
        insn.address: (insn.bytes.hex(), insn.mnemonic, insn.op_str)
        for insn in md.disasm(
            blob[0x41E1CD20 - BASE_ADDRESS:0x41E1CDA0 - BASE_ADDRESS],
            0x41E1CD20,
        )
    }
    expected = {
        0x41E1CD58: ('fff7acff', 'bl', '#0x41e1ccb4'),
        0x41E1CD5C: ('13b0', 'add', 'sp, #0x4c'),
        0x41E1CD5E: ('30bd', 'pop', '{r4, r5, pc}'),
        0x41E1CD96: ('fff78dff', 'bl', '#0x41e1ccb4'),
        0x41E1CD9A: ('10b0', 'add', 'sp, #0x40'),
        0x41E1CD9C: ('10bd', 'pop', '{r4, pc}'),
    }
    for address, wanted in expected.items():
        assert instructions.get(address) == wanted, (hex(address), instructions.get(address))
    return {
        'queue': hex(base.USB_QUEUE),
        'call_sites': {hex(address): instructions[address] for address in expected},
        'return_value_consumed': False,
        'conclusion': (
            'Both real response epilogues branch to the queue and immediately restore SP/frame '
            'without comparing or moving r0. Queue success is therefore not an input to the '
            'modeled post-response control flow.'
        ),
    }


def run_case(name: str, *, negative: bool = False, fault: dict | None = None,
             early: bool = False) -> dict:
    return base.run_sequence(
        name,
        10,
        negative=negative,
        usb_return=True,
        real_usb_queue=True,
        early_final_at_wrap=early,
        transport_fault=fault,
    )


def command(report: dict, name: str) -> dict:
    return base.command(report, name)


def has_oracle_attempt(row: dict) -> bool:
    return any(call['bytes'] == 'OKAYRCP96' for call in row['queue_calls'])


def stage2_halted(row: dict) -> bool:
    return row['stage2_arrival'] == hex(base.STAGE2) and row['halt_reached'] == 1


def summarize(report: dict) -> dict:
    leaks = [row for row in report['commands'] if row['name'].startswith('leak_')]
    commands = {}
    for row in report['commands']:
        if row['name'].startswith('leak_'):
            continue
        commands[row['name']] = {
            key: row.get(key)
            for key in [
                'name', 'stop_reason', 'returned', 'stage2_arrival', 'halt_reached',
                'common_epilogues', 'direct_epilogues', 'fill_stores', 'queue_calls',
                'real_usb_writes', 'real_event_waits', 'response_state_after',
                'final_pc', 'final_sp', 'heap_readback',
            ]
        }
    return {
        'leaks': {
            'count': len(leaks),
            'all_returned': all(row['returned'] for row in leaks),
            'response_bytes': sorted({
                call['bytes'] for row in leaks for call in row['queue_calls']
            }),
            'fill_stores_total': sum(row['fill_stores'] for row in leaks),
        },
        'commands': commands,
        'events': report['events'],
        'mmio_writes': report['mmio_writes'],
        'alignment_events': report['alignment_events'],
        'faults': report['faults'],
        'errors': report['errors'],
    }


def main() -> None:
    assert sha256(LK) == LK_SHA256
    caller = static_caller_evidence()
    queue_report = load(QUEUE_REPORT)
    default_report = load(DEFAULT_REPORT)
    fault_cases = {
        'wrap_write_error': {'command': 'wrap', 'queue': 1, 'type': 'write_error'},
        'wrap_event_error': {'command': 'wrap', 'queue': 1, 'type': 'event_error'},
        'final_q1_write_error': {'command': 'final', 'queue': 1, 'type': 'write_error'},
        'final_q2_write_error': {'command': 'final', 'queue': 2, 'type': 'write_error'},
        'final_q2_event_error': {'command': 'final', 'queue': 2, 'type': 'event_error'},
        'early_wrap_write_error': {'command': 'wrap', 'queue': 1, 'type': 'write_error'},
        'negative_wrap_write_error': {'command': 'wrap', 'queue': 1, 'type': 'write_error'},
    }
    raw = {
        'positive_success': run_case('positive_success'),
        'negative_success': run_case('negative_success', negative=True),
        'wrap_write_error': run_case('wrap_write_error', fault=fault_cases['wrap_write_error']),
        'wrap_event_error': run_case('wrap_event_error', fault=fault_cases['wrap_event_error']),
        'final_q1_write_error': run_case('final_q1_write_error', fault=fault_cases['final_q1_write_error']),
        'final_q2_write_error': run_case('final_q2_write_error', fault=fault_cases['final_q2_write_error']),
        'final_q2_event_error': run_case('final_q2_event_error', fault=fault_cases['final_q2_event_error']),
        'early_wrap_write_error': run_case(
            'early_wrap_write_error', fault=fault_cases['early_wrap_write_error'], early=True
        ),
        'negative_wrap_write_error': run_case(
            'negative_wrap_write_error', negative=True,
            fault=fault_cases['negative_wrap_write_error'],
        ),
    }
    positive_final = command(raw['positive_success'], 'final')
    negative_final = command(raw['negative_success'], 'final')
    wrap_write = raw['wrap_write_error']
    wrap_event = raw['wrap_event_error']
    final_q1 = command(raw['final_q1_write_error'], 'final')
    final_q2_write = command(raw['final_q2_write_error'], 'final')
    final_q2_event = command(raw['final_q2_event_error'], 'final')
    early = raw['early_wrap_write_error']
    negative_wrap = raw['negative_wrap_write_error']

    transport_event_names = {'transport_write_error_injected', 'transport_event_error_injected'}
    fault_injection_counts = {
        name: sum(event.get('event') in transport_event_names for event in report['events'])
        for name, report in raw.items()
    }
    queue_cases = {case['name']: case for case in queue_report['cases']}
    checks = {
        'positive_success_reaches_stage2_and_oracle_attempt': (
            stage2_halted(positive_final) and has_oracle_attempt(positive_final)
        ),
        'negative_success_discriminates_oracle_attempt': (
            stage2_halted(negative_final) and not has_oracle_attempt(negative_final)
            and len(negative_final['queue_calls']) == 1
        ),
        'wrap_write_error_marks_error_and_preserves_transfer': (
            command(wrap_write, 'wrap')['response_state_after'] == '0x3'
            and command(wrap_write, 'wrap')['returned']
            and not command(wrap_write, 'wrap')['real_event_waits']
            and stage2_halted(command(wrap_write, 'final'))
            and has_oracle_attempt(command(wrap_write, 'final'))
        ),
        'wrap_event_error_marks_error_and_preserves_transfer': (
            command(wrap_event, 'wrap')['response_state_after'] == '0x3'
            and command(wrap_event, 'wrap')['returned']
            and len(command(wrap_event, 'wrap')['real_event_waits']) == 1
            and stage2_halted(command(wrap_event, 'final'))
            and has_oracle_attempt(command(wrap_event, 'final'))
        ),
        'final_first_write_error_skips_first_wait_but_preserves_transfer': (
            len(final_q1['real_usb_writes']) == 2
            and len(final_q1['real_event_waits']) == 1
            and stage2_halted(final_q1) and has_oracle_attempt(final_q1)
        ),
        'final_oracle_write_error_marks_error_after_stage2': (
            final_q2_write['response_state_after'] == '0x3'
            and len(final_q2_write['real_usb_writes']) == 2
            and len(final_q2_write['real_event_waits']) == 1
            and stage2_halted(final_q2_write) and has_oracle_attempt(final_q2_write)
        ),
        'final_oracle_event_error_marks_error_after_stage2': (
            final_q2_event['response_state_after'] == '0x3'
            and len(final_q2_event['real_event_waits']) == 2
            and stage2_halted(final_q2_event) and has_oracle_attempt(final_q2_event)
        ),
        'early_wrap_error_still_completes_wrap_and_transfer': (
            any(event['event'] == 'final_download_request_arrived' for event in early['events'])
            and any(event['event'] == 'wrap_returned_with_final_request_pending' for event in early['events'])
            and command(early, 'wrap')['returned']
            and command(early, 'wrap')['response_state_after'] == '0x3'
            and stage2_halted(command(early, 'final'))
            and has_oracle_attempt(command(early, 'final'))
        ),
        'negative_wrap_error_preserves_negative_oracle_discrimination': (
            command(negative_wrap, 'wrap')['response_state_after'] == '0x3'
            and stage2_halted(command(negative_wrap, 'final'))
            and not has_oracle_attempt(command(negative_wrap, 'final'))
        ),
        'faults_injected_exactly_once': all(
            fault_injection_counts[name] == 1 for name in fault_cases
        ) and fault_injection_counts['positive_success'] == 0
            and fault_injection_counts['negative_success'] == 0,
        'no_alignment_events_faults_or_errors': all(
            not report['alignment_events'] and not report['faults'] and not report['errors']
            for report in raw.values()
        ),
        'zero_storage_sink_calls': all(
            row['sink_calls'] == 0 for report in raw.values() for row in report['commands']
        ),
        'real_caller_discards_queue_return': caller['return_value_consumed'] is False,
        'standalone_queue_error_semantics_preserved': (
            all(queue_report['checks'].values())
            and queue_cases['write_error']['return_value'] == '0xffffffff'
            and queue_cases['write_error']['response_state_after'] == '0x3'
            and queue_cases['event_error']['return_value'] == '0xffffffff'
            and queue_cases['event_error']['response_state_after'] == '0x3'
        ),
        'default_real_usb_report_unchanged': (
            sha256(DEFAULT_REPORT) == DEFAULT_REPORT_SHA256
            and all(default_report['checks'].values())
        ),
    }
    verdict = (
        'TRANSPORT_FAULT_MATRIX_PASS__TRANSFER_INDEPENDENT_OF_RESPONSE_SUCCESS_IN_FIXTURE__PHYSICAL_GATE_OPEN'
        if all(checks.values()) else 'TRANSPORT_FAULT_MATRIX_FAIL'
    )
    report = {
        'verifier': 'verify_lidar_zero_callback_transport_faults.py',
        'classification': 'host-only real-queue transport-fault matrix; not hardware validation',
        'host_only': True,
        'device_operation': 'none',
        'physical_execution_proved': False,
        'physical_reboot_reproduced': False,
        'control_transfer_proved': 'host-emulation-only',
        'hardware_readiness': 'NOT_ESTABLISHED',
        'lk_sha256': LK_SHA256,
        'artifacts': {
            'base_verifier': {'path': 'verify_lidar_zero_callback_real_usb.py', 'sha256': sha256(ROOT / 'verify_lidar_zero_callback_real_usb.py')},
            'default_report': {'path': 'generated/zero-callback-real-usb.json', 'sha256': sha256(DEFAULT_REPORT)},
            'standalone_queue_report': {'path': 'generated/real-usb-queue.json', 'sha256': sha256(QUEUE_REPORT)},
        },
        'fixture': load(DEFAULT_REPORT)['fixture'],
        'static_caller_evidence': caller,
        'fault_injection_counts': fault_injection_counts,
        'cases': {name: summarize(case) for name, case in raw.items()},
        'checks': checks,
        'verdict': verdict,
        'x1_implication': (
            'In this explicit fixture, the aligned sparse-epilogue transfer and stage-2 arrival '
            'do not depend on USB queue success. The matched negative still suppresses the '
            'OKAYRCP96 attempt. This is not evidence of physical execution, physical transport '
            'behavior, clean return, recovery, or reboot cause.'
        ),
        'boundary': (
            'USB write/event completion is synthetic; controller, PHY, DMA, interrupts, '
            'enumeration, timing, and the larger hand-seeded runtime fixture remain unvalidated. '
            'No device operation was performed.'
        ),
    }
    OUT.write_text(json.dumps(report, indent=2) + '\n')
    print('CHECKS=' + json.dumps(checks, sort_keys=True))
    for name, case in report['cases'].items():
        print('CASE', name, json.dumps(case['commands'], sort_keys=True))
    print('VERDICT=' + verdict)
    print('REPORT=' + str(OUT))


if __name__ == '__main__':
    main()
