#!/usr/bin/env python3
"""Guarded physical runner for LIDAR Stage-2 LK-gadget probes.

Default invocation validates the reset artifact only.  Live mode sends one
selected exact 648-byte sparse image through flash:unlock, records USB
transitions, and never retries, restores, reboots, or issues another device
command automatically.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SERIAL = '<serial>'
PRODUCT = 'LIDAR'
LK_BUILD = '8680deb-20220401_081552'
RUNS = ROOT / 'device-runs'
PROBES = {
    'reset': {
        'artifact': ROOT / 'generated/stage2-reset-probe-lidar.bin',
        'sha256': 'dc4c0523bfcd93c218bb5304636523951743c057f1ba324e9e5241ca4ca28076',
        'fill': 0x41E11DEB,
        'ack': 'I-UNDERSTAND-THIS-TRIGGERS-WDT-RESET',
        'tag': 'stage2-reset-probe',
        'observe_s': 45.0,
    },
    'wdt-control': {
        'artifact': ROOT / 'generated/stage2-wdt-control-lidar.bin',
        'sha256': 'e7cfde3872bbc215910e14742a1ec289ecc7dc9c55b348327118c9f2a5f3cee3',
        'fill': 0x41E11CFD,
        'ack': 'I-UNDERSTAND-THIS-DISABLES-WDT-AND-HANGS',
        'tag': 'stage2-wdt-control',
        'observe_s': 120.0,
    },
}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def invoke(args: list[str], timeout: float = 15) -> tuple[int, str]:
    proc = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    return proc.returncode, (proc.stdout or '') + (proc.stderr or '')


def usb_ids() -> list[str]:
    ids: list[str] = []
    root = Path('/sys/bus/usb/devices')
    for vendor in root.glob('*/idVendor'):
        try:
            product = vendor.with_name('idProduct').read_text().strip().lower()
            ids.append(f'{vendor.read_text().strip().lower()}:{product}')
        except OSError:
            continue
    return sorted(ids)


def getvar(name: str) -> str:
    rc, text = invoke(['fastboot', '-s', SERIAL, 'getvar', name])
    if rc:
        raise RuntimeError(f'fastboot getvar {name} failed: {text.strip()}')
    return text


def validate_artifact(probe: dict[str, object]) -> None:
    artifact = probe['artifact']
    assert isinstance(artifact, Path)
    data = artifact.read_bytes()
    assert len(data) == 648
    assert digest(artifact) == probe['sha256']
    assert data[:4] == bytes.fromhex('3aff26ed')
    assert int.from_bytes(data[0x28:0x2c], 'little') == probe['fill']
    print(f"artifact OK: {probe['sha256']} ({len(data)} bytes), FILL=0x{probe['fill']:08x}")


def preflight() -> dict[str, object]:
    rc, devices = invoke(['fastboot', 'devices'])
    if rc or not any(line.split() and line.split()[0] == SERIAL for line in devices.splitlines()):
        raise RuntimeError(f'exact target {SERIAL} is not present in fastboot')
    product = getvar('product')
    lk = getvar('lk_build_desc')
    unlock = getvar('unlock_status')
    if PRODUCT not in product or LK_BUILD not in lk or 'false' not in unlock.lower():
        raise RuntimeError(f'identity/state mismatch: product={product!r} lk={lk!r} unlock={unlock!r}')
    ids = usb_ids()
    if '0bb4:0c01' not in ids:
        raise RuntimeError(f'expected fastboot USB 0bb4:0c01 absent: {ids}')
    return {'devices': devices, 'product': product, 'lk_build_desc': lk,
            'unlock_status': unlock, 'usb_ids': ids}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--run', action='store_true')
    ap.add_argument('--probe', choices=PROBES, default='reset')
    ap.add_argument('--ack', default='', help='required exact value depends on --probe')
    ns = ap.parse_args()
    probe = PROBES[ns.probe]
    validate_artifact(probe)
    if not ns.run:
        print('host-only validation complete; no device command issued')
        return 0
    if ns.ack != probe['ack']:
        print(f"REFUSED: pass --ack {probe['ack']}", file=sys.stderr)
        return 2

    identity = preflight()
    run = RUNS / f"{time.strftime('%Y%m%dT%H%M%SZ')}-{probe['tag']}"
    run.mkdir(parents=True, exist_ok=False)
    (run / 'identity.json').write_text(json.dumps(identity, indent=2) + '\n')

    artifact = probe['artifact']
    assert isinstance(artifact, Path)
    command = ['fastboot', '-s', SERIAL, 'flash', 'unlock', str(artifact)]
    started_wall = time.time()
    started = time.monotonic()
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    initial = usb_ids()
    transitions: list[dict[str, object]] = [{'t_s': 0.0, 'usb_ids': initial}]
    previous = initial
    disconnected = False
    deadline = started + probe['observe_s']

    while time.monotonic() < deadline:
        now_ids = usb_ids()
        if now_ids != previous:
            transitions.append({'t_s': round(time.monotonic() - started, 4), 'usb_ids': now_ids})
            previous = now_ids
        if '0bb4:0c01' not in now_ids:
            disconnected = True
        if disconnected and '0bb4:0c01' in now_ids:
            break
        if proc.poll() is not None and not disconnected and time.monotonic() - started >= 10.0:
            break
        time.sleep(0.05)

    if proc.poll() is None:
        proc.kill()
    stdout, stderr = proc.communicate()
    result = {
        'probe': ns.probe,
        'artifact': str(artifact),
        'sha256': probe['sha256'],
        'fill': f"0x{probe['fill']:08x}",
        'started_unix': started_wall,
        'duration_s': round(time.monotonic() - started, 4),
        'command_returncode': proc.returncode,
        'stdout': stdout,
        'stderr': stderr,
        'fastboot_disconnected': disconnected,
        'fastboot_reappeared': disconnected and '0bb4:0c01' in previous,
        'usb_transitions': transitions,
        'automatic_follow_up': False,
    }
    (run / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    print(f'evidence: {run}')
    print('No retry, reboot, restore, or follow-up command was issued.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
