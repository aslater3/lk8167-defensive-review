#!/usr/bin/env python3
"""Owner-run delivery harness for the bounded two-stage LIDAR chain.

Default invocation is host-only package validation. Device writes require exactly one
of --stage1/--stage2 plus the explicit acknowledgement. Stages are intentionally
separate: Stage 1 must be followed by an LK restart so GPT is reparsed before Stage 2.
"""
from __future__ import annotations
import argparse, hashlib, json, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / 'generated/two-stage-chain-manifest.json'
SERIAL = '<serial>'
ACK = 'I-UNDERSTAND-THIS-WRITES-THE-DEVICE'
EXPECTED_PRODUCT = 'LIDAR'
EXPECTED_LK = '8680deb-20220401_081552'
EXPECTED_SOURCE_GPT = 'aad8406a6fa9de6e03e5267ab752c7169bdf7139332675bc777644828d69d148'
EXPECTED_STAGE1 = '3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503'
EXPECTED_STAGE2 = 'c79b40e5b221f7025c56971f7d399efc7b87bf1b5eae999203311ea87ef0fc03'
RUNS = ROOT / 'device-runs'


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def invoke(args: list[str], timeout: int = 30) -> tuple[int, str]:
    proc = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    return proc.returncode, (proc.stdout or '') + (proc.stderr or '')


def package() -> tuple[dict, Path, Path]:
    manifest = json.loads(MANIFEST.read_text())
    stage1 = Path(manifest['synthetic']['path'])
    stage2 = Path(manifest['stage2']['path'])
    assert stage1.stat().st_size == 17408, 'Stage 1 must be exactly 34 sectors'
    assert manifest['source_sha256'] == EXPECTED_SOURCE_GPT
    assert digest(stage1) == manifest['synthetic']['sha256'] == EXPECTED_STAGE1
    assert stage2.stat().st_size == 648
    assert digest(stage2) == manifest['stage2']['sha256'] == EXPECTED_STAGE2
    assert manifest['edit']['first_lba'] == 30720
    assert manifest['edit']['last_lba'] == 51199
    print(f'package OK: stage1={digest(stage1)} ({stage1.stat().st_size} bytes)')
    print(f'package OK: stage2={digest(stage2)} ({stage2.stat().st_size} bytes)')
    return manifest, stage1, stage2


def getvar(name: str) -> str:
    _, text = invoke(['fastboot', '-s', SERIAL, 'getvar', name], 15)
    return text


def preflight() -> dict[str, str]:
    rc, devices = invoke(['fastboot', 'devices'], 15)
    if rc or not any(line.split() and line.split()[0] == SERIAL for line in devices.splitlines()):
        raise RuntimeError(f'target {SERIAL} is not the attached fastboot device')
    product = getvar('product')
    lk = getvar('lk_build_desc')
    if EXPECTED_PRODUCT not in product:
        raise RuntimeError(f'product identity mismatch: {product.strip()!r}')
    if EXPECTED_LK not in lk:
        raise RuntimeError(f'LK identity mismatch: {lk.strip()!r}')
    return {'devices': devices, 'product': product, 'lk_build_desc': lk}


def main() -> int:
    ap = argparse.ArgumentParser()
    modes = ap.add_mutually_exclusive_group()
    modes.add_argument('--stage1', action='store_true', help='write bounded synthetic primary GPT')
    modes.add_argument('--stage2', action='store_true', help='deliver corrected sparse image after LK reparse')
    ap.add_argument('--ack', default='', help=f'required exact value: {ACK}')
    ns = ap.parse_args()
    manifest, stage1, stage2 = package()
    if not (ns.stage1 or ns.stage2):
        print('host-only validation complete; no device command issued')
        return 0
    if ns.ack != ACK:
        print(f'REFUSED: pass --ack {ACK}', file=sys.stderr)
        return 2

    identity = preflight()
    tag = 'stage1-gpt-rename' if ns.stage1 else 'stage2-sparse'
    run = RUNS / f"{time.strftime('%Y%m%dT%H%M%SZ')}-{tag}"
    run.mkdir(parents=True, exist_ok=False)
    (run / 'identity.json').write_text(json.dumps(identity, indent=2))
    artifact = stage1 if ns.stage1 else stage2
    record = {'stage': 1 if ns.stage1 else 2, 'artifact': str(artifact),
              'sha256': digest(artifact), 'manifest': manifest}

    try:
        rc, output = invoke(['fastboot', '-s', SERIAL, 'flash', 'unlock', str(artifact)],
                            45 if ns.stage1 else 30)
        record.update({'timed_out': False, 'returncode': rc, 'output': output})
        print(output, end='')
    except subprocess.TimeoutExpired as exc:
        def text(value: object) -> str:
            if isinstance(value, bytes):
                return value.decode(errors='replace')
            return value if isinstance(value, str) else ''
        record.update({'timed_out': True, 'returncode': None,
                       'output': text(exc.stdout) + text(exc.stderr)})
        print('fastboot timed out; Stage 2 paint/halt is possible')
    (run / 'result.json').write_text(json.dumps(record, indent=2) + '\n')
    print(f'evidence: {run}')
    if ns.stage1:
        print('Stage 1 command returned. Restart LK, re-confirm the exact identity, then run --stage2.')
        print('Do not pad or resend Stage 1 as a 10 MiB image.')
    else:
        print('Read 512 bytes from eMMC USER offset 0x00F00000 and run verify_stage2_marker.py.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
