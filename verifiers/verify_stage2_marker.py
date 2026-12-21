#!/usr/bin/env python3
"""Verify the corrected stage-2 proof sector in an eMMC readback."""
from __future__ import annotations
import argparse, hashlib
from pathlib import Path

OFFSET = 0x00F00000
SIZE = 0x200
MARKER = b'LK-PWNED-EXEC-PROOF\n'
DESCRIPTOR = b'TARGET=EMMC_USER OFFSET=0x00F00000 LEN=0x200\n'


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('readback', type=Path, help='512-byte target sector or a full USER-region dump')
    ap.add_argument('--full-user-dump', action='store_true', help='read sector at raw offset 0x00F00000')
    ns = ap.parse_args()
    data = ns.readback.read_bytes()
    if ns.full_user_dump:
        if len(data) < OFFSET + SIZE:
            print(f'FAIL: dump is only {len(data)} bytes; need at least {OFFSET + SIZE}')
            return 2
        sector = data[OFFSET:OFFSET + SIZE]
    else:
        if len(data) != SIZE:
            print(f'FAIL: sector readback must be exactly 512 bytes, got {len(data)}')
            return 2
        sector = data
    print(f'sector sha256={hashlib.sha256(sector).hexdigest()}')
    checks = {
        'marker at sector start': sector.startswith(MARKER),
        'target descriptor present': DESCRIPTOR in sector,
        'build identity present': b'BUILD=LIDAR-2022 LK=8680deb-20220401_081552\n' in sector,
        'zero-padded remainder': sector.rstrip(b'\0').endswith(b'081552\n'),
    }
    for name, passed in checks.items():
        print(('PASS' if passed else 'FAIL') + ': ' + name)
    if all(checks.values()):
        print('VERDICT: persistent execution marker matches the corrected stage-2 image')
        return 0
    print('VERDICT: marker absent or invalid')
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
