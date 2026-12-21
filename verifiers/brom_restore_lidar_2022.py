#!/usr/bin/env python3
"""Restore the exact LIDAR 2022 USER regions damaged by the 10 MiB raw write.

Default mode is offline-only. Live mode requires both --run and
--allow-brom-write, pins the BootROM MEID to the exact <serial> unit,
archives every current target twice, validates the untouched backup GPT, writes
only differing regions in retryable <=1 MiB chunks, and verifies all readbacks.
It never writes BOOT0/BOOT1/RPMB and never reboots the target.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

from datetime import datetime, timezone
from pathlib import Path

ROOT = Path('.')
DEVICE = Path('workspaces/scratch/echo-plus-2-root/local/device')
BOOTSTRAP = Path('workspaces/scratch/echo-plus-2-root/src/bootstrap')
MTKCLIENT = Path('workspaces/scratch/echo-plus-2-root/local/tools/mtkclient')
RUNS = ROOT / 'recovery-runs'
SECTOR = 512
USER_BYTES = 7_818_182_656
USER_SECTORS = USER_BYTES // SECTOR
TARGET_MEID_SHA256 = 'de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d'
CHUNK = 1024 * 1024
TRIES = 3

STOCK_WINDOW = DEVICE / 'gpt-huge-overflow-20261123/restore-lba0-20479.bin'
STOCK_WINDOW_SIZE = 10 * 1024 * 1024
STOCK_WINDOW_SHA256 = '4874596386cf93fffc5e40ffed96059be10b2ad149ca0e2f4cb26f68295eb67f'
GPT_CURRENT = DEVICE / 'gpt-recovery-carve-current'
PRIMARY_GPT = GPT_CURRENT / 'gpt-primary-34sectors.img'
BACKUP_GPT = GPT_CURRENT / 'gpt-backup-33sectors.img'
EXPECTED_BACKUP_SHA256 = 'e0945193304b9f4767e37ee2d3e4c18af996de1dab61c090257c0b8a050e8c81'
EXPECTED_PRIMARY_SHA256 = 'aad8406a6fa9de6e03e5267ab752c7169bdf7139332675bc777644828d69d148'
EXPECTED_STAGE1_SHA256 = '3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503'
PROOF_OFFSET = 0x00F00000
PROOF_SIZE = 0x200
PROOF_MARKER = b'LK-PWNED-EXEC-PROOF\n'
PROOF_DESCRIPTOR = b'TARGET=EMMC_USER OFFSET=0x00F00000 LEN=0x200\n'
TARGET_PINS = {
    'kb': 'd4ce3f364fd8364fead70dd5bea8b0afa3911a0c7ae486c287f034465b940c57',
    'dkb': '30e14955ebf1352266dc2ff8067e68104607e750abb9d3b36582b8af909fcb58',
    'lk_a': '362cb2ae27a61f21cb7cf975a923d99660a2c2d9b656e487c69220e723232d3c',
    'tee1': 'f0a3843cd6fa15967cd4769e4511eadada82ecbf10cd4403e0bbc1e4c6a5f50e',
    'lk_b': '362cb2ae27a61f21cb7cf975a923d99660a2c2d9b656e487c69220e723232d3c',
    'gpt_primary': EXPECTED_PRIMARY_SHA256,
}
EXPECTED_LAYOUT = {
    'kb': (2048, 1048576), 'dkb': (4096, 1048576),
    'lk_a': (6144, 1048576), 'tee1': (8192, 5242880),
    'lk_b': (18432, 1048576), 'tee2': (20480, 5242880),
    'expdb': (30720, 10485760),
    'userdata': (5295104, 5073518080),
    'recovery': (15204319, 33554432),
}

sys.path.insert(0, str(BOOTSTRAP))
import full_dump  # type: ignore[import-not-found]  # noqa: E402
import lidar_recovery as lr  # type: ignore[import-not-found]  # noqa: E402


class RestoreError(RuntimeError):
    pass


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stamp() -> str:
    return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')


def sources() -> list[dict]:
    window = STOCK_WINDOW.read_bytes()
    if (len(window), sha(window)) != (STOCK_WINDOW_SIZE, STOCK_WINDOW_SHA256):
        raise RestoreError(f'exact-unit stock-window pin mismatch: {STOCK_WINDOW}')
    gpt = PRIMARY_GPT.read_bytes()
    if len(gpt) != 34 * SECTOR or sha(gpt) != EXPECTED_PRIMARY_SHA256:
        raise RestoreError('current recovery-carve primary GPT pin mismatch')
    info, parts = full_dump.parse_gpt_generic(gpt, 0, SECTOR, USER_BYTES)
    for name, expected in EXPECTED_LAYOUT.items():
        got = parts.get(name)
        if got is None or (got['lba'], got['bytes']) != expected:
            raise RestoreError(f'GPT geometry mismatch for {name}: {got} != {expected}')
    if info['backup_lba'] != USER_SECTORS - 1:
        raise RestoreError('GPT backup LBA does not match exact USER geometry')

    targets = [
        {'name': 'kb', 'lba': 2048, 'data': window[2048 * SECTOR:4096 * SECTOR]},
        {'name': 'dkb', 'lba': 4096, 'data': window[4096 * SECTOR:6144 * SECTOR]},
        {'name': 'lk_a', 'lba': 6144, 'data': window[6144 * SECTOR:8192 * SECTOR]},
        {'name': 'tee1', 'lba': 8192, 'data': window[8192 * SECTOR:18432 * SECTOR]},
        {'name': 'lk_b', 'lba': 18432, 'data': window[18432 * SECTOR:20480 * SECTOR]},
        # GPT is deliberately last: interruption cannot expose a new partition
        # map before the boot-critical absolute regions have been restored.
        {'name': 'gpt_primary', 'lba': 0, 'data': gpt},
    ]
    for target in targets:
        if sha(target['data']) != TARGET_PINS[target['name']]:
            raise RestoreError(f"exact-unit target pin mismatch: {target['name']}")
    backup = BACKUP_GPT.read_bytes()
    if len(backup) != 33 * SECTOR or sha(backup) != EXPECTED_BACKUP_SHA256:
        raise RestoreError(f'exact-unit backup-GPT pin mismatch: {BACKUP_GPT}')
    return targets


def retry_read(da, offset: int, length: int) -> bytes:
    out = bytearray()
    for pos in range(0, length, CHUNK):
        size = min(CHUNK, length - pos)
        for attempt in range(1, TRIES + 1):
            try:
                data = da.readflash(offset + pos, size, '', parttype='user', display=False)
                if isinstance(data, (bytes, bytearray)) and len(data) == size:
                    out.extend(data)
                    break
                raise RestoreError(f'short read: {None if data is None else len(data)}/{size}')
            except Exception:
                if attempt == TRIES:
                    raise
                time.sleep(0.25 * attempt)
    return bytes(out)


def read_twice(da, offset: int, length: int) -> bytes:
    a, b = retry_read(da, offset, length), retry_read(da, offset, length)
    if a != b:
        raise RestoreError(f'double-read mismatch at {offset:#x}+{length:#x}')
    return a


def retry_write(da, offset: int, data: bytes) -> None:
    for pos in range(0, len(data), CHUNK):
        piece = data[pos:pos + CHUNK]
        for attempt in range(1, TRIES + 1):
            try:
                ok = da.writeflash(offset + pos, len(piece), '', parttype='user',
                                   wdata=piece, display=False)
                if not ok:
                    raise RestoreError('writeflash returned false')
                if retry_read(da, offset + pos, len(piece)) != piece:
                    raise RestoreError('immediate chunk readback mismatch')
                break
            except Exception:
                if attempt == TRIES:
                    raise
                time.sleep(0.25 * attempt)


def validate_backup_gpt(da, expected_primary: bytes, out: Path, phase: str) -> dict:
    # Backup layout: 32-sector entry array followed by one header sector.
    start = USER_BYTES - 33 * SECTOR
    backup = read_twice(da, start, 33 * SECTOR)
    (out / f'{phase}-backup-gpt-33sectors.bin').write_bytes(backup)
    info, parts = full_dump.parse_gpt_generic(
        backup, start, USER_BYTES - SECTOR, USER_BYTES)
    pinfo, pparts = full_dump.parse_gpt_generic(expected_primary, 0, SECTOR, USER_BYTES)
    if info['backup_lba'] != 1 or info['current_lba'] != USER_SECTORS - 1:
        raise RestoreError('live backup GPT header geometry mismatch')
    if info['disk_guid'] != pinfo['disk_guid'] or parts != pparts:
        raise RestoreError('live backup GPT does not match the pinned recovery layout')
    expected_backup = BACKUP_GPT.read_bytes()
    if backup != expected_backup:
        raise RestoreError('live backup GPT bytes do not match the exact-unit capture')
    return {'sha256': sha(backup), 'disk_guid': info['disk_guid'],
            'partitions': len(parts), 'matches_recovery_layout': True,
            'matches_exact_unit_capture': True}


def check_no_competing_process() -> None:
    text = subprocess.run(['ps', '-eo', 'pid,args'], text=True,
                          capture_output=True, check=True).stdout
    own = {os.getpid(), os.getppid()}
    blockers = []
    for line in text.splitlines():
        fields = line.strip().split(maxsplit=1)
        if len(fields) != 2 or not fields[0].isdigit() or int(fields[0]) in own:
            continue
        if re.search(r'(mtk\.py|lidar_recovery|brom_restore|brom_catcher)', fields[1]):
            blockers.append(line.strip())
    if blockers:
        raise RestoreError('competing MTK/BROM process: ' + repr(blockers))


def visible_mtk() -> set[tuple[str, str, str, str]]:
    found = set()
    try:
        for dev in Path('/sys/bus/usb/devices').iterdir():
            try:
                vid = (dev / 'idVendor').read_text().strip().lower()
                pid = (dev / 'idProduct').read_text().strip().lower()
                devnum = (dev / 'devnum').read_text().strip()
            except OSError:
                continue
            if vid == '0e8d' and pid in {'0003', '2000'}:
                found.add((dev.name, devnum, vid, pid))
    except OSError:
        pass
    return found


def fresh_mtk(initial, current):
    stale = {(name, devnum) for name, devnum, _vid, _pid in initial}
    return {device for device in current if device[:2] not in stale}


def wait_for_mtk(timeout: float, *, accept_visible: bool = False) -> None:
    print('WAIT_FOR_BOOTROM: unplug power for 10 seconds; apply the known LIDAR '
          'BROM test-point short; reconnect power; keep the short only until '
          'RELEASE_BROM_SHORT_NOW', flush=True)
    end = time.monotonic() + timeout
    initial = visible_mtk()
    if initial:
        if accept_visible:
            _name, devnum, vid, pid = sorted(initial)[0]
            print(f'MTK_USB_ALREADY_VISIBLE devnum={devnum} {vid}:{pid}; '
                  'RELEASE_BROM_SHORT_NOW; handing off to exact identity check', flush=True)
            return
        print('WAIT_FOR_FRESH_USB_ENUMERATION: stale MTK endpoint is already visible; '
              'unplug, apply the BROM short, and reconnect in this run', flush=True)
        while time.monotonic() < end:
            current = visible_mtk()
            fresh = fresh_mtk(initial, current)
            if fresh:
                _name, devnum, vid, pid = sorted(fresh)[0]
                print(f'MTK_USB_REENUMERATED devnum={devnum} {vid}:{pid}; '
                      'RELEASE_BROM_SHORT_NOW; handing off to identity check', flush=True)
                return
            if not current:
                print('USB_DISCONNECT_CONFIRMED: reconnect with the BROM short now', flush=True)
                break
            time.sleep(0.2)
        else:
            raise RestoreError('MTK endpoint neither disconnected nor re-enumerated')
    while time.monotonic() < end:
        current = visible_mtk()
        if current:
            _name, devnum, vid, pid = sorted(current)[0]
            print(f'MTK_USB_VISIBLE devnum={devnum} {vid}:{pid}; RELEASE_BROM_SHORT_NOW; '
                  'handing off to identity check', flush=True)
            return
        time.sleep(0.2)
    raise RestoreError('no 0e8d:0003/2000 device appeared in the wait window')


class FakeDA:
    def __init__(self):
        self.regions: dict[int, bytes] = {}
        self.fail_read_once: set[int] = set()
        self.fail_write_once: set[int] = set()
        self.writes: list[tuple[int, int]] = []

    def seed(self, offset: int, data: bytes) -> None:
        self.regions[offset] = bytes(data)

    def _find(self, offset: int, length: int) -> tuple[int, bytes]:
        for base, data in self.regions.items():
            if base <= offset and offset + length <= base + len(data):
                return base, data
        return offset, bytes(length)

    def readflash(self, offset, length, *_args, **_kwargs):
        if offset in self.fail_read_once:
            self.fail_read_once.remove(offset)
            return bytes(max(0, length - SECTOR))
        base, data = self._find(offset, length)
        return data[offset - base:offset - base + length]

    def writeflash(self, offset, length, *_args, wdata=None, **_kwargs):
        if offset in self.fail_write_once:
            self.fail_write_once.remove(offset)
            return False
        if not isinstance(wdata, (bytes, bytearray)):
            return False
        piece = bytes(wdata)
        if len(piece) != length:
            return False
        base, data = self._find(offset, length)
        buf = bytearray(data)
        at = offset - base
        buf[at:at + length] = piece
        self.regions[base] = bytes(buf)
        self.writes.append((offset, length))
        return True


def self_test() -> None:
    targets = sources()
    da = FakeDA()
    for target in targets:
        off = target['lba'] * SECTOR
        damaged = bytes(len(target['data']))
        da.seed(off, damaged)
    # Exercise transient short-read and write-failure retries.
    da.fail_read_once.add(targets[2]['lba'] * SECTOR)
    da.fail_write_once.add(targets[3]['lba'] * SECTOR)
    with tempfile.TemporaryDirectory(prefix='hermes-verify-brom-restore-') as td:
        out = Path(td)
        # Seed the exact unit's captured backup GPT and exercise that live gate.
        primary = targets[-1]['data']
        backup = BACKUP_GPT.read_bytes()
        da.seed(USER_BYTES - len(backup), backup)
        gate = validate_backup_gpt(da, primary, out, 'selftest-pre')
        assert gate['matches_exact_unit_capture'] is True
        for target in targets:
            off = target['lba'] * SECTOR
            before = read_twice(da, off, len(target['data']))
            if before != target['data']:
                retry_write(da, off, target['data'])
            assert read_twice(da, off, len(target['data'])) == target['data']
        # Idempotence: rerun the real decision loop and require zero new writes.
        writes_after_restore = len(da.writes)
        for target in targets:
            off = target['lba'] * SECTOR
            if read_twice(da, off, len(target['data'])) != target['data']:
                retry_write(da, off, target['data'])
        assert all(read_twice(da, t['lba'] * SECTOR, len(t['data'])) == t['data']
                   for t in targets)
        assert da.writes, 'self-test must exercise writes'
        assert len(da.writes) == writes_after_restore, 'clean regions must not be rewritten'
    print('SELF_TEST_PASS: pins, GPT CRC/geometry, retries, readback, idempotence')


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--run', action='store_true')
    ap.add_argument('--allow-brom-write', action='store_true')
    ap.add_argument('--read-exploit-evidence', action='store_true',
                    help='read-only DA capture of Stage 1 GPT and Stage 2 proof sector')
    ap.add_argument('--wait-seconds', type=float, default=600.0)
    ap.add_argument('--output-dir', type=Path)
    args = ap.parse_args()

    targets = sources()
    if args.self_test:
        self_test()
        return 0
    print(json.dumps({'meid_sha256': TARGET_MEID_SHA256, 'user_bytes': USER_BYTES,
                      'targets': [{'name': t['name'], 'lba': t['lba'],
                                   'bytes': len(t['data']), 'sha256': sha(t['data'])}
                                  for t in targets]}, indent=2))
    if not args.run:
        print('PREFLIGHT_OK: exact sources and GPT geometry verified; no USB access')
        return 0
    if not args.allow_brom_write and not args.read_exploit_evidence:
        print('REFUSED: --run requires --allow-brom-write', file=sys.stderr)
        return 2
    if args.allow_brom_write and args.read_exploit_evidence:
        print('REFUSED: evidence-read and restore-write modes are mutually exclusive', file=sys.stderr)
        return 2

    check_no_competing_process()
    out = (args.output_dir or RUNS / ('brom-restore-' + stamp())).resolve()
    if not out.is_relative_to(RUNS.resolve()):
        raise RestoreError(f'output directory must be below {RUNS}')
    out.mkdir(parents=True, exist_ok=False)
    wait_for_mtk(args.wait_seconds)

    # Reuse the exact unit's established transport only if its geometry agrees.
    if lr.USER_BYTES != USER_BYTES:
        raise RestoreError(f'lidar_recovery USER geometry changed: {lr.USER_BYTES}')
    loader, payload = lr.local_inputs(MTKCLIENT)
    ns = argparse.Namespace(mtkclient_root=MTKCLIENT,
                            target_meid_sha256=TARGET_MEID_SHA256)
    mtk, identity = lr.connect_da(ns, loader, payload, out)
    try:
        da = mtk.daloader.da
        if args.read_exploit_evidence:
            primary = read_twice(da, 0, 34 * SECTOR)
            proof = read_twice(da, PROOF_OFFSET, PROOF_SIZE)
            (out / 'stage1-primary-gpt-34sectors.bin').write_bytes(primary)
            (out / 'stage2-proof-sector.bin').write_bytes(proof)
            pinfo, parts = full_dump.parse_gpt_generic(primary, 0, SECTOR, USER_BYTES)
            unlock = parts.get('unlock')
            recovery = parts.get('recovery')
            checks = {
                'stage1_sha256': sha(primary) == EXPECTED_STAGE1_SHA256,
                'unlock_geometry': unlock is not None and
                    (unlock['lba'], unlock['bytes']) == (30720, 10 * 1024 * 1024),
                'recovery_carve': recovery is not None and
                    (recovery['lba'], recovery['bytes']) == (15204319, 32 * 1024 * 1024),
                'proof_marker': proof.startswith(PROOF_MARKER),
                'proof_descriptor': PROOF_DESCRIPTOR in proof,
                'proof_build': b'BUILD=LIDAR-2022 LK=8680deb-20220401_081552\n' in proof,
            }
            report = {
                'identity': identity,
                'primary_sha256': sha(primary),
                'proof_sha256': sha(proof),
                'disk_guid': pinfo['disk_guid'],
                'checks': checks,
                'writes_performed': 0,
            }
            (out / 'exploit-evidence-report.json').write_text(
                json.dumps(report, indent=2) + '\n')
            for name, passed in checks.items():
                print(('PASS' if passed else 'FAIL') + f' {name}')
            if not all(checks.values()):
                raise RestoreError(f'exploit evidence incomplete: {checks}')
            print(f'EXPLOIT_EXECUTION_PROVED_NO_WRITE evidence={out}')
            return 0
        backup = validate_backup_gpt(da, targets[-1]['data'], out, 'pre')
        report = {'identity': identity, 'backup_gpt': backup, 'regions': {}, 'actions': []}
        for target in targets:
            off, want = target['lba'] * SECTOR, target['data']
            current = read_twice(da, off, len(want))
            (out / f"pre-{target['name']}.bin").write_bytes(current)
            report['regions'][target['name']] = {
                'lba': target['lba'], 'bytes': len(want),
                'before_sha256': sha(current), 'wanted_sha256': sha(want),
                'changed': current != want,
            }
        (out / 'pre-restore-report.json').write_text(json.dumps(report, indent=2) + '\n')

        for target in targets:
            region = report['regions'][target['name']]
            if not region['changed']:
                print(f"NO_CHANGE {target['name']} sha256={region['wanted_sha256']}")
                continue
            retry_write(da, target['lba'] * SECTOR, target['data'])
            back = read_twice(da, target['lba'] * SECTOR, len(target['data']))
            if back != target['data']:
                raise RestoreError(f"final readback mismatch: {target['name']}")
            action = {'name': target['name'], 'lba': target['lba'],
                      'bytes': len(back), 'sha256': sha(back), 'readback_ok': True}
            report['actions'].append(action)
            print(f"RESTORE_OK {target['name']} bytes={len(back)} sha256={sha(back)}")

        # Final full re-read of every target plus backup-GPT consistency.
        for target in targets:
            got = read_twice(da, target['lba'] * SECTOR, len(target['data']))
            if got != target['data']:
                raise RestoreError(f"final verification failed: {target['name']}")
            print(f"FINAL_VERIFY_OK {target['name']} sha256={sha(got)}")
        report['backup_gpt_after'] = validate_backup_gpt(
            da, targets[-1]['data'], out, 'post')
        if report['backup_gpt_after']['sha256'] != report['backup_gpt']['sha256']:
            raise RestoreError('backup GPT changed during recovery')
        report['completed_utc'] = stamp()
        (out / 'restore-report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(f'RESTORE_COMPLETE_NO_REBOOT evidence={out}')
        return 0
    finally:
        try:
            mtk.port.close()
        except Exception:
            pass


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as exc:
        raise SystemExit(f'STOP_RESTORE: {exc}')
