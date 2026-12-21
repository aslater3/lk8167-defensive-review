#!/usr/bin/env python3
"""Exact-unit expdb BROM recovery; inspect/plan are offline, live modes opt in.

No live operation is authorized by preparing this tool. Independently review and
retain the manifest hash OUTSIDE the capture directory. A self-consistent capture
is not proof of stock content. No reboot, erase or non-USER write is implemented.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import math
import os
import sys
from pathlib import Path
import struct
import zlib

ROOT = Path(__file__).resolve().parent
RUNS = ROOT / 'expdb-runs'
STOCK = ROOT / 'generated/stage1-stock-gpt-34sectors.bin'
STAGE1 = ROOT / 'generated/stage1-expdb-as-unlock-gpt-34sectors.bin'
BACKUP_GPT = (Path('workspaces/scratch/echo-plus-2-root/local/device') /
              'gpt-recovery-carve-current/gpt-backup-33sectors.img')
DIAG_ARTIFACT = ROOT / 'diagnostic_lk/build/lidar-diag-lk_a.bin'
DIAG_GPT = ROOT / 'diagnostic_lk/build/lidar-diag-boot-gpt-34sectors.bin'
STOCK_SHA = 'aad8406a6fa9de6e03e5267ab752c7169bdf7139332675bc777644828d69d148'
STAGE1_SHA = '3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503'
SERIAL = '<serial>'
BUILD = '8680deb-20220401_081552'
MEID_SHA = 'de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d'
USER_BYTES = 7818182656
SECTOR = 512
PRIMARY_BYTES = 17408
CHUNK = 1024 * 1024
PROHIBITED = Path('<dump>')
IDENTITY = {'serial': SERIAL, 'lk_build': BUILD, 'meid_sha256': MEID_SHA,
            'user_bytes': USER_BYTES, 'sector_bytes': SECTOR}


EXPDB_OFFSET = 30720 * SECTOR
EXPDB_BYTES = 10485760
BACKUP_BYTES = 33 * SECTOR
BACKUP_OFFSET = USER_BYTES - BACKUP_BYTES
BACKUP_SHA = 'e0945193304b9f4767e37ee2d3e4c18af996de1dab61c090257c0b8a050e8c81'
DIAG_SHA = 'c28c41a4ffc1e7b8a511c14b8223aa637f9a32e50b9d492e95f516c29e851851'
LEGACY_DIAG_SHA = '262c6dc4d4b6af7e4a343e736fe5599f1dac9a973d6e2e4bb19ffb946d545536'
DIAG_GPT_SHA = '9fbb36f3a724b32d8404fe83f1e2dd2d0f9f6b623f03fc84d631f2a455a5bbe8'
DIAG_BYTES = 1024 * 1024
DIAG_OFFSET = 1024 * 1024
DIAG_FIRST_LBA = EXPDB_OFFSET // SECTOR + DIAG_OFFSET // SECTOR
DIAG_LAST_LBA = DIAG_FIRST_LBA + DIAG_BYTES // SECTOR - 1
KAERU_VERSION = '2.0.0-g8d24a1a-dirty'
CAPTURE_TOKEN = 'CAPTURE-EXPDB:' + MEID_SHA
VERIFY_TOKEN = 'VERIFY-EXPDB:' + MEID_SHA


class Refused(RuntimeError):
    pass


def require(ok, message):
    if not ok:
        raise Refused(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def safe_path(path):
    path = Path(path).resolve()
    require(not path.is_relative_to(PROHIBITED), 'wrong-unit Downloads/dump prohibited')
    return path


def parse_primary(raw):
    require(len(raw) == PRIMARY_BYTES, 'primary must be exactly 17408 bytes; no padding')
    require(raw[512:520] == b'EFI PART', 'GPT signature')
    hs, hc = struct.unpack_from('<II', raw, 524)
    require(92 <= hs <= SECTOR, 'header size')
    header = bytearray(raw[512:512 + hs])
    header[16:20] = bytes(4)
    require(zlib.crc32(header) == hc, 'header CRC')
    cur, backup, first, last = struct.unpack_from('<QQQQ', raw, 536)
    elba, count, size, crc = struct.unpack_from('<QIII', raw, 584)
    require((cur, backup, elba, count, size) ==
            (1, USER_BYTES // SECTOR - 1, 2, 128, 128), 'GPT geometry')
    require(first == 34 and last < backup - 32, 'usable bounds')
    entries = raw[elba * SECTOR:elba * SECTOR + count * size]
    require(zlib.crc32(entries) == crc, 'entries CRC')
    parts = {}
    ranges = []
    for i in range(count):
        ent = entries[i * size:(i + 1) * size]
        if ent[:16] == bytes(16):
            continue
        name = ent[56:128].decode('utf-16-le').split('\0', 1)[0]
        lo, hi = struct.unpack_from('<QQ', ent, 32)
        require(name and name not in parts, 'empty/duplicate partition name')
        require(first <= lo <= hi <= last, 'partition outside usable bounds')
        parts[name] = {'first_lba': lo, 'last_lba': hi,
                       'offset': lo * SECTOR, 'bytes': (hi - lo + 1) * SECTOR}
        ranges.append((lo, hi))
    ranges.sort()
    require(all(a[1] < b[0] for a, b in zip(ranges, ranges[1:])), 'overlapping partitions')
    return parts


def inspect():
    stock, stage1 = safe_path(STOCK).read_bytes(), safe_path(STAGE1).read_bytes()
    require(sha(stock) == STOCK_SHA and sha(stage1) == STAGE1_SHA, 'pinned GPT hash mismatch')
    a, b = parse_primary(stock), parse_primary(stage1)
    require('expdb' in a and 'unlock' not in a, 'stock expdb absent')
    require('unlock' in b and 'expdb' not in b, 'Stage1 rename absent')
    renamed = dict(a)
    renamed['unlock'] = renamed.pop('expdb')
    require(renamed == b, 'Stage1 changed partition geometry')
    require(a.get('recovery', {}).get('bytes') == 33554432, 'intentional recovery carve missing')
    require((a['expdb']['first_lba'], a['expdb']['offset'], a['expdb']['bytes']) ==
            (30720, EXPDB_OFFSET, EXPDB_BYTES), 'expdb exact extent mismatch')
    backup = safe_path(BACKUP_GPT).read_bytes()
    require(len(backup) == BACKUP_BYTES and sha(backup) == BACKUP_SHA,
            'pinned backup GPT mismatch')
    return {'identity': IDENTITY, 'stock_primary_sha256': STOCK_SHA,
            'current_primary_sha256': STAGE1_SHA, 'primary_bytes': PRIMARY_BYTES,
            'region': {'parttype': 'user', 'original_name': 'expdb',
                       'current_name': 'unlock', **a['expdb']},
            'recovery': a['recovery']}


def diagnostic_gpt():
    inspect()
    data = safe_path(DIAG_GPT).read_bytes()
    require(len(data) == PRIMARY_BYTES and sha(data) == DIAG_GPT_SHA,
            'pinned diagnostic GPT mismatch')
    parts = parse_primary(data)
    stage1 = parse_primary(safe_path(STAGE1).read_bytes())
    require('unlock' not in parts and
            parts.get('lk_a') == {'first_lba': DIAG_FIRST_LBA,
                                  'last_lba': DIAG_LAST_LBA,
                                  'offset': DIAG_FIRST_LBA * SECTOR,
                                  'bytes': DIAG_BYTES} and
            parts.get('lk_stock') == stage1.get('lk_a'),
            'diagnostic GPT map mismatch')
    normalized = dict(parts)
    stock_entry = normalized.pop('lk_stock')
    normalized.pop('lk_a')
    normalized['lk_a'] = stock_entry
    normalized['unlock'] = stage1['unlock']
    require(normalized == stage1, 'diagnostic GPT changed non-name geometry')
    return data


def identify_kaeru_chain(data):
    """Identify the protected live Kaeru composite before deriving any write."""
    require(isinstance(data, (bytes, bytearray)) and len(data) >= DIAG_OFFSET,
            'Kaeru source is too short')
    require(struct.unpack_from('<I', data, 0)[0] == 0x58881688 and
            data[8:40].split(b'\0', 1)[0] == b'LK', 'Kaeru LK header absent')
    lk_bytes = struct.unpack_from('<I', data, 4)[0]
    require(0 < lk_bytes < DIAG_OFFSET - SECTOR, 'Kaeru LK size invalid')
    stage2_offset = (SECTOR + lk_bytes + 7) & ~7
    require(stage2_offset + SECTOR <= DIAG_OFFSET and
            struct.unpack_from('<I', data, stage2_offset)[0] == 0x58881688 and
            data[stage2_offset + 8:stage2_offset + 40].split(b'\0', 1)[0] == b'kaeru' and
            struct.unpack_from('<I', data, stage2_offset + 48)[0] == 0x58891689,
            'Kaeru stage-2 header absent')
    stage2_bytes = struct.unpack_from('<I', data, stage2_offset + 4)[0]
    header_bytes, header_version, _image_type, image_list_end = struct.unpack_from(
        '<IIII', data, stage2_offset + 52)
    require(header_bytes == SECTOR and header_version == 1 and image_list_end == 1 and
            0 < stage2_bytes <= DIAG_OFFSET - stage2_offset - header_bytes,
            'Kaeru stage-2 geometry invalid')
    payload = bytes(data[stage2_offset + header_bytes:
                         stage2_offset + header_bytes + stage2_bytes])
    version = KAERU_VERSION.encode() + b'\0'
    require(payload.count(version) == 1, 'required Kaeru chain version not identified')
    return {'version': KAERU_VERSION, 'lk_bytes': lk_bytes,
            'stage2_offset': stage2_offset, 'stage2_bytes': stage2_bytes,
            'protected_bytes': DIAG_OFFSET,
            'protected_sha256': sha(bytes(data[:DIAG_OFFSET]))}


def pinned_backup():
    inspect()
    return safe_path(BACKUP_GPT).read_bytes()


def write_token(pin, source_kind='capture'):
    prefix = ('WRITE-EXPDB-DIAGNOSTIC' if source_kind == 'diagnostic'
              else 'RESTORE-EXPDB')
    return prefix + ':' + MEID_SHA + ':' + pin


def diagnostic_gpt_token(pin, activate=True):
    action = 'ACTIVATE' if activate else 'DEACTIVATE'
    return f'{action}-DIAGNOSTIC-GPT:{MEID_SHA}:{pin}:{DIAG_GPT_SHA}'


def primary_token(pin):
    return 'RESTORE-PRIMARY-GPT:' + STOCK_SHA + ':' + pin


def plan(directory, approved_manifest_sha256, *, restore_primary=False):
    source = verify_source(directory, approved_manifest_sha256)
    data = safe_path(Path(directory) / 'expdb.bin').read_bytes()
    require(sha(data) == source['data_sha256'], 'source changed during plan')
    if source['source_kind'] == 'diagnostic':
        base = safe_path(Path(directory) / 'base-capture/expdb.bin').read_bytes()
        require(sha(base) == source['expected_before_sha256'], 'diagnostic base changed')
        positions = [pos for pos in range(0, len(data), CHUNK)
                     if base[pos:pos + CHUNK] != data[pos:pos + CHUNK]]
    else:
        positions = range(0, len(data), CHUNK)
    writes = [{'name': 'expdb/unlock', 'parttype': 'user',
               'offset': EXPDB_OFFSET + pos, 'bytes': len(data[pos:pos + CHUNK]),
               'sha256': sha(data[pos:pos + CHUNK])}
              for pos in positions]
    if restore_primary:
        writes.append({'name': 'primary-gpt-stock-name-LAST', 'parttype': 'user',
                       'offset': 0, 'bytes': PRIMARY_BYTES, 'sha256': STOCK_SHA})
    return {**source, 'mode': 'offline-plan', 'proposed_writes': writes,
            'restore_primary': restore_primary,
            'operation_token_required': write_token(approved_manifest_sha256,
                                                     source['source_kind']),
            'primary_token_required': primary_token(approved_manifest_sha256)
                if restore_primary else None,
            'approval_note': 'Manifest pin must be independently reviewed/retained; '
                             'this output does not grant authorization.',
            'excluded': ['BOOT0', 'BOOT1', 'RPMB', 'backup GPT', 'OS', 'tee2'],
            'reboot': False}



def validate_identity(identity):
    require(identity == IDENTITY, 'exact-unit identity/geometry/build mismatch')


def read_region(reader, offset, length):
    require(type(offset) is int and type(length) is int and length > 0 and
            offset % SECTOR == 0 and length % SECTOR == 0 and
            any(lo <= offset and offset + length <= lo + size for lo, size in
                ((0, PRIMARY_BYTES), (EXPDB_OFFSET, EXPDB_BYTES),
                 (BACKUP_OFFSET, BACKUP_BYTES))), 'read scope prohibited')
    data = bytearray()
    for pos in range(0, length, CHUNK):
        n = min(CHUNK, length - pos)
        piece = reader.readflash(offset + pos, n, '', parttype='user', display=False)
        require(isinstance(piece, (bytes, bytearray)) and len(piece) == n, 'short/invalid read')
        data.extend(piece)
    return bytes(data)


def double_read(reader, offset, length):
    a = read_region(reader, offset, length)
    b = read_region(reader, offset, length)
    require(a == b, 'double-read mismatch')
    return a


def capture(reader, identity, output, *, operation_authorized=False):
    """Read-only DA adapter. CLI authenticates MEID/geometry before calling.

    Serial/build are historical labels, not live measurements. Manifest approval
    remains an independent operator decision, never inferred from this API.
    """
    require(operation_authorized is True, 'separate authorization required for capture')
    validate_identity(identity)
    layout = inspect()
    out = safe_path(output)
    require(not out.exists(), 'capture output already exists')
    primary = double_read(reader, 0, PRIMARY_BYTES)
    require(sha(primary) == STAGE1_SHA, 'live current GPT does not match pinned Stage1')
    region = layout['region']
    data = double_read(reader, region['offset'], region['bytes'])
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    sync_directory(out.parent)
    durable_file(out / 'expdb.bin', data)
    durable_file(out / 'primary.bin', primary)
    manifest = {'schema': 'lidar-expdb-capture-v1', **layout,
                'capture': {'double_read': True, 'data_file': 'expdb.bin',
                            'bytes': len(data), 'sha256': sha(data),
                            'primary_file': 'primary.bin'},
                'device_writes_performed': 0}
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
    durable_file(out / 'manifest.json', raw)
    sync_directory(out)
    return {'manifest_sha256': sha(raw), 'data_sha256': sha(data),
            'device_writes_performed': 0}


def _verify_capture(out, m, layout):
    require(m.get('schema') == 'lidar-expdb-capture-v1', 'capture schema')
    validate_identity(m.get('identity'))
    for key, value in layout.items():
        require(m.get(key) == value, f'capture layout pin mismatch: {key}')
    c = m.get('capture', {})
    require(c.get('double_read') is True and m.get('device_writes_performed') == 0,
            'capture read-before-write evidence absent')
    require(c.get('data_file') == 'expdb.bin' and c.get('primary_file') == 'primary.bin',
            'capture filenames must be fixed')
    require(c.get('bytes') == layout['region']['bytes'], 'capture length field mismatch')
    data = safe_path(out / 'expdb.bin').read_bytes()
    primary = safe_path(out / 'primary.bin').read_bytes()
    require(len(primary) == PRIMARY_BYTES and sha(primary) == STAGE1_SHA,
            'captured GPT pin mismatch')
    require(len(data) == layout['region']['bytes'] and sha(data) == c.get('sha256'),
            'capture data length/hash mismatch')
    return {'source_kind': 'capture', 'data_sha256': sha(data)}


def _verify_diagnostic(out, m, layout):
    require(m.get('schema') == 'lidar-expdb-derived-v2', 'derived schema')
    validate_identity(m.get('identity'))
    for key, value in layout.items():
        require(m.get(key) == value, f'derived layout pin mismatch: {key}')
    d = m.get('derivation', {})
    require(d.get('kind') == 'lidar-diag-preserve-kaeru-v2' and
            d.get('data_file') == 'expdb.bin' and d.get('base_dir') == 'base-capture' and
            d.get('replace_offset') == DIAG_OFFSET and
            d.get('replace_bytes') == DIAG_BYTES and d.get('artifact_bytes') == DIAG_BYTES and
            d.get('artifact_sha256') in {DIAG_SHA, LEGACY_DIAG_SHA} and
            m.get('device_writes_performed') == 0, 'diagnostic derivation pins')
    base_pin = d.get('base_manifest_sha256')
    base_dir = safe_path(out / 'base-capture')
    require(base_dir.is_relative_to(out.resolve()), 'diagnostic base escapes source')
    base = verify_source(base_dir, base_pin)
    require(base['source_kind'] == 'capture' and
            base['data_sha256'] == d.get('base_data_sha256'), 'diagnostic base mismatch')
    data = safe_path(out / 'expdb.bin').read_bytes()
    base_data = safe_path(base_dir / 'expdb.bin').read_bytes()
    artifact = data[DIAG_OFFSET:DIAG_OFFSET + DIAG_BYTES]
    chain = identify_kaeru_chain(base_data)
    require(d.get('kaeru_version') == chain['version'] and
            d.get('protected_bytes') == chain['protected_bytes'] and
            d.get('protected_sha256') == chain['protected_sha256'],
            'protected Kaeru identity mismatch')
    require(len(data) == EXPDB_BYTES and sha(data) == d.get('sha256'),
            'diagnostic data length/hash mismatch')
    require(sha(artifact) == d.get('artifact_sha256'),
            'embedded diagnostic artifact mismatch')
    require(data[:DIAG_OFFSET] == base_data[:DIAG_OFFSET] and
            data[DIAG_OFFSET:DIAG_OFFSET + DIAG_BYTES] == artifact and
            data[DIAG_OFFSET + DIAG_BYTES:] == base_data[DIAG_OFFSET + DIAG_BYTES:],
            'diagnostic target does not preserve Kaeru or exact captured tail')
    return {'source_kind': 'diagnostic', 'data_sha256': sha(data),
            'expected_before_sha256': sha(base_data),
            'base_manifest_sha256': base_pin,
            'artifact_sha256': d.get('artifact_sha256')}


def verify_source(directory, approved_manifest_sha256):
    """Host-only source eligibility; NEVER write authorization or execution."""
    require(isinstance(approved_manifest_sha256, str) and
            len(approved_manifest_sha256) == 64 and
            all(c in '0123456789abcdef' for c in approved_manifest_sha256),
            'independently approved manifest SHA256 required')
    out = safe_path(directory)
    raw = safe_path(out / 'manifest.json').read_bytes()
    require(sha(raw) == approved_manifest_sha256, 'approved manifest pin mismatch')
    m = json.loads(raw)
    layout = inspect()
    if m.get('schema') == 'lidar-expdb-capture-v1':
        verified = _verify_capture(out, m, layout)
    elif m.get('schema') == 'lidar-expdb-derived-v2':
        verified = _verify_diagnostic(out, m, layout)
    else:
        raise Refused('unsupported source schema')
    return {'restore_source_eligible': True, 'device_writes_enabled': False,
            'authorization_granted': False, 'region': layout['region'],
            'manifest_sha256': sha(raw), **verified}


def prepare_diagnostic(directory, approved_manifest_sha256, output):
    base = verify_source(directory, approved_manifest_sha256)
    require(base['source_kind'] == 'capture', 'diagnostic base must be a direct capture')
    artifact = safe_path(DIAG_ARTIFACT).read_bytes()
    require(len(artifact) == DIAG_BYTES and sha(artifact) == DIAG_SHA,
            'pinned diagnostic artifact mismatch')
    source = safe_path(directory)
    out = safe_path(output)
    require(not out.exists(), 'diagnostic output already exists')
    base_data = safe_path(source / 'expdb.bin').read_bytes()
    require(len(base_data) == EXPDB_BYTES and sha(base_data) == base['data_sha256'],
            'diagnostic base changed')
    chain = identify_kaeru_chain(base_data)
    target = (base_data[:DIAG_OFFSET] + artifact +
              base_data[DIAG_OFFSET + DIAG_BYTES:])
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    sync_directory(out.parent)
    nested = out / 'base-capture'
    nested.mkdir(mode=0o700)
    for name in ('manifest.json', 'expdb.bin', 'primary.bin'):
        durable_file(nested / name, safe_path(source / name).read_bytes())
    sync_directory(nested)
    durable_file(out / 'expdb.bin', target)
    layout = inspect()
    manifest = {'schema': 'lidar-expdb-derived-v2', **layout,
                'derivation': {'kind': 'lidar-diag-preserve-kaeru-v2',
                               'data_file': 'expdb.bin',
                               'bytes': len(target), 'sha256': sha(target),
                               'base_dir': 'base-capture',
                               'base_manifest_sha256': approved_manifest_sha256,
                               'base_data_sha256': sha(base_data),
                               'artifact_sha256': DIAG_SHA,
                               'artifact_bytes': DIAG_BYTES,
                               'replace_offset': DIAG_OFFSET,
                               'replace_bytes': DIAG_BYTES,
                               'kaeru_version': chain['version'],
                               'protected_bytes': chain['protected_bytes'],
                               'protected_sha256': chain['protected_sha256']},
                'device_writes_performed': 0}
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
    durable_file(out / 'manifest.json', raw)
    sync_directory(out)
    pin = sha(raw)
    verified = verify_source(out, pin)
    proposed = plan(out, pin)
    require(len(proposed['proposed_writes']) == 1 and
            proposed['proposed_writes'][0]['offset'] == EXPDB_OFFSET + DIAG_OFFSET and
            proposed['proposed_writes'][0]['bytes'] == DIAG_BYTES,
            'diagnostic target must differ only in the second 1 MiB chunk')
    return {**verified, 'manifest_sha256': pin,
            'operation_token_required': write_token(pin, 'diagnostic'),
            'proposed_writes': proposed['proposed_writes'], 'device_writes_performed': 0}


def verify_readback(directory, approved_manifest_sha256, readback):
    result = verify_source(directory, approved_manifest_sha256)
    data = safe_path(readback).read_bytes()
    require(len(data) == result['region']['bytes'] and sha(data) == result['data_sha256'],
            'readback length/hash mismatch')
    return {**result, 'host_readback_matches': True, 'live_restore_verified': False}


def durable_file(path, data):
    """Exclusive 0600 file, fsync contents; never overwrite existing evidence."""
    path = safe_path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def sync_directory(path):
    fd = os.open(safe_path(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_json(path, data):
    durable_file(path, (json.dumps(data, indent=2, sort_keys=True) + '\n').encode())
    sync_directory(Path(path).parent)


def check_primary(da, *, allow_stock=False):
    data = double_read(da, 0, PRIMARY_BYTES)
    require(sha(data) in ({STAGE1_SHA, STOCK_SHA} if allow_stock else {STAGE1_SHA}),
            'live current GPT does not match pinned Stage1/allowed stock')
    parse_primary(data)
    return data


def check_backup(da):
    data = double_read(da, BACKUP_OFFSET, BACKUP_BYTES)
    require(sha(data) == BACKUP_SHA, 'backup GPT pin mismatch (never a write target)')
    return data


def source_bytes(directory, pin):
    result = verify_source(directory, pin)
    data = safe_path(Path(directory) / 'expdb.bin').read_bytes()
    require(len(data) == EXPDB_BYTES and sha(data) == result['data_sha256'],
            'source changed after validation')
    return result, data


def check_write_auth(pin, operation_token, restore_primary, gpt_token,
                     source_kind='capture'):
    require(operation_token == write_token(pin, source_kind),
            'explicit expdb operation token required')
    if restore_primary:
        require(gpt_token == primary_token(pin), 'separate primary GPT token required')
    else:
        require(gpt_token is None, 'primary token without --restore-primary-stock-name')


def bounded_write(da, offset, data, *, primary_sha=None):
    """Single allowlisted write, no automatic retries after an unknown outcome."""
    expdb = (EXPDB_OFFSET <= offset and offset + len(data) <= EXPDB_OFFSET + EXPDB_BYTES)
    primary = (primary_sha is not None and offset == 0 and len(data) == PRIMARY_BYTES
               and sha(data) == primary_sha)
    require(0 < len(data) <= CHUNK and offset % SECTOR == 0 and
            len(data) % SECTOR == 0 and (expdb or primary), 'write scope/size prohibited')
    ok = da.writeflash(offset, len(data), '', parttype='user', wdata=data, display=False)
    require(ok is True, 'write failed/unknown outcome; STOP, do not auto-retry')
    require(read_region(da, offset, len(data)) == data, 'immediate chunk readback mismatch')


def restore(da, identity, directory, pin, output, *, operation_token=None,
            restore_primary=False, gpt_token=None):
    """Exact-unit DA adapter; only CLI's authenticated transport may supply da."""
    source, want = source_bytes(directory, pin)
    check_write_auth(pin, operation_token, restore_primary, gpt_token,
                     source['source_kind'])
    validate_identity(identity)
    layout = inspect()
    stock = safe_path(STOCK).read_bytes()
    require(len(stock) == PRIMARY_BYTES and sha(stock) == STOCK_SHA, 'stock GPT changed')
    out = safe_path(output)
    # Existing output must fail before the first target read/write.
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    sync_directory(out.parent)
    primary = check_primary(da, allow_stock=True)
    backup = check_backup(da)
    before = double_read(da, EXPDB_OFFSET, EXPDB_BYTES)
    if source['source_kind'] == 'diagnostic':
        require(sha(before) == source['expected_before_sha256'],
                'live expdb changed since diagnostic base capture; recapture/replan')
    # All potential targets and the untouched backup GPT are durable BEFORE write 1.
    durable_file(out / 'before-expdb.bin', before)
    durable_file(out / 'before-primary.bin', primary)
    durable_file(out / 'before-backup-gpt.bin', backup)
    proposed = plan(directory, pin, restore_primary=restore_primary)
    durable_json(out / 'before-manifest.json', {
        'schema': 'lidar-expdb-before-write-v1', 'identity': identity,
        'approved_source_manifest_sha256': pin, 'layout': layout,
        'expdb_sha256': sha(before), 'primary_sha256': sha(primary),
        'backup_sha256': sha(backup), 'proposed_plan': proposed,
        'double_read': True, 'writes_performed': 0})
    writes = 0
    # Journal intent durably before each write so an interrupted/failed transport
    # cannot masquerade as an untouched target. No rollback or reboot on failure.
    def submit(offset, piece, primary_sha=None):
        nonlocal writes
        durable_json(out / f'{writes:02d}-write-intent.json', {
            'offset': offset, 'bytes': len(piece), 'sha256': sha(piece),
            'parttype': 'user', 'outcome': 'unknown-until-readback'})
        bounded_write(da, offset, piece, primary_sha=primary_sha)
        durable_json(out / f'{writes:02d}-write-readback.json', {
            'offset': offset, 'bytes': len(piece), 'sha256': sha(piece), 'matches': True})
        writes += 1
    for pos in range(0, EXPDB_BYTES, CHUNK):
        piece = want[pos:pos + CHUNK]
        if before[pos:pos + len(piece)] != piece:
            submit(EXPDB_OFFSET + pos, piece)
    final = double_read(da, EXPDB_OFFSET, EXPDB_BYTES)
    require(final == want, 'full expdb verification failed; GPT NOT restored')
    require(double_read(da, 0, PRIMARY_BYTES) == primary, 'primary changed unexpectedly')
    require(check_backup(da) == backup, 'backup changed unexpectedly')
    if restore_primary:
        submit(0, stock, primary_sha=STOCK_SHA)
    # Verify expdb again AFTER optional GPT write; primary is exactly 34 sectors.
    require(double_read(da, EXPDB_OFFSET, EXPDB_BYTES) == want, 'final expdb mismatch')
    require(double_read(da, 0, PRIMARY_BYTES) == (stock if restore_primary else primary),
            'final primary mismatch')
    require(check_backup(da) == backup, 'final backup changed')
    result = {**source, 'live_restore_verified': True, 'writes_performed': writes,
              'primary_restored': restore_primary, 'reboot': False}
    durable_json(out / 'restore-report.json', result)
    return result


def switch_diagnostic_gpt(da, identity, directory, pin, output, *,
                          operation_token=None, activate=True):
    source, want = source_bytes(directory, pin)
    require(source['source_kind'] == 'diagnostic',
            'GPT switch requires a diagnostic derived source')
    require(not activate or source['artifact_sha256'] == DIAG_SHA,
            'obsolete diagnostic artifact cannot be activated')
    require(operation_token == diagnostic_gpt_token(pin, activate),
            'explicit diagnostic GPT operation token required')
    validate_identity(identity)
    stage1 = safe_path(STAGE1).read_bytes()
    diagnostic = diagnostic_gpt()
    before_sha = STAGE1_SHA if activate else DIAG_GPT_SHA
    target = diagnostic if activate else stage1
    target_sha = DIAG_GPT_SHA if activate else STAGE1_SHA
    out = safe_path(output)
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    sync_directory(out.parent)
    primary = double_read(da, 0, PRIMARY_BYTES)
    require(sha(primary) == before_sha, 'live primary is not the required switch source')
    parse_primary(primary)
    backup = check_backup(da)
    expdb = double_read(da, EXPDB_OFFSET, EXPDB_BYTES)
    require(expdb == want, 'diagnostic expdb is not byte-exact; GPT NOT changed')
    durable_file(out / 'before-primary.bin', primary)
    durable_file(out / 'before-backup-gpt.bin', backup)
    durable_file(out / 'before-expdb.bin', expdb)
    durable_json(out / 'before-manifest.json', {
        'schema': 'lidar-diagnostic-gpt-switch-v1', 'identity': identity,
        'approved_source_manifest_sha256': pin,
        'direction': 'activate' if activate else 'deactivate',
        'primary_before_sha256': before_sha, 'primary_target_sha256': target_sha,
        'expdb_sha256': sha(expdb), 'backup_sha256': sha(backup),
        'write': {'parttype': 'user', 'offset': 0, 'bytes': PRIMARY_BYTES,
                  'sha256': target_sha}, 'writes_performed': 0, 'automatic_reboot': False})
    durable_json(out / '00-write-intent.json', {
        'offset': 0, 'bytes': PRIMARY_BYTES, 'sha256': target_sha,
        'parttype': 'user', 'outcome': 'unknown-until-readback'})
    bounded_write(da, 0, target, primary_sha=target_sha)
    durable_json(out / '00-write-readback.json', {
        'offset': 0, 'bytes': PRIMARY_BYTES, 'sha256': target_sha, 'matches': True})
    require(double_read(da, 0, PRIMARY_BYTES) == target, 'final primary mismatch')
    require(double_read(da, EXPDB_OFFSET, EXPDB_BYTES) == expdb,
            'expdb changed during GPT switch')
    require(check_backup(da) == backup, 'backup changed during GPT switch')
    result = {**source, 'diagnostic_gpt_active': activate,
              'primary_before_sha256': before_sha,
              'primary_after_sha256': target_sha, 'writes_performed': 1,
              'automatic_reboot': False,
              'completion_marker': 'GPT_SWITCH_COMPLETE_NO_REBOOT'}
    durable_json(out / 'switch-report.json', result)
    return result


def verify_live(da, identity, directory, pin, output, *, expect_stock=False):
    source, want = source_bytes(directory, pin)
    validate_identity(identity)
    out = safe_path(output)
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    primary = check_primary(da, allow_stock=expect_stock)
    require(sha(primary) == (STOCK_SHA if expect_stock else STAGE1_SHA),
            'verification primary expectation mismatch')
    backup = check_backup(da)
    data = double_read(da, EXPDB_OFFSET, EXPDB_BYTES)
    durable_file(out / 'readback-expdb.bin', data)
    durable_file(out / 'readback-primary.bin', primary)
    durable_file(out / 'readback-backup-gpt.bin', backup)
    result = {**source, 'live_restore_verified': data == want,
              'readback_sha256': sha(data), 'full_double_read': True,
              'writes_performed': 0, 'reboot': False}
    durable_json(out / 'verify-report.json', result)
    require(data == want, 'full expdb verification mismatch')
    return result


def connect_exact(output, wait_seconds, *, accept_visible=False):
    """Lazy reuse of established unit transport; never invoked by offline modes."""
    import brom_restore_lidar_2022 as transport
    lr = transport.lr
    require(lr.USER_BYTES == USER_BYTES and transport.USER_BYTES == USER_BYTES and
            transport.TARGET_MEID_SHA256 == MEID_SHA, 'transport pins changed')
    transport.check_no_competing_process()
    loader, payload = lr.local_inputs(transport.MTKCLIENT)
    transport.wait_for_mtk(wait_seconds, accept_visible=accept_visible)
    args = argparse.Namespace(mtkclient_root=transport.MTKCLIENT,
                              target_meid_sha256=MEID_SHA)
    mtk, attestation = lr.connect_da(args, loader, payload, output)
    try:
        require(attestation.get('meid_sha256') == MEID_SHA, 'connected MEID mismatch')
        # Query the actual DA again; no caller-provided USER size is trusted.
        emmc = mtk.daloader.da.get_emmc_info(display=False)
        require(emmc is not None and emmc.type == 1 and
                emmc.block_size == SECTOR and emmc.user_size == USER_BYTES,
                'connected eMMC USER geometry mismatch')
        durable_json(output / 'exact-unit-attestation.json', {
            'transport': attestation, 'live_user_bytes': emmc.user_size,
            'live_sector_bytes': emmc.block_size,
            'historical_labels_not_live': {'serial': SERIAL, 'lk_build': BUILD}})
        return mtk, dict(IDENTITY)
    except BaseException:
        mtk.port.close()
        raise


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action', choices=['inspect', 'capture', 'prepare-diagnostic',
                                      'plan', 'write', 'activate-diagnostic',
                                      'deactivate-diagnostic', 'verify',
                                      'verify-source', 'verify-readback'])
    ap.add_argument('--capture-dir', type=Path)
    ap.add_argument('--approved-manifest-sha256')
    ap.add_argument('--readback', type=Path)
    ap.add_argument('--output-dir', type=Path)
    ap.add_argument('--operation-token')
    ap.add_argument('--restore-primary-stock-name', action='store_true')
    ap.add_argument('--primary-operation-token')
    ap.add_argument('--expect-stock-primary', action='store_true')
    ap.add_argument('--accept-visible-brom', action='store_true')
    ap.add_argument('--wait-seconds', type=float, default=180.0)
    args = ap.parse_args(argv)
    live = args.action in {'capture', 'write', 'activate-diagnostic',
                           'deactivate-diagnostic', 'verify'}
    require(math.isfinite(args.wait_seconds) and 0 < args.wait_seconds <= 600,
            'wait seconds must be >0 and <=600')
    require(not args.restore_primary_stock_name or args.action in {'plan', 'write'},
            'primary restore flag only valid for plan/write')
    require(not args.expect_stock_primary or args.action == 'verify',
            'stock expectation only valid for verify')
    require(args.primary_operation_token is None or args.action == 'write',
            'primary token only valid for write')
    require(not args.accept_visible_brom or args.action == 'activate-diagnostic',
            'visible BROM reuse is restricted to diagnostic GPT activation')
    source = None
    if args.action not in {'inspect', 'capture'}:
        require(args.capture_dir is not None, '--capture-dir required')
        source = verify_source(args.capture_dir, args.approved_manifest_sha256)
    if args.action == 'inspect':
        result = inspect()
    elif args.action == 'plan':
        result = plan(args.capture_dir, args.approved_manifest_sha256,
                      restore_primary=args.restore_primary_stock_name)
    elif args.action == 'prepare-diagnostic':
        require(args.output_dir is not None, '--output-dir required')
        result = prepare_diagnostic(args.capture_dir, args.approved_manifest_sha256,
                                    args.output_dir)
    elif args.action == 'verify-source':
        result = verify_source(args.capture_dir, args.approved_manifest_sha256)
    elif args.action == 'verify-readback':
        require(args.readback is not None, '--readback required')
        result = verify_readback(args.capture_dir, args.approved_manifest_sha256, args.readback)
    elif live:
        # All authorization/path/source checks precede importing the USB transport.
        inspect()
        if args.action == 'write':
            if source is None:
                raise Refused('write source was not validated')
            require(source['source_kind'] != 'diagnostic' or
                    source['artifact_sha256'] == DIAG_SHA,
                    'obsolete diagnostic artifact cannot be staged')
            check_write_auth(args.approved_manifest_sha256, args.operation_token,
                             args.restore_primary_stock_name, args.primary_operation_token,
                             source['source_kind'])
        elif args.action in {'activate-diagnostic', 'deactivate-diagnostic'}:
            if source is None or source['source_kind'] != 'diagnostic':
                raise Refused('GPT switch source was not validated as diagnostic')
            require(args.action != 'activate-diagnostic' or
                    source['artifact_sha256'] == DIAG_SHA,
                    'obsolete diagnostic artifact cannot be activated')
            require(args.operation_token == diagnostic_gpt_token(
                        args.approved_manifest_sha256,
                        args.action == 'activate-diagnostic'),
                    'explicit diagnostic GPT operation token required')
        else:
            require(args.operation_token == (CAPTURE_TOKEN if args.action == 'capture'
                                             else VERIFY_TOKEN), 'read operation token required')
        require(args.output_dir is not None, '--output-dir required')
        out = safe_path(args.output_dir)
        require(out.is_relative_to(RUNS.resolve()),
                f'live output must be below {RUNS}')
        out.mkdir(parents=True, exist_ok=False, mode=0o700)
        transport_out = safe_path(out / 'transport')
        transport_out.mkdir(mode=0o700)
        mtk, identity = connect_exact(transport_out, args.wait_seconds,
                                      accept_visible=args.accept_visible_brom)
        try:
            da = mtk.daloader.da
            if args.action == 'capture':
                result = capture(da, identity, out / 'capture', operation_authorized=True)
            elif args.action == 'write':
                result = restore(da, identity, args.capture_dir, args.approved_manifest_sha256,
                                 out / 'write', operation_token=args.operation_token,
                                 restore_primary=args.restore_primary_stock_name,
                                 gpt_token=args.primary_operation_token)
            elif args.action in {'activate-diagnostic', 'deactivate-diagnostic'}:
                result = switch_diagnostic_gpt(
                    da, identity, args.capture_dir, args.approved_manifest_sha256,
                    out / 'gpt-switch', operation_token=args.operation_token,
                    activate=args.action == 'activate-diagnostic')
            else:
                result = verify_live(da, identity, args.capture_dir,
                                     args.approved_manifest_sha256, out / 'verify',
                                     expect_stock=args.expect_stock_primary)
        finally:
            # Close the host handle only. Never call shutdown/reset/reboot.
            mtk.port.close()
    else:
        raise Refused('unsupported mode')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (Refused, OSError, ValueError, ImportError) as exc:
        raise SystemExit(f'REFUSED: {exc}')

