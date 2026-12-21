# LIDAR `expdb` BROM backup and restore

This procedure is pinned to LIDAR serial `<serial>`, LK build
`8680deb-20220401_081552`, MEID SHA-256
`de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d`,
and a 7,818,182,656-byte eMMC USER area. Preparing or running the offline modes
does not authorize a device operation.

## Pinned layout

The tool parses and CRC-checks both exact 17,408-byte primary GPT artifacts. It
requires the current Stage-1 layout to differ from the current stock layout only
by renaming `expdb` to `unlock`.

- Stock/current-layout primary GPT SHA-256:
  `aad8406a6fa9de6e03e5267ab752c7169bdf7139332675bc777644828d69d148`
- Installed Stage-1 primary GPT SHA-256:
  `3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503`
- Untouched backup GPT (33 sectors) SHA-256:
  `e0945193304b9f4767e37ee2d3e4c18af996de1dab61c090257c0b8a050e8c81`
- `expdb`/`unlock`: USER LBA 30720 through 51199, byte offset 15,728,640,
  exactly 10,485,760 bytes.
- Intentional recovery carve: LBA 15204319 through 15269854, 33,554,432 bytes.

Never pad a primary GPT past 17,408 bytes. Never use `<dump>`:
it belongs to another physical unit and the tool refuses that path, including
symlink aliases.

## Offline verification

From `.`:

```sh
python3 lidar_expdb_backup.py inspect
python3 -m unittest -v test_lidar_expdb_backup.py
python3 -O -m unittest -q test_lidar_expdb_backup.py
python3 brom_restore_lidar_2022.py --self-test
python3 -m py_compile lidar_expdb_backup.py test_lidar_expdb_backup.py
git diff --check
```

The focused suite covers GPT geometry/CRC validation, all identity fields,
unauthorized/no-read behavior, double-read capture, short/unstable reads,
independent manifest approval, manifest/data tampering, path traversal, read-only
verification, diff-only writes, zero-write idempotence, immediate chunk readback,
no retry after an unknown write result, and the optional primary-GPT write being
separately authorized and last.

## Capture, diagnostic preparation, write, and verify

Every live output directory must be a new child of
`./expdb-runs`. Live connection reuses the established
MT8167 BROM/DA route, validates the MEID and queries the eMMC type, sector size and
USER size again. It never resets or reboots the device.

### 1. Inspect (offline)

```sh
python3 lidar_expdb_backup.py inspect
```

### 2. Capture (read-only BROM)

The exact prospective operation is:

- connect to the pinned unit through BROM;
- read the 17,408-byte primary GPT twice and require the installed Stage-1 hash;
- read USER offset 15,728,640 for 10,485,760 bytes twice in chunks no larger than
  1 MiB;
- create `expdb.bin`, `primary.bin`, and `manifest.json` with exclusive mode and
  durable writes;
- perform no eMMC write and no reboot.

Command template (replace `RUN` with a new directory name):

```sh
python3 lidar_expdb_backup.py capture \
  --operation-token 'CAPTURE-EXPDB:de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d' \
  --output-dir ./expdb-runs/RUN
```

The result prints the manifest SHA-256. Retain and review that hash outside the
capture directory. A capture made after earlier experiments is a restorable current
baseline, not proof of pristine factory content.

### 3. Prepare the diagnostic target (offline)

The capture identifies the installed chain as Kaeru
`2.0.0-g8d24a1a-dirty`: LK payload 202,304 bytes, stage-2 header at `0x31840`,
stage-2 payload 10,580 bytes. Its complete first MiB has SHA-256
`8e8779afc4fed86047de45dcea5559556f68e9e343be5e2e367deb584bae733f`.
That MiB is protected and must remain byte-for-byte unchanged.

The corrected diagnostic image is pinned to exactly 1,048,576 bytes and SHA-256
`c28c41a4ffc1e7b8a511c14b8223aa637f9a32e50b9d492e95f516c29e851851`.
Preparation copies the capture into an immutable nested baseline, puts the image in
the **second** MiB of `expdb.bin`, preserves both the Kaeru first MiB and the trailing
8 MiB byte-for-byte, records the identified Kaeru version and protected-prefix hash,
and emits a separately pinned derived manifest. It performs no USB or device action.

```sh
python3 lidar_expdb_backup.py prepare-diagnostic \
  --capture-dir ./expdb-runs/RUN/capture \
  --approved-manifest-sha256 CAPTURE_MANIFEST_SHA256 \
  --output-dir ./expdb-runs/RUN/diagnostic-preserve-kaeru
```

The tool verifies that the proposed write set is exactly one 1 MiB chunk at USER
offset 16,777,216 (`expdb + 1 MiB`). It refuses an unrecognized Kaeru container or
version. It prints the derived manifest hash and the distinct diagnostic token.

For capture `20261214T172756Z-expdb-capture`, the corrected host-only v2 derivation is:

- capture manifest: `fa14934b99a71407423557b7b2e772fcd86e9b57471bbf27a2ca82e5b1c31ca0`;
- derived manifest: `dc7690916e6143f41571df1e28904f6a1c609fd7712ef59a6d06cf3ce72b3d71`;
- derived 10 MiB `expdb` SHA-256:
  `aa451ff8f1ab7daa9858a5dd8778474565613fb1fa401c9516305118fb390ba1`;
- proposed write: 1,048,576 bytes at USER offset 16,777,216, SHA-256
  `c28c41a4ffc1e7b8a511c14b8223aa637f9a32e50b9d492e95f516c29e851851`;
- device writes performed while deriving: zero.

The first physical attempt used artifact `262c6dc4…` and derived manifest
`2b59aaee…`. Its LK payload length was `0x33f54`, twelve bytes short of the stock
16-byte alignment. It remains accepted only so the active diagnostic GPT can be
deactivated against its exact staged `expdb`; tooling refuses to stage or activate it.

The obsolete v1 derivation that replaced the first MiB is deliberately unsupported
by the current verifier and must never be staged.

### 4. Plan (offline)

```sh
python3 lidar_expdb_backup.py plan \
  --capture-dir ./expdb-runs/RUN/diagnostic-preserve-kaeru \
  --approved-manifest-sha256 DIAGNOSTIC_MANIFEST_SHA256
```

This emits every possible bounded USER write with offset, length and SHA-256, plus
the exact operation token. It does not connect to USB or grant authorization.

### 5. Write and verify (BROM; separately authorized)

The default write operation:

- authenticates the same unit and revalidates GPT/USER geometry;
- double-reads and durably archives current `expdb`/`unlock`, primary GPT, and the
  untouched backup GPT before the first write;
- writes only changed 1 MiB-or-smaller chunks inside USER offset
  15,728,640..26,214,399;
- records durable intent before every chunk;
- verifies each chunk immediately and double-reads/hashes the complete region;
- stops without retry after a failed or ambiguous write;
- verifies the primary and backup GPT did not change;
- does not reboot.

```sh
python3 lidar_expdb_backup.py write \
  --capture-dir ./expdb-runs/RUN/diagnostic-preserve-kaeru \
  --approved-manifest-sha256 DIAGNOSTIC_MANIFEST_SHA256 \
  --operation-token 'WRITE-EXPDB-DIAGNOSTIC:de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d:DIAGNOSTIC_MANIFEST_SHA256' \
  --output-dir ./expdb-runs/DIAGNOSTIC_WRITE_RUN
```

For a diagnostic source, the live complete `expdb` hash must still equal the nested
capture immediately before writing. A mismatch stops before write 1 and requires a
new capture and plan. Restore uses the direct-capture manifest and its
`RESTORE-EXPDB:...` token; diagnostic deployment uses only the distinct
`WRITE-EXPDB-DIAGNOSTIC:...` token.

### 6. Activate the staged diagnostic LK (BROM; separately authorized)

The 17,408-byte diagnostic boot map has SHA-256
`9fbb36f3a724b32d8404fe83f1e2dd2d0f9f6b623f03fc84d631f2a455a5bbe8`.
It renames stock `lk_a` to `lk_stock`, renames the staging entry to `lk_a`, and
narrows that entry from LBA 30720..51199 to diagnostic-only LBA 32768..34815.
Thus boot-time `lk_a` begins at `expdb + 1 MiB`; the complete Kaeru first MiB
remains on media but outside the temporary diagnostic mapping. Type GUID, unique
GUID, attributes, every unrelated entry, physical `lk_a`, physical `lk_b`, and the
backup GPT remain unchanged.

Activation first double-reads and requires the complete staged `expdb`, Stage-1
primary GPT, and untouched backup GPT. It durably archives all three, writes exactly
17,408 bytes at USER offset zero once, reads it back, rechecks `expdb` and backup GPT,
and stops without rebooting:

```sh
python3 lidar_expdb_backup.py activate-diagnostic \
  --capture-dir ./expdb-runs/RUN/diagnostic-preserve-kaeru \
  --approved-manifest-sha256 DIAGNOSTIC_MANIFEST_SHA256 \
  --operation-token 'ACTIVATE-DIAGNOSTIC-GPT:de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d:DIAGNOSTIC_MANIFEST_SHA256:9fbb36f3a724b32d8404fe83f1e2dd2d0f9f6b623f03fc84d631f2a455a5bbe8' \
  --output-dir ./expdb-runs/ACTIVATE_RUN
```

A later power cycle is a separate device operation. If the diagnostic image wedges,
enter BROM and restore the Stage-1 primary map with the separately authorized
`deactivate-diagnostic` action. That action requires the exact inverse token, writes
only the exact 17,408-byte Stage-1 GPT, verifies it, and does not reboot:

```text
DEACTIVATE-DIAGNOSTIC-GPT:de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d:DIAGNOSTIC_MANIFEST_SHA256:9fbb36f3a724b32d8404fe83f1e2dd2d0f9f6b623f03fc84d631f2a455a5bbe8
```

Restoring the stock `expdb` name in the primary GPT is optional, separate, and
performed last. It requires both `--restore-primary-stock-name` and this second
operation token:

```text
RESTORE-PRIMARY-GPT:aad8406a6fa9de6e03e5267ab752c7169bdf7139332675bc777644828d69d148:MANIFEST_SHA256
```

That optional operation writes exactly 17,408 bytes at USER offset zero only after
full `expdb` verification. It never writes the backup GPT.

A separate read-only final verification is available:

```sh
python3 lidar_expdb_backup.py verify \
  --capture-dir ./expdb-runs/RUN/capture \
  --approved-manifest-sha256 MANIFEST_SHA256 \
  --operation-token 'VERIFY-EXPDB:de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d' \
  --output-dir ./expdb-runs/VERIFY_RUN
```

Add `--expect-stock-primary` only after the optional stock-name GPT restoration.

## Hard exclusions

The tool has no code path to write BOOT0, BOOT1, RPMB, the backup GPT, `tee2`, an OS
partition, or any unrelated extent. It has no erase, format, reset, shutdown, or
reboot operation. A failed verification does not broaden the restore set and does
not trigger automatic rollback.
