#!/usr/bin/env python3
"""Read the exact-unit persistent Stage-2 marker and safety regions via BROM.

This tool is read-only. It double-reads the primary GPT, protected Kaeru first
MiB, and marker sector in one DA session; it never writes, erases, or reboots.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(".")
BOOTSTRAP = Path("workspaces/scratch/echo-plus-2-root/src/bootstrap")
MTKCLIENT = Path("workspaces/scratch/echo-plus-2-root/local/tools/mtkclient")
RUNS = ROOT / "recovery-runs"
TARGET_MEID_SHA256 = "de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d"
USER_BYTES = 7_818_182_656
PRIMARY_SIZE = 34 * 512
CARRIER_GPT_SHA256 = "290c2e6c9df75d2b3ebcc48c3961c811d18fbd860ce2d425de1410e8c5ccbb16"
STOCK_GPT_SHA256 = "aad8406a6fa9de6e03e5267ab752c7169bdf7139332675bc777644828d69d148"
KAERU_OFFSET = 0x00F00000
KAERU_SIZE = 1024 * 1024
KAERU_SHA256 = "8e8779afc4fed86047de45dcea5559556f68e9e343be5e2e367deb584bae733f"
MARKER_OFFSET = 0x01000000
MARKER_SIZE = 0x200
MARKER_SHA256 = "2e5d820a71ab355fe0ffae2c4da452d006559378c990feafffe2ee15d224b426"
MARKER = b"LK-STAGE2-EXEC-POSITIVE\n"
DESCRIPTOR = b"TARGET=EMMC_USER OFFSET=0x01000000 LEN=0x200\n"
UNIT = b"UNIT=<serial> LK=8680deb-20220401_081552\n"

sys.path.insert(0, str(BOOTSTRAP))
import lidar_recovery as lr  # type: ignore[import-not-found]  # noqa: E402
import brom_restore_lidar_2022 as restore  # noqa: E402


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--expect", choices=("baseline", "negative", "positive"), required=True)
    parser.add_argument("--wait-seconds", type=float, default=600.0)
    args = parser.parse_args()
    if lr.USER_BYTES != USER_BYTES:
        raise RuntimeError(f"USER geometry mismatch: {lr.USER_BYTES}")
    if not args.run:
        print(json.dumps({
            "mode": "read-only",
            "meid_sha256": TARGET_MEID_SHA256,
            "user_bytes": USER_BYTES,
            "reads": [
                [0, PRIMARY_SIZE],
                [KAERU_OFFSET, KAERU_SIZE],
                [MARKER_OFFSET, MARKER_SIZE],
            ],
            "expect": args.expect,
            "writes": 0,
            "reboot": False,
        }, indent=2))
        print("READ_ONLY_PREFLIGHT_OK: no USB access")
        return 0

    restore.check_no_competing_process()
    out = (RUNS / f"stage2-marker-read-{stamp()}-{args.expect}").resolve()
    out.mkdir(parents=True, exist_ok=False)
    restore.wait_for_mtk(args.wait_seconds)
    loader, payload = lr.local_inputs(MTKCLIENT)
    namespace = argparse.Namespace(
        mtkclient_root=MTKCLIENT,
        target_meid_sha256=TARGET_MEID_SHA256,
    )
    mtk, identity = lr.connect_da(namespace, loader, payload, out)
    try:
        da = mtk.daloader.da
        primary = restore.read_twice(da, 0, PRIMARY_SIZE)
        kaeru = restore.read_twice(da, KAERU_OFFSET, KAERU_SIZE)
        marker = restore.read_twice(da, MARKER_OFFSET, MARKER_SIZE)
        (out / "primary-gpt-34sectors.bin").write_bytes(primary)
        (out / "protected-kaeru-first-mib.bin").write_bytes(kaeru)
        (out / "stage2-marker-sector.bin").write_bytes(marker)

        marker_exact = digest(marker) == MARKER_SHA256
        checks = {
            "primary_expected": digest(primary) in {STOCK_GPT_SHA256, CARRIER_GPT_SHA256},
            "protected_kaeru_unchanged": digest(kaeru) == KAERU_SHA256,
            "marker_exact": marker_exact,
            "marker_prefix": marker.startswith(MARKER),
            "marker_descriptor": DESCRIPTOR in marker,
            "marker_unit": UNIT in marker,
        }
        if args.expect == "positive":
            verdict = all(checks.values())
        else:
            verdict = (
                checks["primary_expected"]
                and checks["protected_kaeru_unchanged"]
                and not marker_exact
                and not checks["marker_prefix"]
            )
        report = {
            "identity": identity,
            "expect": args.expect,
            "primary_sha256": digest(primary),
            "protected_kaeru_sha256": digest(kaeru),
            "marker_sha256": digest(marker),
            "checks": checks,
            "verdict": verdict,
            "writes_performed": 0,
            "reboot_performed": False,
        }
        (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
        if not verdict:
            raise RuntimeError(f"readback did not satisfy {args.expect} expectation")
        print(f"STAGE2_MARKER_READ_{args.expect.upper()}_PASS evidence={out}")
        return 0
    finally:
        try:
            mtk.port.close()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
