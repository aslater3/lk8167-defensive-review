#!/usr/bin/env python3
"""Read the exact-unit forced-tick v2 marker and safety regions via BROM/DA.

Persistent storage access is read-only and every region is double-read.  The
transport still uploads the established volatile BootROM payload and DA into
SRAM and applies the established volatile link-security bypass.  It never
writes/erases eMMC, reboots, restores, or retries a failed read.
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
KAERU_OFFSET = 0x00F00000
KAERU_SIZE = 1024 * 1024
KAERU_SHA256 = "8e8779afc4fed86047de45dcea5559556f68e9e343be5e2e367deb584bae733f"
MARKER_OFFSET = 0x01000000
MARKER_SIZE = 0x200
BASELINE_MARKER_SHA256 = "ce21eba856b808f64458d691bf60d2cce7391c25a82afac64ed02aefa5816e54"
V2_MARKER_SHA256 = "f10ec5ab12ee6e07efa51179842582e04317854ff06b578d771448ade5326754"
V2_MARKER = b"LK-STAGE2-USBIRQ-POSITIVE-V2\n"
DESCRIPTOR = b"TARGET=EMMC_USER OFFSET=0x01000000 LEN=0x200\n"
UNIT = b"UNIT=<serial> LK=8680deb-20220401_081552\n"
ATTEMPT = b"ATTEMPT=USBIRQ-FORCED-TICK-V2\n"

sys.path.insert(0, str(BOOTSTRAP))
import lidar_recovery as lr  # type: ignore[import-not-found]  # noqa: E402
import brom_restore_lidar_2022 as restore  # noqa: E402


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def read_twice_no_retry(da, offset: int, length: int) -> bytes:
    reads: list[bytes] = []
    for _ in range(2):
        data = da.readflash(offset, length, "", parttype="user", display=False)
        if not isinstance(data, (bytes, bytearray)) or len(data) != length:
            actual = None if data is None else len(data)
            raise RuntimeError(f"short read at {offset:#x}: {actual}/{length}")
        reads.append(bytes(data))
    if reads[0] != reads[1]:
        raise RuntimeError(f"double-read mismatch at {offset:#x}+{length:#x}")
    return reads[0]


def operation_card(expect: str, wait_seconds: float) -> dict[str, object]:
    return {
        "variant": "forced_tick_v2",
        "expect": expect,
        "exact_unit_meid_sha256": TARGET_MEID_SHA256,
        "wait_seconds": wait_seconds,
        "volatile_operations": [
            "wait for one BROM/preloader enumeration",
            "identify exact hardware and MEID",
            "upload the established mt8167 BootROM payload to volatile SRAM",
            "apply the established volatile link-security bypass",
            "upload the established DA stages to volatile SRAM and enter DA",
        ],
        "persistent_reads_twice": [
            [0, PRIMARY_SIZE],
            [KAERU_OFFSET, KAERU_SIZE],
            [MARKER_OFFSET, MARKER_SIZE],
        ],
        "persistent_writes": 0,
        "automatic_retry_after_failed_read": False,
        "reboot": False,
        "expected_effect": "capture exact carrier GPT, protected Kaeru, and v2 marker-sector state",
        "success_discriminator": (
            "carrier GPT and Kaeru hashes match; marker is exact baseline for baseline/negative, "
            "or exact unique v2 sector for positive"
        ),
        "possible_wedge_behavior": "BROM/DA handshake may time out or leave the unit held in DA",
        "recovery_consequence": (
            "no persistent repair is attempted; on failure, close the port and reassess rather "
            "than retrying or writing"
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--expect", choices=("baseline", "negative", "positive"), required=True)
    parser.add_argument("--wait-seconds", type=float, default=600.0)
    args = parser.parse_args()
    if lr.USER_BYTES != USER_BYTES:
        raise RuntimeError(f"USER geometry mismatch: {lr.USER_BYTES}")
    card = operation_card(args.expect, args.wait_seconds)
    if not args.run:
        print(json.dumps(card, indent=2))
        print("HOST_ONLY_PREFLIGHT_OK: no USB access")
        return 0

    restore.check_no_competing_process()
    out = (RUNS / f"forced-tick-v2-read-{stamp()}-{args.expect}").resolve()
    out.mkdir(parents=True, exist_ok=False)
    (out / "operation.json").write_text(json.dumps(card, indent=2) + "\n")
    restore.wait_for_mtk(args.wait_seconds)
    loader, payload = lr.local_inputs(MTKCLIENT)
    namespace = argparse.Namespace(
        mtkclient_root=MTKCLIENT,
        target_meid_sha256=TARGET_MEID_SHA256,
    )
    mtk, identity = lr.connect_da(namespace, loader, payload, out)
    try:
        da = mtk.daloader.da
        primary = read_twice_no_retry(da, 0, PRIMARY_SIZE)
        kaeru = read_twice_no_retry(da, KAERU_OFFSET, KAERU_SIZE)
        marker = read_twice_no_retry(da, MARKER_OFFSET, MARKER_SIZE)
        (out / "primary-gpt-34sectors.bin").write_bytes(primary)
        (out / "protected-kaeru-first-mib.bin").write_bytes(kaeru)
        (out / "forced-tick-v2-marker-sector.bin").write_bytes(marker)

        marker_hash = digest(marker)
        checks = {
            "carrier_gpt_exact": digest(primary) == CARRIER_GPT_SHA256,
            "protected_kaeru_unchanged": digest(kaeru) == KAERU_SHA256,
            "marker_baseline_exact": marker_hash == BASELINE_MARKER_SHA256,
            "v2_marker_exact": marker_hash == V2_MARKER_SHA256,
            "v2_marker_prefix": marker.startswith(V2_MARKER),
            "marker_descriptor": DESCRIPTOR in marker,
            "marker_unit": UNIT in marker,
            "marker_attempt": ATTEMPT in marker,
        }
        if args.expect == "positive":
            verdict = all(
                checks[name]
                for name in (
                    "carrier_gpt_exact",
                    "protected_kaeru_unchanged",
                    "v2_marker_exact",
                    "v2_marker_prefix",
                    "marker_descriptor",
                    "marker_unit",
                    "marker_attempt",
                )
            )
        else:
            verdict = (
                checks["carrier_gpt_exact"]
                and checks["protected_kaeru_unchanged"]
                and checks["marker_baseline_exact"]
                and not checks["v2_marker_prefix"]
            )
        report = {
            "variant": "forced_tick_v2",
            "identity": identity,
            "expect": args.expect,
            "primary_sha256": digest(primary),
            "protected_kaeru_sha256": digest(kaeru),
            "marker_sha256": marker_hash,
            "checks": checks,
            "verdict": verdict,
            "writes_performed": 0,
            "reboot_performed": False,
        }
        (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
        if not verdict:
            raise RuntimeError(f"readback did not satisfy forced-tick v2 {args.expect} expectation")
        print(f"FORCED_TICK_V2_READ_{args.expect.upper()}_PASS evidence={out}")
        return 0
    finally:
        try:
            mtk.port.close()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
