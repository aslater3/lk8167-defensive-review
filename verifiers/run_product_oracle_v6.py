#!/usr/bin/env python3
"""One-shot direct-response RAM product-oracle v6 runner.

A live invocation performs one download, one ``flash:unlock``, one bounded
GET_STATUS burst, reads that flash response, and—only if the same fastboot
session remains usable—issues one ``getvar:product``. It never retries,
reopens USB, reboots, restores, or sends an unlisted follow-up command.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

import run_product_oracle_v3 as v3

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "generated"
RUNS = ROOT / "device-runs"
MANIFEST_PATH = OUT / "product-oracle-v6-manifest.json"
SERIAL = v3.SERIAL
PRODUCT = v3.PRODUCT
LK_BUILD = v3.LK_BUILD
CARRIER_GPT_SHA256 = v3.CARRIER_GPT_SHA256
KAERU_SHA256 = v3.KAERU_SHA256
TARGET_MEID_SHA256 = v3.TARGET_MEID_SHA256
BASELINE_MARKER_SHA256 = v3.BASELINE_MARKER_SHA256
ACKS = {
    "negative": "SEND-PRODUCT-ORACLE-V6-DIRECT-MATCHED-NEGATIVE-NO-RETRY",
    "positive": "SEND-PRODUCT-ORACLE-V6-DIRECT-POSITIVE-NO-RETRY",
}
EXPECTED = {"negative": "LIDAR", "positive": "LIDAT"}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_artifact(case: str) -> tuple[dict, Path, bytes]:
    manifest = json.loads(MANIFEST_PATH.read_text())
    if manifest.get("version") != 6:
        raise RuntimeError("product-oracle manifest version mismatch")
    entry = manifest[case]
    artifact = Path(entry["sparse_path"])
    data = artifact.read_bytes()
    actual = digest(data)
    if len(data) != entry["sparse_size"] or actual != entry["sparse_sha256"]:
        raise RuntimeError(f"artifact pin mismatch: {artifact}")
    if actual in set(manifest["denied_sparse_hashes"]):
        raise RuntimeError("refusing a v1/v2/v3/v4 payload hash")
    if data[:4] != bytes.fromhex("3aff26ed"):
        raise RuntimeError("artifact is not Android sparse")
    if int.from_bytes(data[0x28:0x2C], "little") != 0x44FFF060:
        raise RuntimeError("artifact FILL word mismatch")
    return manifest, artifact, data


def validate_carrier_report(path: Path, expected_sha256: str, not_before_unix: float) -> dict[str, object]:
    return v3.validate_carrier_report(path, expected_sha256, not_before_unix)


validate_burst = v3.validate_burst
execute_once = v3.execute_once


def classify(case: str, result: dict[str, object]) -> str:
    response = result.get("flash_response")
    if isinstance(response, dict):
        status = response.get("status")
        payload = response.get("payload")
        if status == "FAIL" and payload == EXPECTED[case]:
            return (
                "POSITIVE_PC_PROOF_DIRECT_RESPONSE"
                if case == "positive"
                else "MATCHED_NEGATIVE_DIRECT_RESPONSE"
            )
    observation = result.get("product_observation")
    if not isinstance(observation, dict) or observation.get("status") != "OKAY":
        return "NO_OBSERVATION"
    value = observation.get("value")
    if case == "positive" and value == "LIDAT":
        return "POSITIVE_PC_PROOF"
    if case == "negative" and value == "LIDAR":
        return "MATCHED_NEGATIVE_RETURNED"
    return f"UNEXPECTED_PRODUCT:{value}"


def operation_card(case: str, artifact: Path, data: bytes, args: argparse.Namespace) -> dict[str, object]:
    return {
        "case": case,
        "artifact": str(artifact),
        "bytes": len(data),
        "sha256": digest(data),
        "exact_operation": [
            f"download exactly {len(data)} bytes to stock fastboot RAM",
            (
                "issue exactly one flash:unlock against the audited 1 MiB temporary unlock mapping; "
                "the stock pre-parser block sink may alter that mapping, but it is not used as an oracle"
            ),
            (
                f"after {args.start_delay_us} us, issue up to {args.burst_count} device GET_STATUS "
                f"transfers, timeout {args.control_timeout_ms} ms, gap {args.burst_gap_us} us"
            ),
            "read only that flash command's response with a 5 s bound",
            "classify exact FAILLIDAT/FAILLIDAR from that response; if the same session responded, "
            "issue exactly one getvar:product corroboration",
            "close USB; no reopen, retry, reboot, storage read, restore, or other follow-up",
        ],
        "expected_effect": (
            "an accepted IRQ after the aligned forged frame exists selects Stage-2 without the ARMv7 LDM "
            "alignment fault; Stage-2 validates and repairs the damaged priority-16 queue, mutates only "
            "the positive product byte, points the resumed parser-error response at the matching RAM "
            "string, and returns to fastboot"
        ),
        "success_discriminator": (
            "exact same-session FAILLIDAT from the flash response is positive PC proof; a subsequent "
            "getvar:product=LIDAT corroborates the retained product mutation. LIDAR, disconnect, reset, "
            "timeout, and watchdog recovery do not prove the positive path"
        ),
        "possible_wedge_behavior": (
            "a topology mismatch loops with IRQs disabled; if no useful IRQ occurs, the malformed FILL may "
            "reach unmapped RAM; either path can hang LK and end in watchdog reboot"
        ),
        "brom_recovery_consequence": (
            "the temporary primary GPT remains active until separately restored; loss of fastboot may "
            "require manual BROM entry, but this runner performs no BROM operation or recovery"
        ),
        "expected_product": EXPECTED[case],
        "one_shot": True,
        "automatic_retry": False,
        "memory_oracle_only": True,
        "declared_same_session_product_observation": True,
        "automatic_unlisted_follow_up": False,
        "required_ack": ACKS[case],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("negative", "positive"))
    parser.add_argument("--burst-count", type=int, default=256)
    parser.add_argument("--control-timeout-ms", type=int, default=2)
    parser.add_argument("--burst-gap-us", type=int, default=0)
    parser.add_argument("--start-delay-us", type=int, default=0)
    parser.add_argument("--carrier-report", type=Path)
    parser.add_argument("--carrier-report-sha256", default="")
    parser.add_argument("--carrier-report-not-before-unix", type=float, default=0.0)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--ack", default="")
    args = parser.parse_args()
    validate_burst(args.burst_count, args.control_timeout_ms, args.burst_gap_us, args.start_delay_us)
    _manifest, artifact, data = validate_artifact(args.case)
    card = operation_card(args.case, artifact, data, args)
    if not args.run:
        print(json.dumps(card, indent=2))
        print("HOST_ONLY_PREFLIGHT_OK: no USB access")
        return 0
    if args.ack != ACKS[args.case]:
        raise RuntimeError(f"refused: pass --ack {ACKS[args.case]}")
    if args.carrier_report is None or len(args.carrier_report_sha256) != 64:
        raise RuntimeError("live run requires a fresh --carrier-report and exact SHA-256")
    if args.carrier_report_not_before_unix <= 0:
        raise RuntimeError("live run requires --carrier-report-not-before-unix")
    carrier = validate_carrier_report(
        args.carrier_report, args.carrier_report_sha256, args.carrier_report_not_before_unix
    )

    run = RUNS / f"{time.strftime('%Y%m%dT%H%M%SZ')}-product-oracle-v6-{args.case}"
    run.mkdir(parents=True, exist_ok=False)
    (run / "operation.json").write_text(json.dumps({**card, "carrier_report": carrier}, indent=2) + "\n")
    started_wall = time.time()
    transport = None
    result: dict[str, object]
    try:
        transport = v3.base.LibusbTransport(SERIAL)
        result = execute_once(
            transport, data, args.burst_count, args.control_timeout_ms,
            args.burst_gap_us, args.start_delay_us,
        )
    except Exception as error:
        result = {"error": repr(error)}
    finally:
        if transport is not None:
            transport.close()
    result.update({
        "case": args.case,
        "classification": classify(args.case, result),
        "artifact": str(artifact),
        "bytes": len(data),
        "sha256": digest(data),
        "started_unix": started_wall,
        "duration_s": round(time.time() - started_wall, 6),
        "carrier_report": carrier,
        "automatic_retry": False,
        "memory_oracle_only": True,
        "declared_same_session_product_observation": True,
        "automatic_unlisted_follow_up": False,
    })
    (run / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    print(f"ONE_SHOT_COMPLETE_NO_RETRY evidence={run}")
    return 1 if "error" in result else 0


if __name__ == "__main__":
    raise SystemExit(main())
