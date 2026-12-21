#!/usr/bin/env python3
"""One-shot product-oracle v3 runner using the shared libusb transport.

Each live invocation performs one download, one ``flash:unlock``, one bounded
GET_STATUS burst, reads that flash response, and—only if the same fastboot
session remains usable—issues one ``getvar:product`` observation. It never
retries, reopens USB, reboots, restores, or sends any other follow-up command.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

import run_forced_tick_v2 as base

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "generated"
RUNS = ROOT / "device-runs"
MANIFEST_PATH = OUT / "product-oracle-v3-manifest.json"
SERIAL = base.SERIAL
PRODUCT = base.PRODUCT
LK_BUILD = base.LK_BUILD
CARRIER_GPT_SHA256 = base.CARRIER_GPT_SHA256
KAERU_SHA256 = base.KAERU_SHA256
TARGET_MEID_SHA256 = base.TARGET_MEID_SHA256
BASELINE_MARKER_SHA256 = base.BASELINE_MARKER_SHA256
ACKS = {
    "negative": "SEND-PRODUCT-ORACLE-V3-MATCHED-NEGATIVE-NO-RETRY",
    "positive": "SEND-PRODUCT-ORACLE-V3-POSITIVE-NO-RETRY",
}
EXPECTED = {"negative": "LIDAR", "positive": "LIDAT"}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_artifact(case: str) -> tuple[dict, Path, bytes]:
    manifest = json.loads(MANIFEST_PATH.read_text())
    if manifest.get("version") != 3:
        raise RuntimeError("product-oracle manifest version mismatch")
    entry = manifest[case]
    artifact = Path(entry["sparse_path"])
    data = artifact.read_bytes()
    actual = digest(data)
    if len(data) != entry["sparse_size"] or actual != entry["sparse_sha256"]:
        raise RuntimeError(f"artifact pin mismatch: {artifact}")
    if actual in set(manifest["denied_sparse_hashes"]):
        raise RuntimeError("refusing a previously used v1/v2 payload hash")
    if data[:4] != bytes.fromhex("3aff26ed"):
        raise RuntimeError("artifact is not Android sparse")
    if int.from_bytes(data[0x28:0x2C], "little") != 0x44FFF061:
        raise RuntimeError("artifact FILL word mismatch")
    return manifest, artifact, data


def validate_carrier_report(path: Path, expected_sha256: str, not_before_unix: float) -> dict[str, object]:
    if path.stat().st_mtime < not_before_unix:
        raise RuntimeError("carrier report predates the required fresh-audit boundary")
    return base.validate_carrier_report(path, expected_sha256)


def validate_burst(count: int, timeout_ms: int, gap_us: int, start_delay_us: int) -> None:
    if not 1 <= count <= 512:
        raise ValueError("burst count must be in [1, 512]")
    if not 1 <= timeout_ms <= 20:
        raise ValueError("control timeout must be in [1, 20] ms")
    if not 0 <= gap_us <= 10_000:
        raise ValueError("burst gap must be in [0, 10000] us")
    if not 0 <= start_delay_us <= 100_000:
        raise ValueError("start delay must be in [0, 100000] us")


def execute_once(
    transport: base.Transport,
    data: bytes,
    count: int,
    timeout_ms: int,
    gap_us: int,
    start_delay_us: int,
) -> dict[str, object]:
    protocol = base.FastbootProtocol(transport)
    result: dict[str, object] = {
        "identity": base.identity(protocol, transport),
        "download": protocol.download(data),
        "flash_command": "flash:unlock",
        "flash_command_sent": False,
        "burst": [],
        "flash_response": None,
        "product_observation": None,
    }
    protocol.send_command("flash:unlock")
    result["flash_command_sent"] = True
    sent_ns = time.monotonic_ns()
    if start_delay_us:
        time.sleep(start_delay_us / 1_000_000)

    burst: list[dict[str, object]] = []
    for index in range(count):
        started_ns = time.monotonic_ns()
        event: dict[str, object] = {
            "index": index,
            "start_after_flash_us": round((started_ns - sent_ns) / 1000, 1),
        }
        try:
            response = transport.get_status(timeout_ms)
            event.update({
                "result": "completed",
                "response_hex": response.hex(),
                "duration_us": round((time.monotonic_ns() - started_ns) / 1000, 1),
            })
        except base.TransportError as error:
            event.update({
                "result": "transport_error",
                "code": error.code,
                "detail": error.detail,
                "duration_us": round((time.monotonic_ns() - started_ns) / 1000, 1),
            })
            burst.append(event)
            if error.code == -4:
                break
        except Exception as error:
            event.update({
                "result": "error",
                "detail": repr(error),
                "duration_us": round((time.monotonic_ns() - started_ns) / 1000, 1),
            })
            burst.append(event)
            break
        else:
            burst.append(event)
        if gap_us:
            time.sleep(gap_us / 1_000_000)
    result["burst"] = burst

    try:
        status, payload, infos = protocol.read_response(5_000)
        result["flash_response"] = {"status": status, "payload": payload, "info": infos}
    except Exception as error:
        result["flash_response"] = {"error": repr(error)}
        return result

    try:
        result["product_observation"] = {
            "status": "OKAY",
            "value": protocol.getvar("product"),
        }
    except Exception as error:
        result["product_observation"] = {"error": repr(error)}
    return result


def classify(case: str, result: dict[str, object]) -> str:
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
            "issue exactly one flash:unlock command against the audited 1 MiB temporary unlock mapping",
            (
                f"after {args.start_delay_us} us, issue up to {args.burst_count} device GET_STATUS "
                f"transfers, timeout {args.control_timeout_ms} ms, gap {args.burst_gap_us} us"
            ),
            "read only that flash command's response with a 5 s bound",
            "if the same session responded, issue exactly one getvar:product",
            "close USB; no reopen, retry, reboot, storage read, restore, or other follow-up",
        ],
        "expected_effect": (
            "an accepted USB IRQ after the forged frame exists selects Stage-2; Stage-2 mutates only "
            "the positive product byte, restores the interrupted fastboot context, and returns"
        ),
        "success_discriminator": (
            "only exact same-session getvar:product=LIDAT in the positive case proves Stage-2 PC; "
            "LIDAR, disconnect, reset, timeout, and watchdog recovery do not"
        ),
        "possible_wedge_behavior": (
            "if no useful IRQ occurs, the malformed sparse FILL may reach unmapped RAM, hang LK, "
            "disconnect USB, and cause the watchdog reboot seen with earlier payloads"
        ),
        "brom_recovery_consequence": (
            "the temporary primary GPT remains active until separately restored; loss of fastboot may "
            "require manual BROM entry, but this runner performs no BROM operation or recovery"
        ),
        "expected_product": EXPECTED[case],
        "one_shot": True,
        "automatic_retry": False,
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

    run = RUNS / f"{time.strftime('%Y%m%dT%H%M%SZ')}-product-oracle-v3-{args.case}"
    run.mkdir(parents=True, exist_ok=False)
    (run / "operation.json").write_text(json.dumps({**card, "carrier_report": carrier}, indent=2) + "\n")
    started_wall = time.time()
    transport: base.Transport | None = None
    result: dict[str, object]
    try:
        transport = base.LibusbTransport(SERIAL)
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
        "declared_same_session_product_observation": True,
        "automatic_unlisted_follow_up": False,
    })
    (run / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    print(f"ONE_SHOT_COMPLETE_NO_RETRY evidence={run}")
    return 1 if "error" in result else 0


if __name__ == "__main__":
    raise SystemExit(main())
