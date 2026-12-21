#!/usr/bin/env python3
"""Confirmed one-shot positive v12 device operation.

Default mode is host-only. Live mode requires --run and the exact positive
confirmation string. One process performs baseline identity, one RAM download,
one flash:unlock, one bounded flash-response wait, then exactly one
getvar:product attempt even if that wait timed out. It uses no GET_STATUS
burst, retry, USB reopen, reboot, storage readback, BROM operation, or
negative control. A missing flash response is recorded, not treated as proof.

The target sparse parser has a storage-write loop after its RAM-fill loop.
The operator explicitly accepted that a storage write to the temporary unlock
mapping may be attempted; actual storage mutation and its extent are unknown.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import time
from datetime import datetime, timezone
from pathlib import Path

import run_forced_tick_v2 as base

ROOT = Path(__file__).resolve().parent
GENERATED = ROOT / "generated"
RUNS = ROOT / "device-runs"
MANIFEST_PATH = GENERATED / "product-oracle-v12-manifest.json"
CARRIER_PATH = ROOT / "recovery-runs/forced-tick-v2-read-20261215T134456Z-baseline/report.json"
POSITIVE_SHA256 = "e98b80a5c1406e5442b78e3cfadda8d73acc822a1f9125e8884f2c28f23c6028"
CARRIER_SHA256 = "d68c2b66b945c1898ef37120121009cb12f07526fe35aa815411b6bf71167377"
CONFIRM = "SEND-V12-POSITIVE-ONCE-STORAGE-WRITE-ACKNOWLEDGED-PRODUCT-AFTER-MISSING-FLASH-RESPONSE"
FLASH_WAIT_MS = 15_000
PRODUCT_WAIT_MS = 5_000


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def error_record(error: BaseException) -> dict[str, object]:
    record: dict[str, object] = {"error": repr(error)}
    if isinstance(error, base.TransportError):
        record.update({"operation": error.operation, "code": error.code, "detail": error.detail})
    return record


def load_positive() -> tuple[dict, Path, bytes]:
    manifest = json.loads(MANIFEST_PATH.read_text())
    if manifest.get("version") != 12:
        raise RuntimeError("v12 manifest version mismatch")
    case = manifest["cases"]["positive_lidat"]
    artifact = Path(case["sparse_path"])
    data = artifact.read_bytes()
    if digest(data) != POSITIVE_SHA256 or digest(data) != case["sparse_sha256"]:
        raise RuntimeError("positive artifact hash mismatch")
    if len(data) != 340 or len(data) != case["sparse_size"]:
        raise RuntimeError("positive artifact size mismatch")
    if Path(case["stage2_path"]).read_bytes() != data[0x60:]:
        raise RuntimeError("positive stage-2/sparse bytes mismatch")
    if digest(data) in base.FAILED_V1_HASHES:
        raise RuntimeError("refusing a previously failed v1 artifact")
    magic, major, minor, file_hdr, chunk_hdr, block_size, total_blocks, total_chunks, image_checksum = struct.unpack_from("<IHHHHIIII", data, 0)
    if (magic, major, minor, file_hdr, chunk_hdr) != (0xED26FF3A, 1, 0, 28, 12):
        raise RuntimeError("unexpected sparse header")
    if (block_size, total_blocks, total_chunks, image_checksum) != (0xFFFFFFC1, 0, 1, 0):
        raise RuntimeError("unexpected v12 sparse lever/header")
    chunk_type, reserved, chunk_blocks, total_size = struct.unpack_from("<HHII", data, 0x1C)
    if (chunk_type, reserved, chunk_blocks, total_size) != (0xCAC2, 0, 1, 16):
        raise RuntimeError("unexpected v12 FILL chunk")
    if struct.unpack_from("<I", data, 0x28)[0] != 0x44FFF060:
        raise RuntimeError("unexpected v12 FILL word")
    return manifest, artifact, data


def execute_once(transport: base.Transport, data: bytes) -> dict[str, object]:
    """The only live command sequence; every step is recorded before proceeding."""
    protocol = base.FastbootProtocol(transport)
    result: dict[str, object] = {
        "identity": None,
        "download": None,
        "flash_command": "flash:unlock",
        "flash_command_sent": False,
        "get_status_count": 0,
        "flash_response": None,
        "product_command": "getvar:product",
        "product_command_sent": False,
        "product_observation": None,
    }
    result["identity"] = base.identity(protocol, transport)
    result["download"] = protocol.download(data)
    protocol.send_command("flash:unlock")
    result["flash_command_sent"] = True
    flash_started_ns = time.monotonic_ns()
    try:
        status, payload, infos = protocol.read_response(FLASH_WAIT_MS)
        result["flash_response"] = {"status": status, "payload": payload, "info": infos}
    except Exception as error:
        result["flash_response"] = error_record(error)
    result["flash_wait_elapsed_ms"] = round((time.monotonic_ns() - flash_started_ns) / 1_000_000, 3)

    # Confirmed v12-specific amendment: query even after a missing/timed-out
    # flash response because the payload returns to the command-loop entry.
    # A write/transport failure here prevents the one product command; no retry.
    try:
        protocol.send_command("getvar:product")
        result["product_command_sent"] = True
        status, payload, infos = protocol.read_response(PRODUCT_WAIT_MS)
        result["product_observation"] = {"status": status, "payload": payload, "info": infos}
    except Exception as error:
        result["product_observation"] = error_record(error)
    return result


def classify(result: dict[str, object]) -> str:
    observation = result.get("product_observation")
    if not isinstance(observation, dict) or observation.get("status") != "OKAY":
        return "NO_OBSERVATION"
    value = observation.get("payload")
    if value == "LIDAT":
        return "POSITIVE_V12_SAME_SESSION_PRODUCT_LIDAT"
    if value == "LIDAR":
        return "PRODUCT_UNCHANGED_LIDAR"
    return f"UNEXPECTED_PRODUCT:{value}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="perform the confirmed device operation")
    parser.add_argument("--confirm", default="")
    args = parser.parse_args()
    manifest, artifact, data = load_positive()
    carrier = base.validate_carrier_report(CARRIER_PATH, CARRIER_SHA256)
    card = {
        "case": "positive_lidat",
        "artifact": str(artifact),
        "bytes": len(data),
        "sha256": digest(data),
        "manifest_sha256": digest(MANIFEST_PATH.read_bytes()),
        "carrier_report": carrier,
        "exact_operation": [
            "read product, lk_build_desc, and unlock_status for exact-unit/state identity",
            f"download exactly {len(data)} bytes to stock fastboot RAM",
            "issue exactly one flash:unlock command",
            f"wait at most {FLASH_WAIT_MS} ms for that command's response",
            "issue exactly one getvar:product attempt even if the flash response is absent",
            f"wait at most {PRODUCT_WAIT_MS} ms for the product response, then close USB",
        ],
        "prohibited": [
            "GET_STATUS burst", "retry", "USB reopen", "reboot", "erase",
            "storage readback", "BROM operation", "matched-negative send",
            "any other follow-up command",
        ],
        "storage_scope": (
            "Operator acknowledged that flash:unlock may attempt a storage write to the temporary "
            "unlock mapping. The audited sparse parser has an eMMC-write loop after its RAM-fill "
            "loop. Actual write occurrence, destination, and extent are not established by host tests."
        ),
        "success_discriminator": "same-session getvar:product response OKAY with payload exactly LIDAT",
        "non_success": "timeout, disconnect, LIDAR, missing response, or any other result is not execution proof",
        "physical_execution_proved_before_run": False,
        "automatic_retry": False,
        "confirmation": CONFIRM,
    }
    if not args.run:
        print(json.dumps(card, indent=2))
        print("HOST_ONLY_PREFLIGHT_OK: no USB access")
        return 0
    if args.confirm != CONFIRM:
        raise RuntimeError("live run requires the exact amended positive confirmation string")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run = RUNS / f"{stamp}-product-oracle-v12-positive"
    run.mkdir(parents=True, exist_ok=False)
    (run / "operation.json").write_text(json.dumps(card, indent=2) + "\n")
    transport: base.Transport | None = None
    result: dict[str, object]
    try:
        transport = base.LibusbTransport(base.SERIAL)
        result = execute_once(transport, data)
    except Exception as error:
        result = {"fatal_error": error_record(error)}
    finally:
        if transport is not None:
            transport.close()
    classification = classify(result)
    result.update({
        "case": "positive_lidat",
        "classification": classification,
        "artifact": str(artifact),
        "artifact_sha256": digest(data),
        "runner_sha256": digest(Path(__file__).read_bytes()),
        "transport_sha256": digest((ROOT / "run_forced_tick_v2.py").read_bytes()),
        "started_utc": stamp,
        "finished_utc": datetime.now(timezone.utc).isoformat(),
        "physical_execution_proved": classification == "POSITIVE_V12_SAME_SESSION_PRODUCT_LIDAT",
        "storage_write_observed": False,
        "storage_write_scope": "not instrumented; possible attempted write explicitly authorized",
        "run_dir": str(run),
    })
    (run / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    print(f"V12_RUN_RECORD={run / 'result.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
