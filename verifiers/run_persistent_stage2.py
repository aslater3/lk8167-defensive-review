#!/usr/bin/env python3
"""One-shot exact-unit runner for the bounded persistent Stage-2 sequence.

Each invocation performs at most one fastboot flash command. It never retries,
reboots, restores, reads a marker, or issues a follow-up device command.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RUNS = ROOT / "device-runs"
SERIAL = "<serial>"
PRODUCT = "LIDAR"
LK_BUILD = "8680deb-20220401_081552"
FASTBOOT_USB = "0bb4:0c01"
CARRIER_EVIDENCE = (
    ROOT / "recovery-runs/stage2-marker-read-20261215T071542Z-baseline/report.json"
)
CARRIER_EVIDENCE_SHA256 = "06b593d08b61b0f40782ca7ff712a4a55bae23603e182e893ea273e706dc688c"
CARRIER_GPT_SHA256 = "290c2e6c9df75d2b3ebcc48c3961c811d18fbd860ce2d425de1410e8c5ccbb16"
KAERU_SHA256 = "8e8779afc4fed86047de45dcea5559556f68e9e343be5e2e367deb584bae733f"
TARGET_MEID_SHA256 = "de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d"
STAGES = {
    "carrier": {
        "artifact": ROOT / "generated/stage1-unlock-second-mib-gpt-34sectors.bin",
        "size": 17408,
        "sha256": "290c2e6c9df75d2b3ebcc48c3961c811d18fbd860ce2d425de1410e8c5ccbb16",
        "ack": "WRITE-17408-BYTE-SECOND-MIB-UNLOCK-GPT-NO-REBOOT",
        "timeout": 45.0,
    },
    "negative": {
        "artifact": ROOT / "generated/sparse-stage2-persistent-negative.bin",
        "size": 708,
        "sha256": "4e10e2f740e5cf0ae9685b6ac93fee9481c95f90a3e4e5e4f6d6d721e826c5dc",
        "ack": "SEND-708-BYTE-MATCHED-NEGATIVE-NO-RETRY",
        "timeout": 120.0,
    },
    "positive": {
        "artifact": ROOT / "generated/sparse-stage2-persistent-positive.bin",
        "size": 708,
        "sha256": "e445f0eb8db4eb4d0a03fe0244e70b10789313cf85dfeb5322bbc674d0122fd9",
        "ack": "SEND-708-BYTE-PERSISTENT-POSITIVE-NO-RETRY",
        "timeout": 120.0,
    },
    "shrunkfill": {
        "artifact": ROOT / "generated/sparse-stage2-persistent-positive-shrunkfill.bin",
        "size": 708,
        "sha256": "def4d450d785e1401aa038be55aa33748d81f53dd2e73f30f176cc5efd92f4aa",
        "ack": "SEND-708-BYTE-SHRUNKFILL-POSITIVE-NO-RETRY",
        "timeout": 120.0,
    },
    "2miblever": {
        "artifact": ROOT / "generated/sparse-stage2-persistent-positive-2miblever.bin",
        "size": 708,
        "sha256": "b25d35600f4a6e37334d2df4083bd93233ed1ddf8d4889ed57869c53643739bf",
        "ack": "SEND-708-BYTE-2MIBLEVER-POSITIVE-NO-RETRY",
        "timeout": 120.0,
    },
}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def invoke(command: list[str], timeout: float = 15.0) -> tuple[int, str]:
    process = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    return process.returncode, (process.stdout or "") + (process.stderr or "")


def usb_ids() -> list[str]:
    ids = []
    for vendor in Path("/sys/bus/usb/devices").glob("*/idVendor"):
        try:
            product = vendor.with_name("idProduct").read_text().strip().lower()
            ids.append(f"{vendor.read_text().strip().lower()}:{product}")
        except OSError:
            continue
    return sorted(ids)


def getvar(name: str, required: bool = True) -> str:
    rc, output = invoke(["fastboot", "-s", SERIAL, "getvar", name])
    if rc and required:
        raise RuntimeError(f"fastboot getvar {name} failed: {output.strip()}")
    return output


def verified_hidden_unlock_mapping(partition_size: str) -> bool:
    if "invisible on locked device" not in partition_size.lower():
        return False
    if not CARRIER_EVIDENCE.is_file() or digest(CARRIER_EVIDENCE) != CARRIER_EVIDENCE_SHA256:
        return False
    report = json.loads(CARRIER_EVIDENCE.read_text())
    return (
        report.get("primary_sha256") == CARRIER_GPT_SHA256
        and report.get("protected_kaeru_sha256") == KAERU_SHA256
        and report.get("identity", {}).get("meid_sha256") == TARGET_MEID_SHA256
        and report.get("checks", {}).get("marker_exact") is False
        and report.get("writes_performed") == 0
        and report.get("reboot_performed") is False
    )


def validate(stage_name: str) -> dict:
    stage = STAGES[stage_name]
    artifact = stage["artifact"]
    assert isinstance(artifact, Path)
    data = artifact.read_bytes()
    if len(data) != stage["size"] or digest(artifact) != stage["sha256"]:
        raise RuntimeError(f"artifact pin mismatch: {artifact}")
    if stage_name == "carrier":
        if len(data) != 34 * 512 or data[512:520] != b"EFI PART":
            raise RuntimeError("carrier is not an exact 34-sector primary GPT")
    else:
        if data[:4] != bytes.fromhex("3aff26ed"):
            raise RuntimeError("test artifact is not sparse")
        if int.from_bytes(data[0x28:0x2C], "little") != 0x44FFF061:
            raise RuntimeError("test artifact FILL word mismatch")

    rc, devices = invoke(["fastboot", "devices"])
    if rc or not any(line.split() and line.split()[0] == SERIAL for line in devices.splitlines()):
        raise RuntimeError(f"exact target {SERIAL} is not present in fastboot")
    product = getvar("product")
    lk = getvar("lk_build_desc")
    unlock = getvar("unlock_status")
    if PRODUCT not in product or LK_BUILD not in lk or "false" not in unlock.lower():
        raise RuntimeError(f"identity/state mismatch: {product!r} {lk!r} {unlock!r}")
    if FASTBOOT_USB not in usb_ids():
        raise RuntimeError("expected fastboot USB endpoint is absent")
    partition_size = getvar("partition-size:unlock", required=False)
    mapping_verified = "0x100000" in partition_size.lower()
    if stage_name != "carrier" and not mapping_verified:
        mapping_verified = verified_hidden_unlock_mapping(partition_size)
    if stage_name != "carrier" and not mapping_verified:
        raise RuntimeError(
            "temporary unlock mapping is neither visible as 1 MiB nor backed by "
            f"the pinned exact-unit BROM readback: {partition_size!r}"
        )
    return {
        "devices": devices,
        "product": product,
        "lk_build_desc": lk,
        "unlock_status": unlock,
        "partition_size_unlock": partition_size,
        "unlock_mapping_verified": mapping_verified,
        "carrier_evidence": str(CARRIER_EVIDENCE) if mapping_verified else None,
        "carrier_evidence_sha256": CARRIER_EVIDENCE_SHA256 if mapping_verified else None,
        "usb_ids": usb_ids(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=tuple(STAGES))
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--ack", default="")
    args = parser.parse_args()
    stage = STAGES[args.stage]
    artifact = stage["artifact"]
    assert isinstance(artifact, Path)
    if not args.run:
        if len(artifact.read_bytes()) != stage["size"] or digest(artifact) != stage["sha256"]:
            raise RuntimeError("offline artifact pin mismatch")
        print(json.dumps({
            "stage": args.stage,
            "artifact": str(artifact),
            "bytes": stage["size"],
            "sha256": stage["sha256"],
            "command": ["fastboot", "-s", SERIAL, "flash", "unlock", str(artifact)],
            "one_shot": True,
            "automatic_follow_up": False,
            "required_ack": stage["ack"],
        }, indent=2))
        print("HOST_ONLY_PREFLIGHT_OK: no USB access")
        return 0
    if args.ack != stage["ack"]:
        print(f"REFUSED: pass --ack {stage['ack']}", file=sys.stderr)
        return 2

    identity = validate(args.stage)
    run = RUNS / f"{time.strftime('%Y%m%dT%H%M%SZ')}-persistent-stage2-{args.stage}"
    run.mkdir(parents=True, exist_ok=False)
    (run / "identity.json").write_text(json.dumps(identity, indent=2) + "\n")
    command = ["fastboot", "-s", SERIAL, "flash", "unlock", str(artifact)]
    started_wall = time.time()
    started = time.monotonic()
    process = subprocess.Popen(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    transitions = [{"t_s": 0.0, "usb_ids": usb_ids()}]
    previous = transitions[0]["usb_ids"]
    disconnected = False
    deadline = started + float(stage["timeout"])
    while time.monotonic() < deadline:
        current = usb_ids()
        if current != previous:
            transitions.append({"t_s": round(time.monotonic() - started, 4), "usb_ids": current})
            previous = current
        if FASTBOOT_USB not in current:
            disconnected = True
        if disconnected and FASTBOOT_USB in current:
            break
        if process.poll() is not None and time.monotonic() - started >= 10:
            break
        time.sleep(0.05)
    timed_out = process.poll() is None
    if timed_out:
        process.kill()
    stdout, stderr = process.communicate()
    result = {
        "stage": args.stage,
        "artifact": str(artifact),
        "bytes": stage["size"],
        "sha256": stage["sha256"],
        "started_unix": started_wall,
        "duration_s": round(time.monotonic() - started, 4),
        "timed_out": timed_out,
        "command_returncode": process.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "fastboot_disconnected": disconnected,
        "fastboot_reappeared": disconnected and FASTBOOT_USB in previous,
        "usb_transitions": transitions,
        "automatic_follow_up": False,
    }
    (run / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    print(f"ONE_SHOT_COMPLETE_NO_FOLLOW_UP evidence={run}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
