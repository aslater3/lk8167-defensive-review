#!/usr/bin/env python3
"""One-shot physical runner for the corrected LIDAR Stage 2.

Live mode sends exactly one pinned 660-byte sparse image through flash:unlock,
records USB transitions, and never retries, restores, changes mode, or issues a
follow-up device command.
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
SERIAL = "<serial>"
PRODUCT = "LIDAR"
LK_BUILD = "8680deb-20220401_081552"
ARTIFACT = ROOT / "generated/sparse-poc-lidar-corrected.bin"
ARTIFACT_SHA256 = "595946be35c7eb4085da45e648f57d3b9b397f8fdcec23b9bcbb6bfe3e46933d"
FILL_WORD = 0x44FFF061
MARKER_OFFSET = 0x00F00000
ACK = "I-UNDERSTAND-THIS-MAY-WEDGE-AND-REQUIRE-BROM"
RUNS = ROOT / "device-runs"
OBSERVE_S = 120.0


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def invoke(args: list[str], timeout: float = 15.0) -> tuple[int, str]:
    proc = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def usb_ids() -> list[str]:
    ids: list[str] = []
    for vendor in Path("/sys/bus/usb/devices").glob("*/idVendor"):
        try:
            product = vendor.with_name("idProduct").read_text().strip().lower()
            ids.append(f"{vendor.read_text().strip().lower()}:{product}")
        except OSError:
            continue
    return sorted(ids)


def getvar(name: str) -> str:
    rc, text = invoke(["fastboot", "-s", SERIAL, "getvar", name])
    if rc:
        raise RuntimeError(f"fastboot getvar {name} failed: {text.strip()}")
    return text


def validate_artifact() -> None:
    data = ARTIFACT.read_bytes()
    assert len(data) == 660
    assert digest(ARTIFACT) == ARTIFACT_SHA256
    assert data[:4] == bytes.fromhex("3aff26ed")
    assert int.from_bytes(data[0x28:0x2C], "little") == FILL_WORD
    assert data[0x60 + 0x34 :].startswith(b"LK-PWNED-EXEC-PROOF\n")
    print(
        f"artifact OK: {ARTIFACT_SHA256} ({len(data)} bytes), "
        f"FILL=0x{FILL_WORD:08x}, marker offset=0x{MARKER_OFFSET:08x}"
    )


def preflight() -> dict[str, object]:
    rc, devices = invoke(["fastboot", "devices"])
    if rc or not any(
        line.split() and line.split()[0] == SERIAL for line in devices.splitlines()
    ):
        raise RuntimeError(f"exact target {SERIAL} is not present in fastboot")
    product = getvar("product")
    lk = getvar("lk_build_desc")
    unlock = getvar("unlock_status")
    if PRODUCT not in product or LK_BUILD not in lk or "false" not in unlock.lower():
        raise RuntimeError(
            f"identity/state mismatch: product={product!r} lk={lk!r} unlock={unlock!r}"
        )
    ids = usb_ids()
    if "0bb4:0c01" not in ids:
        raise RuntimeError(f"expected fastboot USB 0bb4:0c01 absent: {ids}")
    return {
        "devices": devices,
        "product": product,
        "lk_build_desc": lk,
        "unlock_status": unlock,
        "usb_ids": ids,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--ack", default="")
    args = parser.parse_args()

    validate_artifact()
    if not args.run:
        print("host-only validation complete; no device command issued")
        return 0
    if args.ack != ACK:
        print(f"REFUSED: pass --ack {ACK}", file=sys.stderr)
        return 2

    identity = preflight()
    run = RUNS / f"{time.strftime('%Y%m%dT%H%M%SZ')}-stage2-corrected-probe"
    run.mkdir(parents=True, exist_ok=False)
    (run / "identity.json").write_text(json.dumps(identity, indent=2) + "\n")

    command = ["fastboot", "-s", SERIAL, "flash", "unlock", str(ARTIFACT)]
    started_wall = time.time()
    started = time.monotonic()
    proc = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    initial = usb_ids()
    transitions: list[dict[str, object]] = [{"t_s": 0.0, "usb_ids": initial}]
    previous = initial
    disconnected = False
    deadline = started + OBSERVE_S

    while time.monotonic() < deadline:
        current = usb_ids()
        if current != previous:
            transitions.append(
                {"t_s": round(time.monotonic() - started, 4), "usb_ids": current}
            )
            previous = current
        if "0bb4:0c01" not in current:
            disconnected = True
        if disconnected and "0bb4:0c01" in current:
            break
        if proc.poll() is not None and not disconnected and time.monotonic() - started >= 10:
            break
        time.sleep(0.05)

    if proc.poll() is None:
        proc.kill()
    stdout, stderr = proc.communicate()
    result = {
        "artifact": str(ARTIFACT),
        "sha256": ARTIFACT_SHA256,
        "fill": f"0x{FILL_WORD:08x}",
        "marker_user_offset": f"0x{MARKER_OFFSET:08x}",
        "started_unix": started_wall,
        "duration_s": round(time.monotonic() - started, 4),
        "command_returncode": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "fastboot_disconnected": disconnected,
        "fastboot_reappeared": disconnected and "0bb4:0c01" in previous,
        "usb_transitions": transitions,
        "automatic_follow_up": False,
    }
    (run / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    print(f"evidence: {run}")
    print("No retry, mode change, restore, or follow-up command was issued.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
