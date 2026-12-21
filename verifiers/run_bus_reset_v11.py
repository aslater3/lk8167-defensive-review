#!/usr/bin/env python3
"""v11 bus-reset runner: USB port reset during the 49 ms fill window.

Reuses the v10 positive image AS-IS (V10-IRQ-FRAME-HIJACK.md recommendation:
"Raising the odds would need a host-controllable, long-lived IRQ handler
(e.g. a bus-reset path)"). One download, one flash:unlock, ONE host-side
USBDEVFS_RESET issued immediately after the command, then wait for
re-enumeration and observe. No retry.

Reset mechanism: ioctl(devnode_fd, USBDEVFS_RESET=0x5514, 0) — the same call
usbreset(1) makes (verified via objdump: mov $0x5514,%esi before ioctl@plt).
The devnode fd is pre-opened during the download phase so the reset moment
costs one ioctl (~10 us), not a subprocess spawn.

Observation after re-enumeration:
  - time from ioctl to device responsive again
  - identity (product string, unlock status)
  - bounded GET_STATUS burst (does EP0 answer at all post-reset?)
"""
from __future__ import annotations

import argparse
import fcntl
import glob
import json
import os
import threading
import time
from pathlib import Path

import run_product_oracle_v10 as runner  # pulls v3 + base transitively

base = runner.v3.base

USBDEVFS_RESET = 0x5514  # _IO('U', 20)


def find_devnode(serial: str) -> str | None:
    """Locate /dev/bus/usb/BBB/DDD for a serial via sysfs."""
    for p in glob.glob("/sys/bus/usb/devices/*"):
        try:
            s = Path(p, "serial").read_text().strip()
        except OSError:
            continue
        if s == serial:
            try:
                busnum = int(Path(p, "busnum").read_text().strip())
                devnum = int(Path(p, "devnum").read_text().strip())
            except (OSError, ValueError):
                return None
            return f"/dev/bus/usb/{busnum:03d}/{devnum:03d}"
    return None


def try_reset(dev_fd: int | None) -> tuple[str, str | None]:
    """Issue USBDEVFS_RESET. Returns (outcome, devnode_used).
    On ENODEV with a stale fd, re-discover the devnode once and retry."""
    if dev_fd is None:
        return "no_fd", None
    try:
        fcntl.ioctl(dev_fd, USBDEVFS_RESET, 0)
        return "reset_issued", None
    except OSError as e:
        if e.errno != 19:  # ENODEV
            return f"ioctl_error:{e.errno}", None
    # stale fd: device re-enumerated. Re-discover and retry once.
    devnode = find_devnode(base.SERIAL)
    if devnode is None:
        return "enodev_and_gone", None
    try:
        fd2 = os.open(devnode, os.O_RDWR)
        try:
            fcntl.ioctl(fd2, USBDEVFS_RESET, 0)
            return "reset_issued_after_rediscovery", devnode
        finally:
            os.close(fd2)
    except OSError as e:
        return f"rediscovery_failed:{e.errno}", devnode


def execute_bus_reset(data: bytes, reset_delay_us: int, burst_count: int,
                      control_timeout_ms: int) -> dict:
    result: dict = {"burst": [], "steps": []}
    t_start = time.monotonic_ns()

    def step(name: str) -> None:
        result["steps"].append(
            {"step": name, "t_ms": round((time.monotonic_ns() - t_start) / 1e6, 1)})

    transport = base.LibusbTransport(base.SERIAL)
    protocol = base.FastbootProtocol(transport)
    step("transport_opened")

    result["identity"] = base.identity(protocol, transport)
    step("identity_done")

    # Pre-open the devnode fd while the device is stably claimed, so the
    # reset moment costs one ioctl (~10 us), not a subprocess spawn.
    devnode = find_devnode(base.SERIAL)
    result["devnode"] = devnode
    dev_fd = os.open(devnode, os.O_RDWR) if devnode else None
    result["devnode_fd"] = dev_fd is not None
    step("devnode_prepared")

    result["download"] = protocol.download(data)
    step("download_done")

    # Health pre-check: prove the device answers right before the critical
    # moment, so a dying device doesn't silently waste the run.
    result["pre_reset_product"] = protocol.getvar("product")
    step("health_check_done")

    # --- the critical moment -------------------------------------------
    protocol.send_command("flash:unlock")
    result["flash_command_sent_ns"] = time.monotonic_ns()
    step("flash_command_sent")

    # Background thread issues the reset ioctl: it can block ~60 s in the
    # kernel when the device wedges mid-fill, so keep it off the main thread.
    reset_state = {"outcome": None, "issued_ns": None, "resolved_ns": None,
                   "node": None, "delay": reset_delay_us}

    def reset_thread_fn():
        if reset_delay_us:
            time.sleep(reset_delay_us / 1_000_000)
        reset_state["issued_ns"] = time.monotonic_ns()
        outcome, used_node = try_reset(dev_fd)
        reset_state["outcome"] = outcome
        reset_state["node"] = used_node
        reset_state["resolved_ns"] = time.monotonic_ns()

    rt = threading.Thread(target=reset_thread_fn, daemon=True)
    rt.start()

    # Concurrent EP0 observation on the ORIGINAL handle: record the alive->
    # dead transition (wedge moment) and any later recovery. During the port
    # reset hold EP0 is dead regardless, so this mainly timestamps the wedge.
    ep0_timeline = []
    last_state = None
    poll_deadline = time.monotonic() + 70.0
    while time.monotonic() < poll_deadline:
        t = time.monotonic()
        try:
            transport.get_status(5)
            state = "alive"
        except Exception:
            state = "dead"
        if state != last_state:
            ep0_timeline.append({"t_ms": round((t - t_start) / 1e6, 1),
                                 "state": state})
            last_state = state
        # stop once the reset resolved and we've seen >=20 s of settled state
        if (reset_state["resolved_ns"] is not None
                and (reset_state["resolved_ns"] / 1e9 - t_start / 1e9) > 0
                and time.monotonic_ns() - reset_state["resolved_ns"] > 20e9):
            break
        time.sleep(0.005)
    result["ep0_timeline"] = ep0_timeline

    rt.join(timeout=10)
    result["reset_outcome"] = reset_state["outcome"]
    result["reset_rediscovered_node"] = reset_state["node"]
    result["reset_issued_ns"] = reset_state["issued_ns"]
    result["reset_resolved_ns"] = reset_state["resolved_ns"]
    if reset_state["issued_ns"] and reset_state["resolved_ns"]:
        result["reset_blocking_s"] = round(
            (reset_state["resolved_ns"] - reset_state["issued_ns"]) / 1e9, 3)
    step("reset_resolved")
    if dev_fd is not None:
        os.close(dev_fd)

    # --- wait for re-enumeration ---------------------------------------
    t0 = time.monotonic()
    transport.close()
    new_transport = None
    reenumerate_s = None
    poll_errors: list[str] = []
    while time.monotonic() - t0 < 30.0:
        time.sleep(0.05)
        try:
            cand = base.LibusbTransport(base.SERIAL)
            # prove it actually answers before claiming success
            proto = base.FastbootProtocol(cand)
            product = proto.getvar("product")
            new_transport, reenumerate_s = cand, time.monotonic() - t0
            result["post_reset_product"] = product
            break
        except Exception as e:
            poll_errors.append(repr(e))
            if len(poll_errors) > 400:
                break
    result["reenumerate_s"] = round(reenumerate_s, 3) if reenumerate_s else None
    result["reenumerated"] = new_transport is not None
    if not reenumerate_s:
        result["poll_error_sample"] = poll_errors[-3:]

    if new_transport is None:
        result["post_reset_identity"] = None
        return result

    # --- observe --------------------------------------------------------
    try:
        result["post_reset_identity"] = base.identity(
            base.FastbootProtocol(new_transport), new_transport)
    except Exception as e:
        result["post_reset_identity"] = {"error": repr(e)}

    # bounded GET_STATUS burst post-reset
    burst = []
    proto = base.FastbootProtocol(new_transport)
    for i in range(burst_count):
        started = time.monotonic_ns()
        try:
            resp = new_transport.get_status(control_timeout_ms)
            burst.append({"index": i, "result": "completed",
                          "response_hex": resp.hex(),
                          "duration_us": round((time.monotonic_ns() - started) / 1000, 1)})
        except Exception as e:
            burst.append({"index": i, "result": "error", "detail": repr(e),
                          "duration_us": round((time.monotonic_ns() - started) / 1000, 1)})
            break
    result["burst"] = burst
    new_transport.close()
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reset-delay-us", type=int, default=0,
                    help="delay between flash:unlock and the port reset ioctl")
    ap.add_argument("--burst-count", type=int, default=16)
    ap.add_argument("--control-timeout-ms", type=int, default=2000)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    manifest, artifact, data = runner.validate_artifact("positive")
    carrier = runner.validate_carrier_report(
        Path("./recovery-runs/"
             "forced-tick-v2-read-20261215T134456Z-baseline/report.json"),
        "d68c2b66b945c1898ef37120121009cb12f07526fe35aa815411b6bf71167377",
        0.0,
    )
    print(f"artifact pinned: {artifact.name} sha256={runner.digest(data)}")
    print(f"carrier: {carrier['freshness_mode']}")

    if args.dry_run:
        print("dry run: device pre-check only")
        transport = base.LibusbTransport(base.SERIAL)
        print("identity:", json.dumps(base.identity(base.FastbootProtocol(transport), transport))[:200])
        print("devnode:", find_devnode(base.SERIAL))
        transport.close()
        return 0

    result = execute_bus_reset(data, args.reset_delay_us,
                               args.burst_count, args.control_timeout_ms)
    result["artifact"] = str(artifact)
    result["artifact_sha256"] = runner.digest(data)
    result["carrier_report"] = carrier
    result["experiment"] = "v11-bus-reset-during-fill"
    result["started_unix"] = time.time()

    runs = Path("./device-runs")
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = runs / f"{ts}-bus-reset-v11"
    out.mkdir(parents=True, exist_ok=True)
    (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    print(f"EVIDENCE={out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
