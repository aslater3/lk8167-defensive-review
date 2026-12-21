#!/usr/bin/env python3
"""v10 phase-sweep driver: shift the GET_STATUS burst start by D microseconds.

Every v10 trial so far used start_delay_us = 0, i.e. a fixed phase between the
GET_STATUS burst and the paint sweep instant t*.  If the phase is stable the
same miss repeats forever, so this driver steps D across one burst period and
beyond, waiting for fastboot re-enumeration between one-shot trials.

Each trial is a fresh run_product_oracle_v10.py invocation (own run directory,
own acknowledgement, no in-run retry); the driver never touches USB itself.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RUNS = ROOT / "device-runs"
LEDGER = RUNS / "v10-hijack-phase-ledger.jsonl"
CARRIER = "recovery-runs/forced-tick-v2-read-20261215T134456Z-baseline/report.json"
CARRIER_SHA = "d68c2b66b945c1898ef37120121009cb12f07526fe35aa815411b6bf71167377"

BASE = [
    sys.executable, "run_product_oracle_v10.py", "positive", "--run",
    "--ack", "SEND-PRODUCT-ORACLE-V10-HIJACK-POSITIVE-NO-RETRY",
    "--carrier-report", CARRIER,
    "--carrier-report-sha256", CARRIER_SHA,
]


def newest_run(after: float) -> Path | None:
    best = None
    best_m = 0.0
    for path in RUNS.glob("*product-oracle-v10-hijack-positive"):
        try:
            m = path.stat().st_mtime
        except FileNotFoundError:
            continue
        if m >= after and m > best_m:
            best, best_m = path, m
    return best


def main() -> int:
    delays = [int(x) for x in sys.argv[1:]] or list(range(0, 301, 25))
    done = 0
    polls = 0
    for delay in delays:
        while True:
            t0 = time.time()
            proc = subprocess.run(BASE + ["--start-delay-us", str(delay)],
                                  cwd=str(ROOT), capture_output=True, text=True, timeout=150)
            run_dir = newest_run(t0 - 1.0)
            rec: dict[str, object] = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "delay_us": delay,
            }
            if run_dir is None:
                rec.update({"kind": "no_run_dir", "rc": proc.returncode})
            else:
                result_path = run_dir / "result.json"
                if not result_path.exists():
                    rec.update({"kind": "no_result", "dir": run_dir.name})
                else:
                    result = json.loads(result_path.read_text())
                    error = result.get("error")
                    if not isinstance(result.get("download"), dict):
                        rec.update({"kind": "not_ready", "dir": run_dir.name,
                                    "why": (error or "no_download")[:120]})
                    else:
                        burst = result.get("burst") or []
                        last = burst[-1] if burst else {}
                        rec.update({
                            "kind": "run",
                            "dir": run_dir.name,
                            "classification": result.get("classification"),
                            "stop_reason": result.get("burst_stop_reason"),
                            "burst_len": len(burst),
                            "last_event": last,
                            "duration_s": result.get("duration_s"),
                        })
            with LEDGER.open("a") as handle:
                handle.write(json.dumps(rec) + "\n")
            if rec.get("kind") == "not_ready":
                polls += 1
                time.sleep(4)
                continue
            if rec.get("kind") == "run":
                print(json.dumps(rec), flush=True)
                done += 1
                if rec.get("classification") != "NO_OBSERVATION":
                    print("INTERESTING_CLASSIFICATION_STOP", flush=True)
                    print(f"PHASE_SWEEP_DONE trials={done} not_ready_polls={polls}", flush=True)
                    return 0
            else:
                print(json.dumps(rec), flush=True)
                done += 1
            time.sleep(0.5)
            break
    print(f"PHASE_SWEEP_DONE trials={done} not_ready_polls={polls}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
