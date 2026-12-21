#!/usr/bin/env python3
"""v10 fast-cadence driver: repeated one-shot IRQ-frame hijack probes.

Each attempt is a fresh invocation of run_product_oracle_v10.py (its own run
directory, own acknowledgement, no automatic retry inside a run).  Between
attempts the driver only waits for the exact fastboot unit to re-enumerate;
it never touches the device itself.
"""
from __future__ import annotations

import glob
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RUNS = ROOT / "device-runs"
LEDGER = RUNS / "v10-hijack-cadence-ledger.jsonl"
CARRIER = "recovery-runs/forced-tick-v2-read-20261215T134456Z-baseline/report.json"
CARRIER_SHA = "d68c2b66b945c1898ef37120121009cb12f07526fe35aa815411b6bf71167377"
CMD = [
    sys.executable, "run_product_oracle_v10.py", "positive", "--run",
    "--ack", "SEND-PRODUCT-ORACLE-V10-HIJACK-POSITIVE-NO-RETRY",
    "--carrier-report", CARRIER,
    "--carrier-report-sha256", CARRIER_SHA,
]


def newest_run(after: float) -> Path | None:
    best = None
    best_m = 0.0
    for path in RUNS.glob("*product-oracle-v10-hijack-positive"):
        m = path.stat().st_mtime
        if m >= after and m > best_m:
            best, best_m = path, m
    return best


def main() -> int:
    attempts = int(sys.argv[1]) if len(sys.argv) > 1 else 12
    done = 0
    polls = 0
    while done < attempts:
        t0 = time.time()
        proc = subprocess.run(CMD, cwd=str(ROOT), capture_output=True, text=True, timeout=120)
        run_dir = newest_run(t0 - 1.0)
        rec: dict[str, object] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        if run_dir is None:
            rec.update({"kind": "no_run_dir", "rc": proc.returncode, "tail": proc.stderr[-400:]})
        else:
            result_path = run_dir / "result.json"
            if not result_path.exists():
                rec.update({"kind": "no_result", "dir": run_dir.name, "rc": proc.returncode})
            else:
                result = json.loads(result_path.read_text())
                error = result.get("error")
                download = result.get("download")
                if not isinstance(download, dict):
                    # The unit is still wedged or re-enumerating: no protocol
                    # exchange reached the download step, so this is not a trial.
                    rec.update({"kind": "not_ready", "dir": run_dir.name,
                                "why": (error or "no_download")[:120]})
                elif error:
                    rec.update({"kind": "error", "dir": run_dir.name, "error": error,
                                "classification": result.get("classification")})
                    done += 1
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
                        "run_sha256": result.get("sha256"),
                    })
                    done += 1
                    print(json.dumps(rec), flush=True)
        if rec.get("kind") == "not_ready":
            polls += 1
            time.sleep(4)
        else:
            if rec.get("kind") != "run":
                print(json.dumps(rec), flush=True)
            time.sleep(0.5)
        with LEDGER.open("a") as handle:
            handle.write(json.dumps(rec) + "\n")
        if rec.get("kind") == "run" and rec.get("classification") != "NO_OBSERVATION":
            print("INTERESTING_CLASSIFICATION_STOP", flush=True)
            break
    print(f"CADENCE_DONE attempts={done} not_ready_polls={polls}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
