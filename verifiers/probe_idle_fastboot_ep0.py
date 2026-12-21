#!/usr/bin/env python3
"""Bounded idle-stock-fastboot probe for EP0 GET_STATUS behavior.

This probe sends no download, flash, reboot, or persistent write.  It still may
stall/reset USB controller state, so live use is separately acknowledgement-
gated and never retries or reopens the device.
"""
from __future__ import annotations

import argparse
import json
import time

import run_forced_tick_v2 as forced

ACK = "PROBE-IDLE-STOCK-FASTBOOT-EP0-GET-STATUS-NO-RETRY"


def execute_probe(
    transport: forced.Transport,
    count: int,
    timeout_ms: int,
    gap_us: int,
) -> dict[str, object]:
    protocol = forced.FastbootProtocol(transport)
    result: dict[str, object] = {
        "identity_before": forced.identity(protocol, transport),
        "events": [],
        "responsive_after": False,
    }
    events: list[dict[str, object]] = []
    started_ns = time.monotonic_ns()
    for index in range(count):
        event_started = time.monotonic_ns()
        event: dict[str, object] = {
            "index": index,
            "start_us": round((event_started - started_ns) / 1000, 1),
        }
        try:
            response = transport.get_status(timeout_ms)
            event.update({
                "result": "completed",
                "response_hex": response.hex(),
                "duration_us": round((time.monotonic_ns() - event_started) / 1000, 1),
            })
        except forced.TransportError as error:
            event.update({
                "result": "transport_error",
                "code": error.code,
                "detail": error.detail,
                "duration_us": round((time.monotonic_ns() - event_started) / 1000, 1),
            })
            events.append(event)
            break
        except Exception as error:
            event.update({
                "result": "error",
                "detail": repr(error),
                "duration_us": round((time.monotonic_ns() - event_started) / 1000, 1),
            })
            events.append(event)
            break
        else:
            events.append(event)
        if gap_us:
            time.sleep(gap_us / 1_000_000)
    result["events"] = events
    try:
        product = protocol.getvar("product")
        result["product_after"] = product
        result["responsive_after"] = product == forced.PRODUCT
    except Exception as error:
        result["after_error"] = repr(error)
    return result


def operation_card(count: int, timeout_ms: int, gap_us: int) -> dict[str, object]:
    return {
        "exact_unit": forced.SERIAL,
        "exact_operation": [
            "open exactly one existing 0bb4:0c01 fastboot endpoint and pin its USB serial",
            "read product, LK build, and lock state through fastboot getvar",
            (
                f"while fastboot is idle, issue up to {count} standard device GET_STATUS "
                f"transfers, each timeout {timeout_ms} ms, fixed gap {gap_us} us"
            ),
            "issue one getvar:product afterward to test protocol responsiveness",
            "close USB; no reopen, retry, download, flash, reboot, or recovery action",
        ],
        "expected_effect": "measure whether stock fastboot services EP0 GET_STATUS without losing command readiness",
        "success_discriminator": (
            "all requested GET_STATUS transfers return two bytes and the same exact unit answers "
            "getvar:product afterward; this does not prove IRQ 0x68 or a scheduler tick"
        ),
        "possible_wedge_behavior": "EP0 may stall, reset, disconnect, or leave stock fastboot unresponsive",
        "brom_recovery_consequence": (
            "no persistent write is requested, but loss of fastboot may require a manual power cycle "
            "or BROM entry; this probe performs neither"
        ),
        "one_shot": True,
        "automatic_retry": False,
        "required_ack": ACK,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=8)
    parser.add_argument("--timeout-ms", type=int, default=20)
    parser.add_argument("--gap-us", type=int, default=1000)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--ack", default="")
    args = parser.parse_args()
    forced.validate_burst(args.count, args.timeout_ms, args.gap_us, 0)
    card = operation_card(args.count, args.timeout_ms, args.gap_us)
    if not args.run:
        print(json.dumps(card, indent=2))
        print("HOST_ONLY_PREFLIGHT_OK: no USB access")
        return 0
    if args.ack != ACK:
        raise RuntimeError(f"refused: pass --ack {ACK}")

    run = forced.RUNS / f"{time.strftime('%Y%m%dT%H%M%SZ')}-idle-fastboot-ep0-probe"
    run.mkdir(parents=True, exist_ok=False)
    (run / "operation.json").write_text(json.dumps(card, indent=2) + "\n")
    transport: forced.Transport | None = None
    started = time.time()
    result: dict[str, object]
    try:
        transport = forced.LibusbTransport(forced.SERIAL)
        result = execute_probe(transport, args.count, args.timeout_ms, args.gap_us)
    except Exception as error:
        result = {"error": repr(error)}
    finally:
        if transport is not None:
            transport.close()
    result.update({
        "started_unix": started,
        "duration_s": round(time.time() - started, 6),
        "automatic_retry": False,
        "automatic_follow_up": False,
    })
    (run / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    print(f"IDLE_EP0_PROBE_COMPLETE_NO_FOLLOW_UP evidence={run}")
    return 1 if "error" in result or not result.get("responsive_after", False) else 0


if __name__ == "__main__":
    raise SystemExit(main())
