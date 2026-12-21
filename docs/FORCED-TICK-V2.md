# USB-IRQ forced-tick v2

> **Superseded by register C14 (2026-12-16):** v2 commands WERE sent — matched
> physical test completed 2026-12-15
> (`recovery-runs/forced-tick-v2-read-20261215T092821Z-positive/`):
> baseline/negative/positive marker sectors byte-identical → NEGATIVE. Also,
> the "real USB ISR returns truthy" gate below is not how stock behaves: the
> IRQ dispatcher discards the ISR return and forces r0=1. Retained as design
> history; authoritative state is `RESEARCH-REGISTER.md`.

## Status

Implemented and host-verified. No v2 command has been sent to hardware.

This package tests one narrow hypothesis: a standard EP0 `GET_STATUS` setup
transaction delivered while stock LK is in the sparse FILL loop may raise USB IRQ
`0x68`; if the real USB ISR returns truthy, stock IRQ exit reaches the normal tick,
scheduler, context switch, and the painted Stage-2 frame.

Two gates remain explicitly unproved on hardware:

- an EP0 transaction produces the required IRQ/ISR return while FILL is active;
- the painted `mt_boot` thread is live, runnable, queued, and selected.

USB loss, a timeout, reset, watchdog recovery, or an ordinary fastboot response is
not execution proof. Only the unique positive marker, absent after the matched
negative, is proof.

## Files

- `stage2_forced_tick_v2.S` — new matched v2 positive/negative Stage-2 source.
- `build_forced_tick_v2.py` — deterministic builder; rejects both failed v1 sparse hashes.
- `verify_forced_tick_v2.py` — exact-path Unicorn verifier. It models only the
  unsupported USB ISR body as `bx lr`; dispatcher, IRQ exit, tick, scheduler,
  context switch, and Stage-2 are stock/generated instructions.
- `run_forced_tick_v2.py` — dependency-free libusb-1.0 fastboot sender and fixed
  EP0 burst runner. One download, one `flash:unlock`, no retries or follow-ups.
- `probe_idle_fastboot_ep0.py` — separately gated idle-fastboot EP0 behavior probe.
- `brom_read_forced_tick_v2.py` — separately gated exact-unit BROM/DA double-read
  oracle for carrier GPT, protected Kaeru, and marker sector; no persistent write,
  reboot, or failed-read retry.
- `test_forced_tick_v2.py` — mock-transport protocol, one-shot, pin, and report tests.

## Pinned v2 artifacts

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| positive Stage-2 | 612 | `adeb7460a9898a9c1e08561c54676976dd15eab6dd4c1f0ef974259af43efa03` |
| negative Stage-2 | 612 | `6be95c1a75c35d1584dd3fe26b538c22fe5f55d4f6322c373a2e0a1b2d829f74` |
| positive sparse | 708 | `f13f4fac8f99e3d903f834f6f54ead28e4d1bf76d84a8db66112913a3f91072d` |
| negative sparse | 708 | `97efa76f25e754b902a41b278378b4eb1ecb202f7498caf9371d69bc76ff9569` |
| expected v2 marker sector | 512 | `f10ec5ab12ee6e07efa51179842582e04317854ff06b578d771448ade5326754` |

The sparse positive and negative differ only in the two bytes corresponding to
the Stage-2 write-wrapper call. The carrier remains exactly 17,408 bytes with
SHA-256 `290c2e6c9df75d2b3ebcc48c3961c811d18fbd860ce2d425de1410e8c5ccbb16`.
It must never be padded.

## Reproduce host verification

```sh
python3 build_forced_tick_v2.py
uv run --with unicorn --with capstone python verify_forced_tick_v2.py
python3 -m unittest -v test_forced_tick_v2.py
python3 probe_idle_fastboot_ep0.py
python3 run_forced_tick_v2.py negative
python3 run_forced_tick_v2.py positive
workspaces/scratch/echo-plus-2-root/local/tools/mtkclient/.venv/bin/python3 \
  brom_read_forced_tick_v2.py --expect baseline
```

The last four commands are host-only preflights unless `--run` and the exact
operation acknowledgement are supplied. Preflight mode does not open USB.

## Physical gates

Every numbered item is a separate authorization. No wording about a later item
authorizes an earlier or subsequent item.

1. Idle stock-fastboot EP0 probe: 8 `GET_STATUS` requests, 20 ms timeout each,
   1 ms fixed gap, then one same-session `getvar:product`. No download or write.
2. Activate the exact 17,408-byte carrier GPT. No reboot.
3. BROM/DA baseline audit using `brom_read_forced_tick_v2.py --expect baseline`.
   It must show the exact carrier, intact Kaeru, and exact baseline marker sector.
4. Return to fastboot through a separately authorized/manual transition.
5. Send the new matched negative once with one fixed 64-event burst: zero start
   delay, 2 ms per-event timeout, zero gap. No retry or follow-up.
6. BROM/DA negative readback. Marker must remain exact baseline.
7. Return to fastboot through a separately authorized/manual transition.
8. Send the new positive once with the identical burst. No retry or follow-up.
9. BROM/DA positive readback. Only the exact v2 marker sector is success.
10. Restore stock through the existing exact-unit recovery workflow, separately
    authorized, with primary GPT last and no automatic reboot.

The failed v1 positive and negative hashes are hard-denied by the v2 builder and
runner and must not be retried.
