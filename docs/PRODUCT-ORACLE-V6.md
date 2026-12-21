# Product oracle v6: direct RAM response

> **Physical result — register C17 (2026-12-16):** the V6 matched-negative was
> sent on-device 2026-12-15: NO_OBSERVATION (132/256 GET_STATUS, first timeout
> 49,337.1 µs), reproducing the shared ~49 ms cutoff → correcting frame
> alignment alone is NOT sufficient
> (`device-runs/20261215T130251Z-product-oracle-v6-negative/result.json`).
> Design text below retained as history; authoritative state is
> `RESEARCH-REGISTER.md`.

## Purpose

V6 keeps the aligned V5 context frame and guarded scheduler repair, but removes
`getvar:product` as the only observable. Stage-2 still changes the retained stock
product byte at `0x41e2bdb4` (`LIDAR` -> `LIDAT` in the positive), then makes the
already-resumed stock parser error path return the same RAM string directly:

- positive stock fastboot response: `FAILLIDAT`;
- matched negative response: `FAILLIDAR`.

The variants differ at one byte only: the final `T`/`R` in the embedded string.
Stage-2 loads that same byte for the retained product mutation, so the direct
response and later `getvar:product` cannot disagree because of two separately
encoded case values.

## Why this is safer and more discriminating

Stage-2 performs no USB call. It repairs the live scheduler state, patches the
interrupted parser frame, and switches back through the stock context trampoline.
After IRQ and critical state unwind, stock code at `0x41e1e132` tail-branches to
`fastboot_fail` at `0x41e1cda8` with resumed `r0` pointing at the embedded oracle
string. Exact stock literals resolve to prefix `FAIL` and format `%s%s`, yielding
`FAILLIDAT` or `FAILLIDAR` through the normal fastboot transmitter.

An exact same-session `FAILLIDAT` is therefore a positive-only payload response and
is sufficient PC proof even if the optional subsequent `getvar:product` corroboration
fails. Disconnect, timeout, reset, watchdog recovery, delayed `LIDAR`, or a normal
parser error remain non-proof.

## Reboot cause corrected from v3/v4

V3 and V4 used forged frame `0x44fff061`. Stock `arm_context_switch` at
`0x41e18f10` restores it with:

```asm
ldmia r1, {r4-r11, ip, sp, lr}^
```

ARMv7-A requires a word-aligned `LDM` base. The old frame has remainder 1, so if
selected it raises an Alignment Data Abort. Stock enters the data-abort stub at
`0x41e1969c`, reaches the terminal helper at `0x41e1003c`, disables IRQs at
`0x41e191c4`, and loops. A later watchdog reset is consistent with the observed
v3/v4 disconnect and reboot. Physical selection of that frame was not observed,
so this is a statically sufficient fault, not an on-device exception trace.

V6 uses aligned frame `0x44fff060` and Thumb Stage-2 target `0x44fff08d`.

## Host evidence

`verify_product_oracle_v6.py` independently checks:

- exact stock LK hash and context-restore bytes;
- V3/V4 unaligned-frame fault and V6 alignment;
- exact stock `FAIL` prefix plus `%s%s` publication path;
- aligned first context switch and Stage-2 arrival;
- exact damaged scheduler topology before repair;
- restored queue, current TCB, CPSR, and IRQ depth;
- positive `LIDAT` and negative `LIDAR` as both retained product and resumed failure
  message;
- three later modeled timer IRQs without the V3 queue fault;
- generated artifacts against a clean rebuild and manifest pins.

The focused verifier ends with
`AD_HOC_PRODUCT_ORACLE_V6_DIRECT_RESPONSE_PASS`. Eight runner tests pass, including
proof classification from direct `FAILLIDAT` when the corroborating `getvar` fails.
Both live-run preflights pass without USB access.

This remains conditional host evidence. Physical USB IRQ timing, live scheduler
eligibility, and frame selection are unmeasured. No V6 device command is authorized
by this document.

## Pinned artifacts

- positive sparse: 356 bytes,
  `4e845a314c1d931a0423fd53ef2545f820096c5a679a4e9a5e9506afb7de4f3b`;
- negative sparse: 356 bytes,
  `34d9ab1f4d865aca786a51d873a26d732e7bede3b3575ec87d70dd502f534f55`;
- manifest: `generated/product-oracle-v6-manifest.json`.

The carrier remains exactly 34 sectors / 17,408 bytes and must never be padded.
The live runner retains the mandatory fresh exact-unit carrier-report gate. Negative
and positive sends remain separate one-shot authorization gates.