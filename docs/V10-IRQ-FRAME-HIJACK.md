# V10 — IRQ-return saved-frame hijack (paint crosses a live exception frame)

Status: CLOSED (verified negative). The historical 26 live trials all produced
NO_OBSERVATION, but the decisive result is static: the CPU FILL loop cannot advance
while its IRQ handler is active, so a transient IRQ frame cannot be painted while live.

## Why this version exists

The static lifetime/allocator model supports closing this specific
seeded-`mt_boot` route: mt_boot returns and its resources are cleaned before
steady fastboot in that model. The later RCP-35 host A/B confirms that the v12
PASS depends on re-seeding that dead queue entry. These are static/host-model
results, not a physical runtime trace or retrospective proof of what the V9
canary executed. C4 remains closed for the documented painted-`mt_boot`
mechanism, not as a claim that USB silence proved physical non-selection.
The v10 question is different: the paint band also contains the **SVC-mode stack
of the running fastboot thread**, and every IRQ the host triggers (the GET_STATUS
burst) saves a register frame *on that stack*.

## The exception frame (stock, from the vector table)

Vector table at 0x41e00000 (ARM, 8 entries):

```
0x41e00000  b reset          -> 0x41e00024
0x41e00004  b undef          -> 0x41e19298
0x41e00008  b swi            -> 0x41e192b4
0x41e0000c  b prefetch_abort -> 0x41e192d0
0x41e00010  b data_abort     -> 0x41e192ec
0x41e00014  b reserved       -> 0x41e19308
0x41e00018  b irq            -> 0x41e1930c
0x41e0001c  b fiq            -> 0x41e1936c
```

IRQ entry/exit, 0x41e1930c..0x41e1936c (ARM state):

```
0x41e1930c  stm  sp, {r4, r5, r6}        ; IRQ-mode stash (sp_irq)
0x41e19310  mov  r4, sp
0x41e19314  sub  r5, lr, #4             ; interrupted PC
0x41e19318  mrs  r6, spsr
0x41e1931c  msr  cpsr_c, #0xd3          ; -> SVC (I=1)
0x41e19320  stmdb sp!, {r5}             ; push return address
0x41e19324  push {r0, r1, r2, r3, ip, lr}
0x41e19328  stmdb sp!, {r6}             ; push PSR
0x41e1932c  ldm  r4, {r4, r5, r6}
0x41e19330  ldr  r1, [pc, #0x44]        ; irq_depth counter
0x41e19334  ldr  r0, [r1] / add 1 / str
0x41e19340  mov  r0, sp                 ; frame pointer
0x41e19344  blx  #0x41e0fe50            ; IRQ dispatcher
0x41e19348  cmp  r0, #0
0x41e1934c  blne #0x41e22098            ; forced tick body (dispatcher returns 1)
0x41e19350  ldr  r1, [pc, #0x24] / dec irq_depth
0x41e19360  ldm  sp!, {r0}              ; PSR
0x41e19364  msr  spsr_fsxc, r0
0x41e19368  ldm  sp!, {r0, r1, r2, r3, ip, lr, pc}^   ; restore frame
```

So the saved frame on the interrupted thread's SVC stack (the fastboot thread's
0x41e5f1ec..0x41e671ec stack, inside the paint band) is, ascending:

```
sp+0x00  PSR (saved SPSR)
sp+0x04  r0
sp+0x08  r1
sp+0x0c  r2
sp+0x10  r3
sp+0x14  ip
sp+0x18  lr
sp+0x1c  return address (interrupted PC)
```

The final `ldm sp!, {r0,r1,r2,r3,ip,lr,pc}^` pops the **PC from sp+0x1c** and
loads **CPSR from the popped PSR word**. This does not form a paint race: exception
entry pauses the FILL instruction stream, writes a fresh frame, and restores/pops
that frame before returning to the next FILL store.

## The v10 payload

* FILL word `0x44FFF0B3` (patch at sparse offset 0x28, same site as v3..v9).
* Payload stage-2 at offset 0x52 → address 0x44FFF0B2 (payload base 0x44FFF060).

CPSR decode of 0x44FFF0B3: mode = 0x13 (SVC), T = 1 (Thumb), I = 1 (IRQ
masked), ITSTATE = 0xF2 (CPSR[15:10]=111100, [26:25]=10 → firstcond 0b1111).
The first fetch is at 0x44FFF0B2; a 12-halfword NOP sled absorbs the residual
IT state (skipped or executed, both harmless), then:

```
0x44fff0ca  ldr   r0, =0x41e2bdb4     ; PRODUCT_LAST_BYTE
0x44fff0cc  movs  r1, #0x54           ; 'T'
0x44fff0ce  strb  r1, [r0]            ; LIDAR -> LIDAT (RAM)
0x44fff0d0  cpsie i                   ; positive only; negative is a NOP here
0x44fff0d2  wfi
0x44fff0d4  b     0x44fff0d2
```

Positive vs matched negative differ in exactly one halfword (cpsie i ↔ nop).

## Signal

* **Former positive hypothesis**: stage-2 takes the CPU, the fill loop stops, the
  DRAM-edge abort never happens; the 256-transfer GET_STATUS burst reaches
  `count_exhausted` and `burst_stop_reason == count_exhausted` (baseline dies
  at ~49 ms / ~127-133 completions with `first_transport_error:-7`).
* **Former early-death hypothesis (<5 ms)**: the frame was hit but stage-2 faulted before
  `cpsie i` (e.g. IT state not absorbed), or the negative build ran.
* **Baseline 49 ms wedge** = NO_OBSERVATION. Static closure now explains why:
  there is no instant at which the CPU executes a FILL store while its IRQ frame
  is still live.

## Geometry / timing

* Paint cursor: starts at 0x41e51000 (sparse block buffer), runs at
  ~1.09 GB/s (0x31AE000 bytes in ~47 ms to the 0x44FFF000 download buffer),
  and the static full-wrap geometry reaches the DRAM edge at ~49.2 ms. A5 **[I]**
  interprets the observed wedge as the resulting edge fault; no device exception
  trace establishes that cause.
* Frame location: the SVC sp of the fill-loop context, in
  [0x41e5f1ec, 0x41e671ec] → swept at t* ≈ 52-81 µs after the paint starts.
* The former hijack condition is structurally impossible for this synchronous
  CPU paint. While an IRQ handler is active, the interrupted FILL loop is paused;
  on entry the handler overwrites the frame words with valid state, and on exit
  it restores/pops them before the FILL loop resumes.

## Files

* `stage2_product_oracle_v10.S` — NOP sled + product byte + cpsie/wfi loop.
* `build_product_oracle_v10.py` — pair builder, FILL word 0x44FFF0B3,
  payload offset 0x52 = 0x44FFF0B2; `generated/product-oracle-v10-hijack-manifest.json`.
* `run_product_oracle_v10.py` — one-shot runner (dump, flash:unlock, 256x
  GET_STATUS burst w/ 2 ms timeout, read_response 5 s, classifier).
* `run_product_oracle_v10_cadence.py` — driver for repeated attempts;
  ledger `device-runs/v10-hijack-cadence-ledger.jsonl`.

## Run log

* 16:30:11Z trial 1 — NO_OBSERVATION, 133 completions, timeout at 49 315.8 µs.
* 16:32:04Z..16:47:01Z cadence loop, 12 trials (ledger
  `device-runs/v10-hijack-cadence-ledger.jsonl`): all NO_OBSERVATION,
  125-127 completions, first timeout 48 811.8-49 088.7 µs. No early death
  (<5 ms) and no `count_exhausted` in any trial.
* After each trial the unit is unreachable for ~60-120 s, then re-enumerates
  (device number walks 111 -> 115 -> ... -> 156); the driver logs ~160
  `not_ready` polls and waits. Attribution of that interval to an abort/reset
  path is not observed.
* 11 trials died at identity (`get_string_descriptor` timeout) during the
  first, unfixed driver and are logged as `error` in the ledger (no protocol
  exchange beyond enumeration; not counted as trials).

## Result and the odds

The trial series is retained as raw historical evidence, but the probability
model was wrong: a longer handler only pauses the paint for longer. It cannot
increase overlap because the paint cursor advances only when the interrupted
FILL loop runs. Do not repeat this route.

The adjacent data-abort route is also closed. RCP-98 corrected the historical
prefetch/data label swap. `verify_lidar_abort_stack_eligibility.py` now pins the
actual data-abort path: vector `0x41e00010` -> Abort-mode entry `0x41e192ec` ->
veneer `0x41e22070` -> Thumb stub `0x41e196a0` -> reporter `0x41e19474` ->
terminal wrapper `0x41e1e7a4` -> IRQ-off dead loop `0x41e10042`. The parallel
prefetch path is vector `0x41e0000c` -> `0x41e192d0` -> `0x41e22078` ->
`0x41e196b4`. `verify_lidar_abort_paths.py` dynamically executed both real paths
to the same terminal loop with synthetic exception state and leaf stubs. The
abort uses banked `sp_abt` and never unwinds through the painted SVC stack.

## IRQ inventory of this LK (after the flat cadence loop)

Dispatcher `0x41e0fe50` handles only three IRQ numbers (compare chain):

| IRQ | handler | what it is |
|---:|---|---|
| `0xA4` | `0x41e0ff0c` | GPT tick: reads GPT regs at `0x10008008/0x10008050`, calls `[0x41e39254]`, acks |
| `0x68` | `0x41e12f20` -> `0x41e12e90` | USB UDC: acks, masks three status bytes, state machine `0x41e129a0` |
| `0x6E`/`0x6F` | `0x41e17dc4` | one handler for both; per-IRQ descriptor `0x41e163b4 -> *(0x41e3ad9e)+idx*0x80`, `event_signal 0x41e19e4c` (storage-like) |

IRQ enable/disable helper call-sites (`0x41e0feb4`/`0x41e0fe82`) occur only at
`0x41e0ffa2` (a4), `0x41e12f40` (68), `0x41e17e16` (6e).  No keypad/button/
power-key IRQ exists in this LK: key detection is polled (`MT65XX_BOOT_MENU_KEY`,
`Wait 50ms for special keys`, `mtk detect key function pmic_detect_homekey`).

After every IRQ the dispatcher returns 1, so the IRQ exit path also runs the
forced tick body `0x41e22098` (ARM veneer `ldr pc,[pc,#-4]` -> `0x41e1a295` ->
tick `0x41e1a294`).  The exception frame stays live for dispatcher + handler +
tick body, so that whole chain is the v10 hit window.

## Phase sweep (start delay D)

`run_product_oracle_v10_phase.py` stepped `--start-delay-us` through 25..300 us
in 25 us steps (12 trials, ledger `device-runs/v10-hijack-phase-ledger.jsonl`).

* every trial NO_OBSERVATION: 124-127 completions, first timeout
  48 827.3-49 115.7 us, transport error -7 after ~2.07-2.09 ms wait
  (identical to D=0 runs).
* 162 `not_ready` polls between trials before subsequent re-enumeration
  (~60-120 s each); no reset cause is established.
* Historical contemporaneous interpretation: shifting the burst phase across
  one full burst period (~370 us) and beyond changed nothing; the notes proposed
  either a non-phase blocker or a narrower uncovered window. **Superseded:** the
  later static closure proves there is no live-frame paint window for this
  synchronous CPU fill, regardless of phase resolution.

Total v10 live trials to date: 14 (D=0) + 12 (D sweep) = 26, all NO_OBSERVATION.

## Burst-timing anomaly: one ~2.4 ms stall per run (not a switch, not usable)

Across the v3-v10 burst records (37 runs with >=50 GET_STATUS events):

* 27 runs show one transfer whose latency jumps from the steady 374 us to
  2300-3430 us. It is always the transfer at index 26 (phase/cadence v10) or
  27 (v7 positive, v9 canary): ~9.59 ms after the first GET_STATUS.
* The start-delay sweep moves the stall with the burst (index stays 26;
  9586 us at D=25 -> 9947 us at D=300), so it is anchored to the first
  GET_STATUS, not to the command or an absolute device timer.
* Historical interpretation: the v9 canary was taken to imply that tick IRQ
  0xA4 did not fire during paint and that the painted TCB was never selected.
  **Superseded/qualified:** the physical run is `NO_OBSERVATION`; its timing
  silence proves neither proposition. The static lifetime/allocator model says
  the documented steady-fastboot queue has no live second 0x10 node, so its
  modeled scheduler selects `chosen == current`. RCP-35 confirms only the host
  fixture dependence before its added parser-resume boundary. Neither is a
  physical tick-presence or non-selection measurement.
* Whatever the stall is, the CPU is busy in it (single core): the paint cursor
  is frozen during the 2.4 ms, so a frame pushed at its start cannot be
  crossed by the paint.  Dead end for the v10 hijack.
