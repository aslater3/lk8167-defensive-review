# V9 design note: scheduler eligibility is the blocker

Scope: re-derivation of the stock tick/scheduler path from
`lidar2022-lk-payload.bin` (base `0x41e00000`, Thumb, capstone with
`skipdata=True`) to explain why v3–v8 all end in the same 47–49 ms EP0 wedge
with `positive == negative`.

## Stock tick body (`0x41e1a294`)

```
ldr  r0,[slot 0x41e33a8c] -> slot -> current TCB
r1 = [TCB+0x20]                 ; quantum
[TCB+0x18] = 1                  ; state = ready
if r1 > 0:   bl 0x41e19f84      ; head-insert current (queue[H+4]), bitmap |= 1<<prio
else:        inline tail-insert ; queue[H] prev-side
             bl 0x41e19fd0      ; scheduler (both paths call it)
```

(`0x41e19f84` uses sentinel `H = 0x41e3b1a4 + prio*8`, node at `TCB+0x0c`
(prev) / `TCB+0x10` (next); sentinel is a circular doubly-linked node whose
`[H]` is prev and `[H+4]` is next. `0x41e33a8c` is a *slot pointer*; `*slot` is
the current TCB.)

## Scheduler (`0x41e19fd0`)

```
bitmap = [0x41e3b1a0]; prio = 31 - clz(bitmap)     ; highest priority bit wins
r1 = head of queue[prio] = [H+4]; unlink it (queue links); r1 = node - 0x0c
if r1 == current: state=2, return (no switch, quantum NOT reset)
else: state=2; *slot = r1; if chosen->[0x20] <= 0: chosen->[0x20] = 5
      b.w 0x41e19b14 -> 0x41e22091 trampoline -> ldmia from chosen->[0x2c]
```

Priority convention: higher number = higher priority (idle is set to priority 0
by `0x41e1a49c`; bootstrap2/fastboot/mt_boot are 0x10; the deferred-work
worker is 0x1f).

Quantum: set to 5 by the scheduler each time a *different* thread is selected.
Decremented only by the HW timer tick chain (`0x41e0ff0c` -> registered
callback `0x41e1a6ec` -> `bl 0x41e1a350`):

```
0x41e1a350: r1 = [[0x41e33a8c]] (current); r0 = [[0x41e33a10]]
            if r1 == r0: return 0            ; idle thread is exempt
            [r1+0x20] -= 1; return ([r1+0x20] > 0 ? 0 : 1)
```

After the five ticks expire, quantum stays 0 until a real switch resets it, so
the tick body takes the `<= 0` tail-insert path permanently. That matches the
emulation's `quantum = 0` seed and is *not* the divergence.

## The divergence: the runqueue was hand-seeded

`exact_geometry_irq_chain_demo.py` `initialize_machine()` seeds

* `MT_BOOT_TCB`: state 1 (ready), prio 0x10, node linked into `queue[0x10]`,
  bitmap `1 << 0x10`, frame pointer at the painted landing;
* `FASTBOOT_TCB`: state 2 (current), prio 0x10;
* timer IRQ 0xa4 directly wired to the tick body.

That queue entry is the entire exploit: with it, the tick body's tail-insert of
the current thread is followed by selecting the *other* 0x10 node (painted
mt_boot) and restoring `[painted TCB + 0x2c]`.

On static/model evidence (not a physical runtime trace):

* `mt_boot` is created by the app-table loop (`0x41e1a8fc` thread_create,
  `0x41e1a902` thread_resume, descriptor `0x41e2f524` {name `0x41e2d358`
  "mt_boot", entry `0x41e1c715`}) from inside bootstrap2.
* The mt_boot entry (`0x41e1c714`) calls `fastboot_init` at
  `0x41e1c7b8` -> `0x41e1d018`, which creates/resumes the fastboot thread at
  `0x41e1d23e`. mt_boot's function ends at `0x41e1cae4: add sp,#0xc` /
  `0x41e1cae6: pop {...,pc}`. The USB I/O routines at `0x41e1cc0c` and
  `0x41e1ccb4`, and the fastboot-thread entry at `0x41e1cdb8`, are separate
  functions after that return. mt_boot does use finite sleeps indirectly during
  USB/board bring-up, but those stack-local timers have expired and unlinked
  before a flash command can run.
* By the time the fastboot thread parses `flash:unlock`, the static lifetime and
  allocator model has no second live 0x10 node: mt_boot has returned and its
  resources were cleaned. In that modeled queue, the tick body tail-inserts the
  current fastboot thread, the scheduler unlinks that same node, sees
  `chosen == current`, and returns without touching its frame pointer. This is
  static/model-derived eligibility evidence, not a boot-to-flash runtime trace
  or physical lifetime measurement.

So the painted `mt_boot` TCB is not eligible **in that documented model**. The
RCP-35 host A/B independently confirms fixture dependence: removing the seeded
queue entry prevents a switch/stage-2 entry before its added parser-resume
observation boundary. Neither result proves what occurred on physical silicon.

## Geometry constraint (why the paint cannot fix this itself)

* Paint starts at `sparse_return = 0x41e51000` (0x4c block split from the
  coalesced post-`mt_boot` hole), ascending ~4 GiB; the ~47–49 ms wedge
  signature is observed, and attributing it to a DRAM-edge abort is A5 **[I]**
  (`RESEARCH-REGISTER.md` §3), not an established cause.
* Below the paint start and therefore *never* painted: retained fastboot USB
  request `0x41e50f68`, fastboot TCB `0x41e50f84`, `0x41e33a8c` slot,
  `0x41e33a10` idle selector, runqueue bitmap
  `0x41e3b1a0`, runqueue sentinels `0x41e3b1a4+`, timer callback globals
  `0x41e3925c..0x41e39268`, BSS in general.
* The old `mt_boot` TCB (`0x41e57170`) and stack addresses lie in the painted
  band but are free by command time: the thread returned and deferred cleanup
  coalesced them into the sparse allocator's hole. The first live allocation
  reached is fastboot's stack at `0x41e5f1ec`, `0xe1ec` bytes after paint start.
  The fastboot download buffer at `0x44fff000` (frame + stage2) is reached last,
  ~47 ms in.

## V9 plan

1. **Canary (control, with limited discriminating power):** same build as
   v7-positive but with a non-canonical fill word (e.g. `0x10000000`) so a real
   scheduler switch through the intended painted frame would be expected to
   fault at `ldmia` from `[painted TCB+0x2c]`. The historical prediction was
   that USB death time would collapse from ~47 ms to the paint crossing
   `0x41e57170` (< 1 ms). An early death would support that switch path; an
   unchanged wedge is only `NO_OBSERVATION` and does **not** prove that no switch
   or frame dereference occurred. A silent channel cannot exclude a switch whose
   fault/response behavior converges on the same timeout.
2. **Eligibility primitive (mechanism search):** find a thread that is
   *queued or waiting on a list stored inside the painted band* at parse time.
   Candidates, in order:
   * a sleeping thread whose `thread_sleep`/timed-wait timer node sits on its
     own stack in the band (HW timer walk `0x41e1a6ec` would call a painted
     callback pointer);
   * a thread blocked in `event_wait` whose wait node sits in the band;
   * the deferred-work worker (0x1f) — TCB at heap base, below the paint, so
     only its *queue node* would help if it were allocated in the band (it is
     not).
3. Do not produce more Stage-2 body variants until (1) has run.

## V9 canary result (run 20261215T154924Z-product-oracle-v9-canary-positive)

Artifacts: `stage2_product_oracle_v9.S` (v7 frame, unchanged),
`build_product_oracle_v9.py`, `run_product_oracle_v9.py`,
`generated/sparse-stage2-product-oracle-v9-canary-positive.bin`
(236 B, sha256 `b3ae16b2...`), fill word at sparse offset 0x28 =
`0x50000000`.

One live `flash:unlock` on the stock fastboot session:

* 127 GET_STATUS completions from 0.9 µs to 48865.2 µs after the command,
  then the first timeout at 49239.8 µs (`LIBUSB_ERROR_TIMEOUT`),
  classification `NO_OBSERVATION`.
* Identical ~49 ms wedge to v7/v8 positives and matched negatives: **no early
  death was observed**. The original interpretation—“the painted TCB was never
  made schedulable; the painted frame pointer was never dereferenced by
  `arm_context_switch`”—is retained here as historical text but is **superseded
  as a physical conclusion**. USB timing silence does not discriminate those
  alternatives. The run remains `NO_OBSERVATION`, not proof of physical
  non-execution or non-selection.

The static lifetime/allocator model and the later RCP-35 host A/B support closing
this specific seeded-`mt_boot` route without relying on that overclaim. They do
not retrospectively prove what the physical canary executed, and they do not
close every possible frame contract or scheduler route. C4 remains closed for
the documented painted-`mt_boot` mechanism; X1 remains open.

## Timer/event eligibility audit

Verifier: `verify_lidar_timer_eligibility.py`; generated report:
`generated/lidar-timer-eligibility.json`.

The HW-timer callback primitive is structurally real: the list sentinel is
`0x41e3b314`, and the walk executes `ldr r3,[r4,#0x14]` at `0x41e1a72a` then
`blx r3` at `0x41e1a72c`. It is not live in the painted band during the flash
handler:

* A thread wait link and a timer node are different objects. `event_wait` passes
  `event+0x0c` as the wait-queue head; `wait_queue_block` links the current
  thread's embedded node at `TCB+0x0c`. Timed waits separately create a 24-byte
  timer node at `sp+4`.
* `event_wait` forces timeout `-1`. It is the only code path to
  `event_wait_timeout`; the `adds timeout,#1; beq` branch skips timer creation.
  There are no callers that request a finite event timeout.
* Exact isolated Thumb branch scanning found four `event_wait` callers, not two:
  deferred worker `0x41e19cd6`, USB receive `0x41e1cc64`, USB transmit
  `0x41e1cce8`, and fastboot entry `0x41e1cdda`. The latter three execute in
  the separately created fastboot thread (entry `0x41e1cdb9`), not mt_boot.
* The live wait links are below the paint: deferred worker `0x41e47084` and
  fastboot `0x41e50f90`, versus paint start `0x41e51000`. mt_boot's potential
  link `0x41e5717c` is painted but is not linked into an event queue at command
  time.
* The only persistent timer node is the 5-second periodic node at `0x41e4704c`
  (`callback` field `0x41e47060`, callback `0x41e11d2d`), below both heap base
  `0x41e4706c` and the paint. All other timers are stack locals created by
  finite `thread_sleep` calls during bring-up/LED paths and are removed before
  command parsing resumes.

Verdict: **no live timer node or wait link in the painted band during
`flash:unlock`**. A physical timer-callback payload is not justified from this
layout; it would repeat the established 49 ms fill wedge without a new transfer
edge.
