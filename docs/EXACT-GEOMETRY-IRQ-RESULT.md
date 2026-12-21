# Historical exact-geometry self-framing stage-2 — SUPERSEDED for hardware semantics

> **X3 supersession (RCP-97, 2026-12-18):** the odd-base `0x44fff061` LDM
> construction below is **not valid ARMv7-A hardware behavior**. ARM DDI 0406B
> Table A3-2 requires an alignment fault for every LDM form when its word
> alignment check fails, for both SCTLR.A=0 and SCTLR.A=1; the pinned LK startup
> also sets SCTLR.A=1. Raw Unicorn accepts the odd base, which is an
> emulator-fidelity false positive. See `verify_lidar_x3_alignment.py` and
> `generated/lidar-x3-alignment-fidelity.json`. The remaining text is preserved
> only as historical raw-emulator evidence; do not use it as a hardware candidate
> or as proof of physical execution, exception behavior, or reboot cause.

> **Physical eligibility superseded:** this document proves the forged-frame
> mechanics only in a counterfactual host model that keeps `mt_boot` live and
> queued. The corrected lifecycle audit shows `mt_boot` returns and deferred
> cleanup frees its TCB/stack before any flash command. The physical scheduler
> route is therefore closed; see `V9-SCHEDULER-ELIGIBILITY.md` and
> `generated/lidar-bootstrap-hole-sparse-placement.json`.

## Correction to the earlier negative verdict

The earlier host verdict treated corrupted `mt_boot+0x2c = 0x44fff061` only as an invalid saved-frame pointer and expected executable instructions at `0x44fff060`. That missed a usable composition: `arm_context_switch` performs `ldm r1, {r4-r11, ip, sp, lr}^` before branching. The downloaded bytes at the odd address `0x44fff061` can therefore be a forged register frame whose restored `ip` selects code later in the same downloaded buffer.

The self-framing payload executes in that host model without restoring the TCB
or injecting a scheduler transition, but this does not establish physical
scheduler eligibility.

## Fixed geometry and executed path

Exact stock LIDAR LK payload:

- SHA-256: `6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01`
- sparse allocator block: `0x41e50fe8–0x41e51034`
- sparse return / ascending FILL start: `0x41e51000`
- retained fastboot USB request: `0x41e50f68` (callback field `0x41e50f70`)
- live fastboot TCB: `0x41e50f84`
- counterfactual `mt_boot` TCB: `0x41e57170–0x41e571d4`
- counterfactual stack: `0x41e571e0–0x41e5f1e0`
- saved frame: `0x41e5f1b4–0x41e5f1e0`

The parser runs to the real FILL instruction at `0x41e1e324`. The harness injects only the modeled timer exception after the complete saved frame has been painted. Stock instructions then execute:

`0x41e1930c IRQ entry → 0x41e0fe50 dispatcher → 0x41e0ff0c timer → 0x41e1a294 tick → 0x41e19fd0 scheduler → 0x41e18efc context switch → 0x44fff08e stage-2`

The harness does not start at the scheduler, restore the TCB, force the context switch, or jump to stage-2.

## Historical raw-Unicorn self-framing layout (not hardware-valid)

Uniform FILL changes the TCB frame pointer to the odd FILL word `0x44fff061`. The ARM context switch uses this value as its LDM base, so its 44-byte register frame is byte-shifted by one:

| Download offset | Restored value | Purpose |
|---:|---|---|
| `0` | ignored | LDM begins at offset 1 |
| `1–4` | `r4 = 0x44fff061` | proof value |
| `5–8` | `r5` | disposable scheduler-unlink victim |
| `9–32` | `r6–r11` | unused |
| `33–36` | `ip = 0x44fff08f` | Thumb branch target |
| `37–40` | user `sp` | ignored by subsequent kernel-SP assignment |
| `41–44` | `lr` | replaced with `ip` |
| `45` | padding | aligns Thumb code |
| `46` | stage-2 | actual code at `0x44fff08e` |

The real scheduler necessarily writes downloaded offsets `5–8` while unlinking its uniformly painted queue node. Those bytes are exactly the unused restored `r5`, so the corruption no longer touches executable code or the restored branch target.

At stage-2 entry the observed state is:

- `r4 = 0x44fff061`
- `r5 = 0x41e50f90` (expected scheduler damage, deliberately unused)
- `ip = 0x44fff08f`
- `sp = 0x44fff08d`

The first three stage-2 instructions construct `0x45002000` and execute `mov sp, r0`. No memory is accessed before this repair.

## Matched proof pair

Both artifacts are 68 bytes and differ only at offsets `64–65`:

- positive: `generated/stage2-exec-proof.bin`
  - SHA-256 `c565bcb058a15a4c871afd8163da1b5bf5a5e44f8e1d6cd5f41378a78345018a`
- negative: `generated/stage2-exec-negative.bin`
  - SHA-256 `ac1e2b37755b7248b63c038bc89f456c543fd61a53bfb63ccab1d1b984b37b38`

Both traverse the same parser, exact physical corruption, IRQ, timer, tick, scheduler, context switch, forged frame, and SP repair. The positive executes `str r4, [r0]`; the negative substitutes a same-size `nop`.

| Exact-geometry case | Stage-2 entry | Final SP | RAM proof at `0x4381f000` |
|---|---:|---:|---:|
| positive | `0x44fff08e` | `0x45002000` | `0x44fff061` |
| negative | `0x44fff08e` | `0x45002000` | `0x00000000` |

Both cases have no emulator fault and no IRQ-path error. The final verdict is:

`EXACT_GEOMETRY_SELF_FRAMING_STAGE2_PASS: positive/negative discriminate`

## Artifacts

- source: `stage2_exec_proof.S`
- builder: `build_exec_proof_stage2.py`
- exact-path emulator: `exact_geometry_irq_chain_demo.py`
- payload manifest: `generated/stage2-exec-proof-manifest.json`
- complete report: `generated/exact-geometry-self-framing-stage2-report.json`
- independent verification record: `generated/exact-geometry-self-framing-verification.json`

Focused ad-hoc verification passed 27/27 assertions, including independent payload decoding, forged-frame fields, scheduler-clobber isolation, full event order, exact entry registers, positive/negative discrimination, absence of a direct scheduler start or TCB restoration, and `git diff --check`. This is not canonical-suite green.

The older `generated/exact-geometry-irq-chain-report.json` and its “physical geometry blocked” interpretation are historical and superseded by this result.

## Scope

This is a host execution proof using hash-pinned stock instructions, modeled initialized kernel/peripheral state, and a modeled interrupt at the frame-crossing point. It establishes a working stage-2 construction for the derived geometry. It does not establish on-device interrupt timing or physical execution. No device, storage, restoration, reboot, or persistent marker operation was performed.
