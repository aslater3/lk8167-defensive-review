# Product oracle v5: aligned context frame

## Reboot cause in v3/v4

The v3/v4 sparse FILL word is `0x44fff061`. Stock scheduling copies that value
into the selected TCB's saved-frame slot and passes it as `r1` to
`arm_context_switch`.

The exact stock instruction at `0x41e18f10` is bytes `f0 7f d1 e8`:

```asm
ldmia r1, {r4-r11, ip, sp, lr}^
```

The ARMv7-A Architecture Reference Manual's unaligned-data table classifies all
forms of `LDM` and `STM` as word-aligned operations that raise an Alignment
fault when the check fails for both `SCTLR.A=0` and `SCTLR.A=1`:

<https://support.arm.com/documentation/ddi0406/c/Application-Level-Architecture/Application-Level-Memory-Model/Alignment-support/Unaligned-data-access>

`0x44fff061 % 4 == 1`, so v3/v4 cannot reach their Stage-2 through this stock
restore on Cortex-A7. The alignment fault enters the stock data-abort stub at
`0x41e1969c`; its common exception reporter ends at `0x41e1003c`, which calls the
IRQ-disable routine at `0x41e191c4` and then branches to itself at `0x41e10042`.
The observed later reboot is therefore consistent with the watchdog recovering
this terminal halt. Unicorn's acceptance of the unaligned `LDMIA` is not
architecturally faithful. If the physical scheduler selected the painted frame,
the alignment Data Abort is a sufficient explanation for the common negative and
positive disconnect/reboot signature before any `LIDAR`/`LIDAT` mutation. Physical
scheduler selection itself remains unobserved, so this is a statically decisive
fault in the attempted transfer, not proof that the instruction ran on-device.

The separately demonstrated v3 queue fault remains a conditional *post-Stage-2*
defect in the emulator. It cannot be the first physical fault while the unaligned
restore prevents Stage-2 entry. V4 repaired that later defect but retained the
same unaligned frame, explaining why v4's hardware signature did not change.

## V5 correction

V5 changes the FILL word and forged frame base to aligned `0x44fff060`. The frame
occupies the first 44 bytes at download-buffer offset `0x60`; its restored `ip`
is Thumb target `0x44fff08d`, entering Stage-2 at `0x44fff08c`. Stage-2 keeps V4's
guarded queue repair, parser-error return, and RAM-only product mutation:

- positive writes `T` at `0x41e2bdb4`, publishing `LIDAT`;
- matched negative writes `R`, retaining `LIDAR`;
- neither variant performs storage, USB, allocation, logging, formatting, or sleep;
- both switch back through the stock trampoline so IRQ/critical state unwinds before
  the host issues `getvar:product`.

The matched sparse artifacts are identical except for the one `T`/`R` immediate.
The carrier remains exactly 34 sectors / 17,408 bytes and is never padded.

## Host evidence boundary

`verify_product_oracle_v5.py` checks the exact stock restore bytes, the ARMv7
alignment invariant, the aligned first context switch, Stage-2 arrival, queue
repair, `LIDAT`/`LIDAR` discrimination, return to fastboot state, and three
subsequent modeled timer IRQs. This is ad-hoc conditional host verification.

Still not established on hardware:

- that a useful USB IRQ arrives during the forged-frame interval;
- that the live selected thread and queue topology match the modeled state;
- that the aligned frame is selected before the malformed FILL reaches its terminal
  fault;
- that stock fastboot returns a same-session `LIDAT` response.

No V5 device command is authorized by the host result. Only exact same-session
`getvar:product=LIDAT` is physical execution proof; timeout, disconnect, reset,
watchdog recovery, or delayed `LIDAR` is not.
