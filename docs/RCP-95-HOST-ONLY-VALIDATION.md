# RCP-95 host-only validation report and defensive audit

- **Packaged:** 2026-12-18T17:01:12Z
- **Scope:** Administrative packaging of RCP-95. Focused host emulation only; not independent review, not suite-green, and not payload readiness.
- **Evidence directory:** `<cache>/scratch/rcp95-replay/`
- **Sentinel manifest:** `generated/rcp95-nonexecuting-sentinels.json`

## 1. Decision and proof boundaries

RCP-95 executed shipped LK lower-path instructions in a host emulator under an explicit fixture. The matched controls discriminated the modeled capacity and error branches, and the composed run reproduced the RCP-45 epilogue result. These results do **not** establish attacker control of the live runtime objects, hardware acceptance, or physical execution.

| Boundary | State |
|---|---|
| `physical_execution_proved` | `false` |
| `control_transfer_proved` | `host-emulation-only` |
| `live_runtime_fixture_validated` | `false` |
| `independent_review` | Not performed for RCP-95 |
| `payload_ready` | `false` |
| Payload built or sent in this packaging | No |
| Device, USB, or storage operations | None |

Evidence labels follow the project convention: `[O]` direct observation, `[V]` verified host/static check, `[I]` inference, and `[D]` decision or scope boundary. A passing focused check is not independent verification and is not a claim that the whole suite is green.

## 2. Authoritative state and evidence inventory

Current hashes were recomputed during packaging:

| Item | SHA-256 |
|---|---|
| `RESEARCH-REGISTER.md` | `a4927662d62e2b713b540db549b5b1275a7579de043dd3f538c1cd6ea8320e62` |
| `EXEC-PROOF-STATUS.md` | `837b1a41f51a0d1ac396a21df1cfea0fd1ccc337f356dba6806c2fb5ccf2ef8c` |
| LK image | `6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01` |
| Focused probe `emulate_real_sink_ab.py` | `6c85ec57742ae3927a997f0e17a2a8aca2e431fa5da7e3a753e35f8f09feac04` |
| Focused report `real-sink-focused-ab.json` | `99c1d9968ebfc5fd8632506647fca405808cccbf4e3b00639222d54418794b06` |
| Full-chain probe `emulate_real_sink_fullchain.py` | `301238e7d01bb83c332aa82c1fede7ab6cc98ae3bd95d8688fad64211301e68d` |
| Full-chain report `real-sink-fullchain-ab.json` | `6e26c257f003d92e3142407f30d8c06d308fe316a6f0156c2f077497687f29af` |

The focused report passed 12/12 checks and the full-chain report passed 15/15 checks. Their `.replay-base` copies have the same respective report hashes, preserving the recorded byte-identical second runs. Baseline RCP-45/RCP-49/RCP-51 report hashes remain those recorded in RCP-95; this packaging did not rerun them.

## 3. Bounded technical results

### 3.1 Focused real-sink A/B [V host execution; I live reachability]

- The restrictive-capacity control rejected before the controller call and returned dispatcher error `5`.
- Exact-boundary, attested-capacity, and permissive-capacity fixtures reached the explicit controller stub.
- Block-device variants returned `-5`; the no-block-device negative returned `-19`.
- No unexpected emulator faults or execution errors were recorded in the final pinned reports.
- The dispatcher comparison observed the low start-LBA word. The high quotient word was not observed at that comparison. This is a host-model observation, not proof of live card or controller state.

### 3.2 Composed full-chain A/B [V host execution; I fixture dependence]

- Every final variant executed 22,270 real FILL stores.
- Every variant reached the modeled RCP-45 epilogue with the fixture saved-LR value and finished at the historical download-buffer PC recorded in the evidence JSON.
- The real lower-path error returns were preserved through the sink sign-extension path.
- No unexpected faults or execution errors were recorded in the final pinned report.

These are conditional emulator results. The final PC is not evidence that an attacker controlled a real device, and the report does not provide instructions for reproducing that PC on hardware.

### 3.3 Related negative results preserved [V/D]

- RCP-49's direct pre-callback model remained `PRECB_DIRECT_PATH_NOT_PROVED_HOST_MODEL`; positive target variants faulted on an unmapped callback-object read.
- RCP-51's controlled callback traces used an explicitly synthetic fixture. They demonstrate a dispatch mechanism only, not attacker control of the real sink object.
- The RCP-95 dynamic bounce allocator was not reached. No result is claimed for that path.
- Earlier probe-construction errors were corrected before the final pinned runs and are not evidence.

## 4. Explicit fixture assumptions and stubs [D]

The following are model inputs or hardware-boundary replacements, not device observations:

| Fixture item | Treatment in RCP-95 |
|---|---|
| Host/card/controller runtime fields | Explicitly initialized by the probe; live values not captured |
| `host+0x10` | Assumed `0x80` |
| `host+0x40` | Assumed sector size `0x200` |
| `card+0x1c` | Assumed `0` for the region-selector early-success path |
| Controller callback linkage | Fixture uses the shipped table word and explicit object linkage |
| Sector read wrapper `0x41e179ea` | Stubbed to return success without device I/O |
| Dynamic bounce allocator `0x41e188b4` | Stubbed if reached; not reached in the final variants |
| Controller writer `0x41e15708` | Stubbed to return the variant-specified error without device I/O |
| Fastboot response helpers | Stubbed without formatting or device I/O |
| Allocator/epilogue state | RCP-45 fixture retained for the composed model |

No attacker control of these fields is established. Replacing a stub with a plausible return value is not validation of the corresponding hardware boundary.

## 5. Non-executing sentinel package [D]

`generated/rcp95-nonexecuting-sentinels.json` contains data-only markers for report labeling and negative-control identification. The markers are not mapped by this package, are not branch targets, contain no instructions, and were not emulated or sent. The manifest contains no payload bytes, no fastboot command sequence, and no executable binary.

Historical addresses remain only in the cited evidence artifacts for audit traceability. They are not reproduced here as a deployment procedure.

## 6. Defensive FILL and callback audit

These are remediation recommendations, not new exploit claims.

| Audit area | Recommendation | Reason |
|---|---|---|
| FILL size arithmetic | Use checked addition and multiplication for alignment, allocation size, block counts, and byte counts; reject overflow and inconsistent zero-size cases before allocation. | Prevents wrapped sizes from reaching write loops. |
| Offset and capacity validation | Keep offset, LBA, and capacity calculations in 64 bits; reject unsupported high words and check `start + count` with subtraction-based bounds checks. | RCP-95 shows that a low-word-only observation can omit high quotient state. |
| Unaligned and bounce paths | Bound every bounce allocation and copy by the validated request length; test aligned, unaligned, and allocation-failure controls. | The final RCP-95 variants did not exercise the dynamic bounce allocator. |
| Indirect callbacks | Validate the callback object and function pointer before every indirect call; prefer direct or allowlisted dispatch where feasible. | A synthetic `blx` fixture does not make a real callback object attacker-controlled. |
| Callback initialization | Initialize callback objects before publication and make initialized callback tables read-only where the platform permits. | Reduces unintended writes to dispatch state. |
| Error and epilogue paths | Audit all error returns for allocator metadata, saved frame state, and buffer-lifetime consistency; add host canary controls. | RCP-95's final PC depends on the retained allocator/epilogue fixture. |
| Fastboot command state | Enforce locked-state and command-eligibility checks before flash, continue, or other state-changing handlers. | Static registration does not prove safe runtime dispatch. |
| IRQ/timer dispatch state | Inventory writers to callback and timer slots and validate them before asynchronous use. | Prior register entries leave runtime IRQ delivery and attacker control unproved. |
| Evidence handling | Keep host, image, emulator, and hardware evidence separate; require positive controls for zero-hit results. | Prevents fixture results from being promoted to physical proof. |

Suggested host regression coverage: overflow boundaries, exact-capacity boundaries, NULL callback objects, invalid callback pointers, unaligned requests, allocator failure, sector-read failure, controller failure, and matched negative controls. These tests should fail closed and should not require device access.

## 7. Remaining gates and authorized next step

Before any future payload reconsideration, the project rules still require fresh independent read-only review, validation or replacement of the explicit runtime-state fixture, and evidence of independent attacker-controlled address/value writes with matched host controls. Any device operation requires separate exact-unit authorization and its own physical gates. Administrative acceptance of this report satisfies none of those technical gates.

The authorized next step for this package is defensive remediation and host-only regression testing. No payload, device, USB, or storage action is part of this report.

## 8. Packaging verification scope

This package was checked against the recorded RCP-95 evidence hashes and current authoritative document/image hashes. It adds no new technical evidence and records no RCP-96 research checkpoint. The authoritative register and status files were not modified during packaging.
