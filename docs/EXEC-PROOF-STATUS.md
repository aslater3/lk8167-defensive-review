# Persistent Stage-2 Execution Proof — Status & Findings

**Date:** 2026-12-16 · **Device:** LIDAR (MT8516), serial `<serial>`, USB `0bb4:0c01`, fastboot live, `unlock_status=false`, BROM absent.
**MVP (user, ×5):** *prove physical execution* of stage-2 on the device — end goal is control transfer WITHOUT BROM. Device work preferred where it yields the same result as emulation.

> **State of record (2026-12-16):** where this document and `RESEARCH-REGISTER.md`
> diverge, the register wins — it carries the authoritative claim labels
> ([O]/[I]/[V]/[D]), the full closed-investigation list (C1–C19), contradiction
> status (X1 physical reachability and X4 remain open; X3 was resolved by
> RCP-97), and the current next-step ranking. This document remains the
> authoritative status write-up, read first (rule 1). Known text lags: the
> ~0.05 ms paint-timing figure is modelled, not measured (register A7); §6
> ranking defers to the register CP log. Historical odd-base LDM passages are
> superseded by RCP-97 and `verify_lidar_x3_alignment.py`.

## 2026-12-17 execution-proof update

- **Host execution proof demonstrated [V], physical execution still unproved [O].**
  `exact_geometry_irq_chain_demo.py` passes with a discriminating negative. The
  positive payload reaches stage-2 entry and stores proof word `0x44fff061`;
  the byte-matched negative reaches the same entry but does not store it. Both
  traverse `irq_entry → irq_dispatch → hardware_tick → tick_body → scheduler →
  context_switch → stage2_entry`. This is model-only emulation with simplified
  memory, stubbed helpers, and manual IRQ injection—not an on-device observation.
  Evidence: `generated/exact-geometry-self-framing-stage2-report.json`
  (sha256 `abf636dbbb5d1c2987a9b115bdd9702e0259e737e802e4a05ef85d0040dd2e9f`),
  harness sha256 `0c709e10d559b39fce65feffd606bf3afc48f864ef0e5639b597463b390faf2c`.
  The freed-`mt_boot` TCB/stack counterfactual remains closed for the documented
  route. The odd-base LDM passage is retained only as raw-Unicorn history and is
  superseded by RCP-97: ARMv7-A rejects that base with an alignment fault; do
  not infer physical reachability from this PASS.
- **Retained-allocation composition bounded negative [V], host-only.** Repeatable
  special-partition reinitialization and persistent sparse leaks can move the
  forged node, but they preserve the sole-free-node invariant. Across 10,000
  bounded compositions that still place a split header on saved LR, the header
  link and final PC remain sentinel `0x41e3c7a8`; no second free node or selected
  execution landing appears. Evidence:
  `verify_lidar_retained_allocation_composition_bound.py` (sha256
  `c0071ca02b19c843b5a35793fc62176627ff8bb4234a3f762c237338d77c43c8`) /
  `generated/lidar-retained-allocation-composition-bound.json` (sha256
  `ae65d34cc9402fc3e1d023c70ee5bd7500d10d3f98a26146c22de2a821bf5931`).
- **Product target resolved; v7 is not a stock-getvar oracle [V/O].** The
  `fastboot_init` path at `0x41e1d120..0x41e1d128` publishes `"product"` with
  value `0x41e2bdb0` (`"LIDAR"`) through the 16-byte getvar publisher
  `0x41e1cc04 → 0x41e1cbb0`, which stores key/value at `node+4/+8` without
  copying this static value. The registered stock getvar handler `0x41e1d630`
  (Thumb entry `0x41e1d631`) walks those nodes and, on a named match, loads the
  value from `node+8` at `0x41e1d6a8` and calls OKAY helper `0x41e1cf54` through
  `0x41e1d676`. The common response formatter produces `OKAY` plus the retained
  value. Host-only execution of the real handler/compare/lookup/response/snprintf
  path produced `OKAYLIDAR` with byte `R` and `OKAYLIDAT` with only `0x41e2bdb4`
  changed to `T`; both matched traces contain 435 instructions and stop at the
  modeled USB queue boundary. The separate `snprintf("\t%s: %s")` path is for
  `getvar all`, not `getvar product`. This verifies the readback consumer, not an
  attacker write or clean return. Verifier sha256
  `062c7958a883a255e5e2ca56b8b5f2a6ba8e9677b368303609ed70a97240c61d`; output
  sha256 `3b36c2006e904b0eeea0484199d5fb4dbac78ef9d6585987ca52f37f73c61e0a`.
  An independent rerun of
  `verify_product_oracle_v7.py` on 2026-12-17 passed only its scoped direct-
  response model: its `FAILLIDAT`/`FAILLIDAR` messages come from stage-2's own
  `oracle_string`, not the stock getvar handler, although the verifier separately
  reads the mutated product rodata. Both members fault on the next modeled
  scheduler tick at `0x41e1a008`. Four existing physical runs—three positive
  and one matched negative—are all `NO_OBSERVATION` after USB timeout, with zero
  `LIDAT`; see C20/RCP-29. Do not repeat v7 unchanged or call its host PASS a
  stock-getvar readback. Positive sparse sha256
  `1f9902f2dab50c4266ebab71d02e69ec1adf509fa47f8427a26069ae3a9b3d6b`; negative
  `601ab76ca806640b9f1c19337c0661270c58894c9dcf3e6d3dffa1542f7f3630`.
  Stage-2 positive/negative sha256 are
  `0030d0f2539c03da8237974be858cc306cd62e14057bab63c5ad185d95c2c533` /
  `3967430bb504a1af34e438e7e66d92ac8d2ebdc2731e096a0a6986886b857a0d`; verifier
  sha256 `11f981c8f7f844fc8ee5a89519330e4ddd6a8ca20308665aa28b2ab51b6f8c89`.
  See register RCP-29/C20/RCP-30.
- **v12 different write-and-return mechanism passed its original host-only matched outcomes [O/V], but is RETIRED as a hardware candidate [V].**
  New `stage2_product_oracle_v12.S` retains the real parser/FILL, IRQ, scheduler,
  context-switch and IRQ-epilogue path but retargets saved IRQ PC slot
  `0x41e66f80` directly to stock fastboot entry `0x41e1cdb8`, rather than
  returning through the sparse-parser error exit as v5/v7 do. Both matched
  payloads execute two context switches and one stock exception restore, reach
  that entry with fastboot current, runqueue bitmap 0 and IRQ depth 1, and no
  emulator-hook PC/SP write produces the return. Positive post-return memory is
  `LIDAT`; matched control is `LIDAR` (only payload byte 190 differs).
  A harness-directed stock named-getvar invocation in the SAME post-return
  address space then executes the real handler/formatter and captures
  `OKAYLIDAT` versus `OKAYLIDAR` (both length 9, 435 instructions) at real USB
  queue-function entry `0x41e1ccb4`; mismatched name yields `OKAY` length 4.
  A return-store-specific negative still writes `LIDAT` and repairs the queue
  but never reaches IRQ restore/fastboot entry. Verifier SHA-256
  `ed2d36dc20646ccd861ece5ffa214c5ae9ab174827ee916271904c4f1b779ab5`; report
  SHA-256 `44f7f3d4f689cace9e69dee13966c498626e09d53d960ec3b854cc773873a4ca`;
  positive/negative stage-2 SHA-256
  `e078a9df700dfe16fc07b62bede18d8aa0f352f2fa190450532407c64301129e` /
  `c013cd9977acfc27a1c4468e9682ad6d8a469a14491f81238aac2b5923a72f80`.
  **Scope:** this is not a payload-dispatched USB command or physical round
  trip. Phase B handler setup is harness-directed; USB transport/callback is
  not executed, and the external visibility query is stubbed. Physical stack
  aliasing/timing and on-device behavior remain unverified;
  `physical_execution_proved=false`, no hardware send, hardware readiness NOT
  ESTABLISHED. See register RCP-32/RCP-33; earlier invalid scratch `OKAY`
  probe remains retracted under RCP-31. The original PASS is preserved as a
  conditional fixture result only; RCP-35 shows it depends on an artificial
  `mt_boot` queue entry that is absent during steady fastboot. Do not build or
  send another v12 body variant on that transfer route.
- **Matched scheduler-lifetime A/B retires v12's physical route [V, host-only].**
  `verify_product_oracle_v12_fixture_ab.py` reproduces the original result with
  its hand-seeded `mt_boot` queue: one stage-2 entry, two context switches and
  one fastboot entry. Removing only that dead thread's queue entry to match the
  static/allocation-model steady-fastboot lifetime report gives zero context
  switches, zero stage-2 entries and zero fastboot entries **before an added
  steady-only observation hook stops execution** at parser resume `0x41e1e328`;
  product remains `LIDAR`, and no fault occurs before that boundary. Observation
  boundaries are not identical, and nothing is claimed about later execution.
  Verifier SHA-256 `fff94b73493b5af0875b0a985b10efa49e213b07642c60c4a69833a27d2bfd03`;
  report SHA-256 `3209d49f03994a4c48fd72eaa11b480f9210827eaa8888d4b029a05328366bc1`.
  The nearest `verify_lidar_bootstrap_hole_sparse_placement.py` rerun also passed
  and reproduced report SHA-256
  `a521124745a475b026186dcc1a6f6a1b69b78392767fdb0e5d3aa3cd4360e9b0`.
  This is direct host-emulator evidence about fixture dependence before that
  boundary, not a new physical observation and not a reopening of C4. See RCP-35.
- **Marker-sector provenance resolved [V]; no write/readback authorized.** The
  old capture's first sector at `expdb+1 MiB` is zero, whereas the later marker
  baseline contains an LK header. Byte comparison locates the later sector in
  the deliberately derived `diagnostic-preserve-kaeru/expdb.bin` at offset
  `0x100000` and in the preserved pre-activation `before-expdb.bin`; it is a
  diagnostic LK header from the earlier staging operation, not unexplained
  corruption. The original raw capture remains hash-pinned
  `7f4728e3c60e4b9def8669542c06eca74a90f9919c31c146555988a9d185b6d4` and the
  derived image `cb18a6a9f9d8df255a8cd81c581384bdef0a4fd7a357aeb308768c44ace843bb`.
  Current on-device contents after the uninstrumented v12 run remain unknown.
  No sector is approved as a new marker target from these historical captures;
  any future oracle needs a fresh exact-unit baseline, an explicit expendability
  decision, and separate per-operation authorization. See RCP-35.
- **Confirmed single positive v12 hardware operation: NO_OBSERVATION [O],
  2026-12-17T21:49:22Z.** Under the amended per-operation authorization, the
  exact-unit gate observed serial `<serial>`, USB `0bb4:0c01`, product
  `LIDAR`, LK `8680deb-20220401_081552`, and `unlock_status=false`. Exactly one
  340-byte download of sparse SHA-256
  `e98b80a5c1406e5442b78e3cfadda8d73acc822a1f9125e8884f2c28f23c6028` was
  accepted (`DATA00000154`, then `OKAY`); exactly one `flash:unlock` was sent.
  Its bounded 15,000.538 ms response wait ended in `LIBUSB_ERROR_TIMEOUT`.
  The separately authorized single `getvar:product` was then sent and its
  5,000 ms read also timed out. No `LIDAT` or other product response was
  observed; classification is `NO_OBSERVATION` and
  `physical_execution_proved=false`. Zero GET_STATUS transfers, retries, USB
  reopens, reboots, erases, storage readbacks, BROM operations, or negative
  sends occurred. Passive post-run observation found the same fastboot USB
  enumeration, which does not establish LK responsiveness or stage-2
  non-execution. The sparse parser's possible storage write was not
  instrumented: neither occurrence nor non-occurrence, destination, or extent
  is established. Evidence:
  `device-runs/20261217T214902Z-product-oracle-v12-positive/{operation.json,result.json}`;
  one-shot runner `run_product_oracle_v12.py` SHA-256
  `bb326cc6b219fec4c6e711a78fc9c97d3dc568aa6dd88ea3403ba79e22e02d0d`.
  Five scripted fake-transport cases and host-only preflight passed as ad-hoc
  checks, not a permanent suite result; the temporary test file was removed.
  This is a negative observation for this exact operation, not proof that the
  payload never executed and not a matched-negative result. RCP-35 subsequently
  retired v12 and its transfer-route variants; do not repeat the operation or
  send its negative. See RCP-34/RCP-35/C21.
- **Crypto callback route remains a hypothesis [I], not a payload justification.**
  Static GOT slots `0x41e339e4` and `0x41e33a2c` contain `0x41e3c7b4` and
  `0x41e38034`; the latter objects lie beyond the shipped file and are runtime
  storage. Functions `0x41e07fa4`/`0x41e08408` perform indirect calls through
  runtime method objects. No stage-1 write to those objects before a live
  post-corruption call, and no clean return, has been established. Do not send a
  callback payload on the current evidence.

---

## 1. Where this got to (one paragraph)

The sparse `FILL` primitive, full-wrap paint timing, and several transfer routes are
characterized. RCP-18 establishes a host-only alternate control transfer to the fixed allocator
sentinel `0x41e3c7a8`, but RCP-19 proves that this exact landing state does not chain to selected
code; physical execution remains unresolved. RCP-97 resolves X3 against the
odd-base host construction: it is invalid on ARMv7-A, while the separate aligned
sparse-epilogue host mechanism remains fixture-dependent. The fill begins at the sparse allocation and
the relevant full-wrap paint reaches the
candidate control-state band: store #14,456 / byte 57,820 occurs ~0.05 ms into the USB burst
(modelled — physical FILL start unmeasured, register A7), so
**"burst too short" is REFUTED**. The former scheduler-transfer theory is closed for the painted
TCB (C4), not a remaining near-complete step. Three block-size levers have been flashed:

| lever | `hdr[0x0C]` (blk_sz) | RAM-fill extent | device outcome | artifact sha256 (prefix) |
|-------|----------------------|-----------------|----------------|--------------------------|
| positive | `0xFFFFFFC1` | ~4 GiB (`&~3`) | **accepted**, then wedges (USB drop @ 55.9 s) | `e445f0eb…` |
| shrunkfill | `0x00100000` (1 MiB) | 1 MiB | **rejected** `sparse image write failure`, alive 10.0 s | `def4d450…` |
| 2miblever | `0x00200000` (2 MiB) | 2 MiB | **rejected** `sparse image write failure`, alive 10.0 s | `b25d3560…` |

**Execution is still unproved** (`physical_execution_proved=false`). Both small-lever runs remain
responsive and return `sparse image write failure`; the verified handler ordering places that
response after the RAM-fill loop. A1's internal-size-zero explanation is refuted. The lower chain
is now statically resolved and excludes deterministic size/alignment/current-GPT rejection, but
the actual runtime controller/status branch remains hidden by error collapse. The exact
three-instruction gate is independently [V].

---

## 2. Decisive findings (settled)

- **Paint timing / burst length:** the lr-slot store happens at fill byte 57,820 (store #14,456),
  ~0.05 ms into a 23.5 ms USB burst (64 GETSTATUS completions). The burst is long enough.
  (Timing modelled — physical FILL start unmeasured; register A7.)
- **Observed wedge signature [O/V]:** one transfer ~48.65 ms then timeouts; 126–132 GETSTATUS
  completions; `NO_OBSERVATION`. The v11 null control reproduced the signature.
- **Wedge cause A5 [I]:** the common interpretation is that the full-wrap fill reaches the DRAM
  edge rather than stage-2 executing. Payload independence supports but does not prove that cause.
- **RAM-fill extent = `hdr[0x0C] & ~3`** bytes from the alloc'd buffer `fp`. This is the lever.
- **Alloc wrap [V]:** `fp = alloc((blk_sz+0x3f) & ~0x3f, align=0x40)`. For
  `blk_sz=0xFFFFFFC1` the alloc size wraps to 0 and the computed fill extent is
  `0xFFFFFFC0`, crossing the mapped DRAM edge. The physical runs wedge, but identifying that
  crossing as their cause remains A5 **[I]**. Small levers allocate cleanly in the verified model.
- **Second allocator wrap [V]:** for `blk_sz=0xffffff81..0xffffffc0`, the sparse
  request rounds to `0xffffffc0`, then the allocator's later alignment addition
  wraps its internal block size to `0x0c`. A zero-block DONT_CARE chunk decouples
  this allocation arithmetic from both RAM FILL and storage callbacks and reaches
  the common free. At the current `0x41e50fe8` first-fit block, aligned-return
  metadata overwrites the split trailing free node; free derives a fixed write
  to `0x48454154`. This is a verified metadata-consumption path, not execution
  proof: the target is above the known DRAM edge and no physical fault behavior
  has been observed. Audited pre-parser state shapers do not move this target:
  the shipped free routine coalesces adjacent nodes, the unlock verifier and
  boot-mode buffer retain no allocation, natural block-I/O creates no bounce,
  and prior `singlebootloader` members restore the same first-fit geometry.
  Deferred work does not supply a verified steady-fastboot mutation either:
  a whole-image scan finds only the thread-exit direct call at `0x41e1a19e`,
  no absolute even/Thumb submitter pointer, and the worker calls the stored
  callback before freeing its `0x1c` item. Computed callers remain outside that
  bounded proof.
  Older models carrying freed 0x16c/0x180c blocks forward as independent holes
  were non-coalescing counterfactuals. Evidence:
  `verify_lidar_sparse_allocator_metadata_retarget.py` and
  `verify_lidar_preparser_heap_state_stability.py`, plus
  `verify_lidar_deferred_work_heap_mutation.py`.
- **Post-allocation malformed-exit shaper [V, host-only]:** the normal balanced
  alloc/free model does not cover every parser error. RAW `total_sz` mismatch at
  `0x41e1e298–0x41e1e2a4` returns through `0x41e1e132`, bypassing the common
  scratch free at `0x41e1e3b6`. A preceding valid FILL with `blk_sz=0x40` and
  `chunk_sz=0` writes `0x40` chosen repeated bytes into scratch but executes zero
  storage callbacks; a second RAW chunk declaring `total_sz=13` instead of 12
  then leaks the ordinary `0x8c` allocator block across parser return. This is a
  new persistent heap-state shaper and a new allocation/FILL/write decoupling
  construction. It does not yet identify a control-sensitive consumer, prove
  control transfer, or explain the lower rejection of nonzero-write small FILLs.
  Evidence: `verify_lidar_sparse_postalloc_leak_shaping.py` /
  `generated/lidar-sparse-postalloc-leak-shaping.json`.
- **Leak/metadata composition [V, host-only]:** ten of those persistent `0x8c`
  leaks move the first free block to `0x41e51560`. A following wrapped `0x0c`
  allocation has trailing node `0x41e5156c` and aligned return `0x41e51580`.
  In this unique residue of the 16-step alignment cycle, return metadata
  overwrites only the trailing node's size with `HEAP_MAGIC`; its next/prev
  links remain valid. The exact free insertion and successor coalescing complete
  without the former `0x48454154` derived write and leave a valid free node at
  `0x41e51560` with forged size `0x4845415c`. This is a new persistent,
  control-sensitive allocator mutation. It corrects the fixed-target conclusion
  only for this abnormal-leak state; the original balanced-state result remains
  valid. No non-stack control-transfer consumer has yet been identified, and
  physical execution remains unproved.  Evidence:
  `verify_lidar_sparse_leak_metadata_composition.py` /
  `generated/lidar-sparse-leak-metadata-composition.json`.
- **Forged-node split-header retarget [V, host-only]:** a later ordinary aligned
  allocation from the forged `0x41e51560` node can place its allocator-created
  trailing free-node header inside the fastboot stack without executing a FILL
  or lower storage callback. The reachable headers are the 512 addresses
  `0x41e5f1ec..0x41e671ac` congruent to `0x2c mod 0x40`; the first uses sparse
  `blk_sz=0xdc40`. Each header receives sentinel, sentinel, and the derived
  remaining size. This is an alternate allocator-metadata write primitive, not
  the C16 direct finite stack paint. It does not yet establish that an exact
  live control slot consumes one of those words, and none of the three written
  values is a direct executable Thumb target. Conversely, an ordinary finite
  FILL cannot corrupt its own trailing header: its minimum separation is
  `0x2c` bytes (`0x2c + align64(B) - (B & ~3)`). Control transfer and physical
  execution remain unproved. Evidence:
  `verify_lidar_forged_node_stack_metadata_targets.py` /
  `generated/lidar-forged-node-stack-metadata-targets.json`.
- **Exact live-frame consumption [V, host-only]:** the highest split header,
  `0x41e671ac` (`blk_sz=0x15c00`), lands exactly at the active sparse frame's
  saved-LR slot (`live_sp+0x64`). The allocator writes the fixed free-list
  sentinel `0x41e3c7a8` there. A valid zero-block DONT_CARE chunk performs no
  FILL and no lower write, reaches the common epilogue, restores that word into
  LR, then tail-calls `free`; `free` returns through the corrupted LR, so PC is
  transferred to `0x41e3c7a8` in ARM state. This establishes X1's requested
  alternate control-transfer mechanism without reopening C16. The target is
  fixed allocator data, not an attacker-selected executable or stage-2 entry;
  transfer to stage-2 and physical execution remain unproved. Evidence:
  `verify_lidar_forged_node_live_frame_intersection.py` /
  `generated/lidar-forged-node-live-frame-intersection.json`.
- **Fixed-sentinel execution bound [V, host-only]:** at the RCP-18 return,
  `free(fp)` has inserted the allocated extent immediately before the adjacent
  final split header and successor-coalesced it. Both words at allocator
  sentinel `0x41e3c7a8` therefore equal coalesced-node address `0x41e51560`.
  Decoded in ARM state, each word is `mvnmi r1,r0,ror #10`. The free wrapper's
  last flag-setting instruction is `subs r1,r0,#1` with the normal outer lock
  depth `r0=1`, giving N=0, Z=1, C=1, V=0; both MI instructions are skipped.
  Following zero-initialized allocator globals decode as `andeq r0,r0,r0` and
  execute without changing PC or flags. Thus this exact fixed-sentinel landing
  does not chain to executable or attacker-selected code. This is a bounded
  negative on the RCP-18 target state, not a retraction of the established
  transfer to the sentinel and not a closure of other allocator states.
  Evidence: `verify_lidar_fixed_sentinel_execution_bound.py` /
  `generated/lidar-fixed-sentinel-execution-bound.json`.
- **[V]** The complete wrapped-allocation residue cycle does not provide an
  alternative valid link word for the saved-LR split header. Across all 16
  residues produced by verified `0x8c` leaks followed by a wrapped `0x0c`
  allocation, eleven return to an ordinary sole-node state; residue 10 is the
  only valid overlap and forges size `0x4845415c` while retaining sentinel
  links. Residues 0/5/6/11 first write through fixed invalid targets
  `0x48454154` / `0x48454150` / `0x10` / `0x0c`. The documented ordinary
  split/retain-or-leak/free grammar also preserves one free node. This bounds
  that exact link-state route, not computed or asynchronous mutators outside
  the grammar. Evidence: `verify_lidar_wrapped_link_state_bound.py` /
  `generated/lidar-wrapped-link-state-bound.json`.
- **Thread-creation surface bound [V, host-only]:** the exact LK has four
  decoded direct calls to `thread_create`: deferred worker, bootstrap2,
  `mt_boot`, and fastboot. The one boot app walker also makes an indirect entry
  call, but its complete fixed descriptor table contains only one 16-byte
  entry, `mt_boot` (`0x41e2f524`: name `0x41e2d358`, entry `0x41e1c715`).
  Existing lifetime evidence already accounts for all four threads, so this
  closes the static app-descriptor/thread-creation candidate as an additional
  asynchronous allocator mutator during steady `flash:unlock`. Arbitrary
  computed callers outside decoded direct branches and this fixed descriptor
  table remain out of scope. No selected target or physical execution is
  established. Evidence: `verify_lidar_thread_create_surface.py` /
  `generated/lidar-thread-create-surface.json`.
- **Allocator-entry reference surface bound [V, host-only]:** an exhaustive
  halfword-aligned Thumb sweep of the exact LK finds 153 decoded direct control
  transfers into the six audited allocator entries: 52 `malloc`, 3 `memalign`,
  25 `calloc`, 67 public `free`, 3 allocation-core, and 3 free-core references.
  The shipped PIC literal-delta idiom and aligned absolute-word scan find zero
  allocator entry pointers. This closes allocator function-pointer tables and
  ordinary PIC materialisation as undocumented computed/asynchronous mutator
  sources; arbitrary runtime-computed targets, unaligned encoded data, and
  reachability/lifetime of individual direct callers remain out of scope. No
  selected target or physical execution is established. Evidence:
  `verify_lidar_allocator_reference_surface.py` /
  `generated/lidar-allocator-reference-surface.json`.
- **Strdup-helper caller lifetime bound [V, host-only]:** the exact helper at
  `0x41e1f432` has three decoded direct callers. The lookup/parser caller at
  `0x41e1378a` reaches a common `free` at `0x41e1385a` before its sole return.
  The boot callers at `0x41e1c7d6` and `0x41e1c808` pass their results to the
  retain wrapper at `0x41e1cc04`; `publish_getvar` stores each value pointer at
  node+8 and contains no free. These are balanced lookup storage and one-time
  retained boot publication, not a repeatable steady-fastboot allocator
  mutator. Runtime-computed helper targets remain out of scope. No selected
  target or physical execution is established. Evidence:
  `verify_lidar_strdup_caller_lifetime.py` /
  `generated/lidar-strdup-caller-lifetime.json`.
- **Ordering in the FILL handler:** RAM fill runs **first**, eMMC-write loop **second**. The positive
  run does not prove where control stopped. Under A5 **[I]**, the common wedge occurs during the
  full-wrap fill before the eMMC gate; without A5, only the static ordering is established.

- **Timer/event eligibility (static + exact allocator model):** the timer walk really calls
  `node[0x14]`, but no live timer node is painted during `flash:unlock`. The only persistent node is
  `0x41e4704c` (below paint); sleep/timed-wait timers are stack locals and no finite event timeout is
  armed in steady fastboot. Live event wait links are deferred worker `0x41e47084` and fastboot
  `0x41e50f90`, both below `0x41e51000`; mt_boot is not the owner of the USB event waits. Verified by
  `verify_lidar_timer_eligibility.py` / `generated/lidar-timer-eligibility.json`.

- **USB IRQ callback eligibility (static + corrected exact allocator model):** endpoint records are
  the fixed BSS range `0x41e3cc40–0x41e3ccd0`; the gadget callback object is static at `0x41e33728`;
  and both fastboot RX/TX submissions reuse the retained request at `0x41e50f68`, whose tail-called
  callback field is `0x41e50f70`. All are below paint start `0x41e51000`. This audit found and fixed
  one missing retained allocation in the geometry model: fastboot TCB is `0x41e50f84` and sparse's
  allocator block is `0x41e50fe8–0x41e51034`; the aligned sparse return remains `0x41e51000`.
  `mt_boot` has already returned and been cleaned at command time; its old TCB/stack addresses are
  free, and the first live painted allocation is fastboot's stack at `0x41e5f1ec`.
  Verified by `verify_lidar_usb_callback_eligibility.py` /
  `generated/lidar-usb-callback-eligibility.json`.

- **Retained live-object inventory (bounded composition):** a hash-pinned composition of the exact
  fastboot-init allocation replay with the timer/wait, USB-callback, active-stack, and sparse-free
  reports classifies 110 retained fastboot allocations. Of those, 109 end below paint start and the
  fastboot stack block (`0x41e5f1e0–0x41e671ec`) is the sole intersection. Its control-transfer lane
  is already closed by C16; the modeled live callback/wait fields are below paint and the sparse-free
  metadata effect targets `0x48454154`, above known DRAM. This is a bounded inventory, not an
  exhaustive proof against computed or otherwise unmodelled asynchronous objects, and it finds no
  new X1 mechanism. Evidence: `verify_lidar_painted_live_object_inventory.py` /
  `generated/lidar-painted-live-object-inventory.json`.

- **Active stack/data-abort eligibility (static + ARM exception semantics):** the FILL does paint the
  live fastboot stack and the sparse handler's dormant saved LR at live-SP+`0x64`, but the tight loop
  at `0x41e1e318–0x41e1e328` has no stack access and cannot reach the return epilogue during the
  computed full-wrap sweep. An IRQ pauses that same instruction stream, writes and restores a fresh frame,
  then returns before another FILL store can execute. **Conditional on A5 [I]**, a DRAM-edge data
  abort would enter on banked `sp_abt` at `0x41e192d0` and terminate at the IRQ-off loop
  `0x41e10042`; that statically verified route never consumes painted SVC-stack control state.
  This closes the transfer route but does not establish that the observed wedge took it. Verified
  by `verify_lidar_abort_stack_eligibility.py` /
  `generated/lidar-abort-stack-eligibility.json`.

---

## 3. Observed post-fill rejection and candidate eMMC-write size gate

The decoded flash-time writer is `cmd_flash_mmc_sparse_img` (file `0x2dfd4`, vaddr
`0x41e2dfd4`). The handler ordering, failure string, and exact gate encodings are independently
byte-pinned by `verify_lidar_sparse_gate_and_lever_placement.py`:

```
0x41e1e34e: bl   0x41e13bfc        ; block-write wrapper -> [blkdev+0x14]
0x41e1e358: cmp  r1, #0            ; vtable ret must be >= 0
0x41e1e35c: cmpeq r0, blk_sz       ; must have written EXACTLY blk_sz
            -> else "sparse image write failure" (string @ file 0x2e461)
```

- **A3 [V]:** the callback return is sign-extended; its high word must be nonnegative and its
  low word must equal `blk_sz` exactly.
- **A1 refuted:** `unlock partition size: 0` is a host-side warning, not LK's internal table size.
  The parser's start and selector getters require entry+4 nonzero before FILL, and the current
  stage-1 GPT defines `unlock` as a 10 MiB entry.
- **Lower chain [V]:** 0x41e3b170 -> 0x41e18905 -> 0x41e17a13 -> 0x41e16e30 ->
  0x41e15709. The small requests are sector-aligned, their buffer is 4-byte aligned, and they fit
  the GPT entry. A hash-pinned prior exact-unit read-only attestation establishes 0xe90000 USER
  sectors, so both requests are also within the device's physical USER capacity. The shipped
  selector maps selector 8 to USER access 0, but its return is discarded and no existing capture
  records the LK runtime card+4 capacity field or live `PARTITION_CONFIG`. Thus a true physical
  USER-capacity shortage is excluded, while stale/corrupt runtime state, a failed region switch,
  and later controller/FIFO/stop/status errors remain merged. Any such error collapses to -5 in
  the byte writer, so the existing device response cannot identify the concrete failing branch. A
  hash-pinned observability verifier proves that another unchanged passive fastboot run remains
  non-discriminating: region-selection errors are discarded, all later lower errors converge on
  the same sparse failure string, and the existing run records contain no lower state or code.
  Evidence: `verify_lidar_lower_write_discriminator_bound.py` /
  `generated/lidar-lower-write-discriminator-bound.json`, and
  `verify_lidar_existing_capacity_and_region_bound.py` /
  `generated/lidar-existing-capacity-and-region-bound.json`.

---

## 4. Reverse-engineered map (LK payload, base `0x41e00000`; vaddr = file_off + 0x41e00000)

### Sparse header / chunk layout (our artifact, 708 B)
- `[0x08]`=file_hdr_sz=28 · `[0x0A]`=chunk_hdr_sz=12 · **`[0x0C]`=blk_sz (the lever)** · `[0x10]`=total_blks=0 · `[0x14]`=total_chunks=1
- chunk hdr @ `0x1C`: type `0xCAC2` (RAW→FILL dispatch), `[0x20]`=1, `[0x24]`=16 (total_sz, validated), fill word @ `0x28` = `0x44FFF061`
- Editing `hdr[0x0C]` is safe against the boot-parser `umull` check (`hdr[0x10]=0` → product 0, always passes).

### Parser / writer call map
| vaddr | role |
|-------|------|
| `0x41e1e100` | sparse-image parser entry (clean decode to `0x41e1e286`) |
| `0x41e1e10a` | `bl 0x41e139c8` → **X_getter** (partition index by name; −1 ⇒ error) |
| `0x41e1e11a` | `bl 0x41e13a3c` → **base_getter** → 64-bit eMMC-write base, stored `[sp+0x10]` (`strd` @ `0x41e1e120`) |
| `0x41e1e152` | `bl 0x41e13a18` → **Z_getter** → `[sp+0x28]` |
| `0x41e1e15a` | `bl 0x41e13a94` → **W_getter** (span-checked @ `0x41e1e17e`; passes with total_blks=0) |
| `0x41e1e1fc` | `fp = alloc((blk_sz+0x3f)&~0x3f, 0x40)` |
| `0x41e1e19c` | chunk loop; dispatch `ip = type−0xCAC1`, jump table @ `0x41e1e288` (types `0xCAC1..0xCAC4`) |
| `0x41e1e2e0` | **FILL handler** (Thumb) |
| `0x41e1e270` | `mul sl, r1, r2` — chunk[4]=1 ⇒ `sl = blk_sz`; eMMC-write count = 1 for every lever |
| `0x41e1e2fe` | validate `total_sz == 16` |
| `0x41e1e314` | `bl 0x41e21b54` (generic restoring division) |
| `0x41e1e318–328` | **RAM fill** (`bic r1,r6,#3` extent; `FILL_STORE` @ `0x41e1e324`) — runs FIRST |
| `0x41e1e330–368` | **eMMC-write loop** — runs SECOND; the size gate above |
| `0x41e13bfc` | block-write wrapper: `bl 0x41e18e84` (blkdev), op at `[blkdev+0x14]`, r0 sign-extended into r1 |
| `0x41e18e84` | blkdev singleton getter — registered-device pointer cell `0x41e3b170` (`0x41e3b16c` is the retained fallback-buffer cell) |
| `0x41e18905` | byte writer; aligned `0x41e67200` small-lever buffer takes the direct sector-write path; lower error collapses to −5 |
| `0x41e17a13` | sector wrapper; calls region selector then `0x41e16e30`; lower nonzero becomes −1 sectors |
| `0x41e16e30` | controller dispatcher; start-capacity check, host chunking, controller/status handling |
| `0x41e15709` | concrete controller write callback installed through GOT cell `0x41e33b74` |
| `0x41e21b54` | division helper (generic restoring divide) |

### Partition-table getters (all operate on a 20-byte-entry table, ≤0x80 entries)
- **X_getter `0x41e139c8`:** scans entries, compares `entry[+0x10]` (name ptr) to the caller string via
  `0x41e1f4a8` (case-insensitive, len 0x40); returns matching index or −1.
- **Z_getter `0x41e13a18`:** requires `entry[X].field4 != 0`, then returns
  `entry[X].field8`; the wrapper forwards this value as the final block-write argument.
- **base_getter `0x41e13a3c`:** requires `entry[X].field4 != 0`, then computes
  `[blkdev→[8]→[0x14]] × entry[X].field0` = partition byte start.
- **W_getter `0x41e13a94`:** computes `[blkdev→[8]→[0x14]] × entry[X].field4` =
  partition byte size, used by the span check. `total_blks=0` makes that check compare against zero.

### Fastboot command table (vaddr strings)
`verify`, `dump`, `erase`, `signature`, `flash`, `oem relock`, `oem flags`, **`flash:unlock`**,
`flash:tucert`, `flash:tucode` (`flash:unlock` @ `0x41e27c3e`). **A4 is refuted for the current
flow:** stage 1 renames GPT entry 6 from `expdb` to `unlock` (LBAs 30720–51199, 10 MiB), and the
sparse parser resolves that GPT entry by name.

### Storage-driver strings of interest
`%s EMMC_PART_USER size = 0x%llx` (`0x41e2b1cf`), `No block device registered` (`0x41e2b947`),
`cmd_flash_mmc_sparse_img` (`0x41e2dfd4`).

---

## 5. Paint geometry and transfer-model limits

- **Full-wrap geometry [V]:** dst base `fp=0x41e51000`; paint lr slot `0x41e5f1dc`;
  MT_FRAME base `0x41e5f1b4`; DRAM edge `0x45000000`.
- **A2 refuted [V]:** the 1 MiB and 2 MiB aligned requests exceed the 0xe1f8 lower hole, so
  first-fit places both at the heap tail with `fp=0x41e67200`, above the live fastboot stack.
  The largest finite `blk_sz` fitting the lower hole is 0xe180; its fill ends 0x6c before the stack.
  Thus no non-wrapping single-field lever both allocates below and paints the live stack.
- **Normal-field decoupling bound [V]:** for `blk_sz=B`, allocation is
  `((B+0x3f) mod 2^32)&~0x3f`, FILL extent is `B&~3`, and each FILL write requests `B` bytes.
  `chunk_sz` changes callback repetition through a low-32-bit product but does not independently
  resize or relocate the allocation/FILL or alter per-callback write length. Multiple FILL chunks
  within one parser call reuse the same scratch base.
- **RAW retarget/decoupling [V, host-only]:** ordinary FILL coupling does not
  cover the sparse RAW path. With `blk_sz=0xffffffc1`, allocation wraps to a
  zero request; a one-block DONT_CARE advances the 64-bit byte offset, RAW
  `chunk_sz=0x08208200` gives low product/write length `0x200`, and a final
  DONT_CARE `chunk_sz=0xf7df7dff` restores the low-32-bit final block count to
  zero. No RAM FILL occurs. Against the current synthetic GPT this computes
  byte offset `0x100efffc1`, inside `userdata` and within attested USER
  capacity, rather than inside `unlock`. The destination is unaligned, so this
  establishes parser-level retargeting arithmetic—not physical write success,
  control transfer, or the cause of the rejected small FILLs. Evidence:
  `verify_lidar_sparse_raw_write_retarget.py` /
  `generated/lidar-sparse-raw-write-retarget.json`.
- **Sector-aligned RAW retarget [V, host-only]:** the unaligned destination above
  is not an inherent RAW limitation. With `blk_sz=1`, allocation requests only
  `0x40`; no FILL executes; a DONT_CARE count `0xa00000` advances from the
  synthetic `unlock` start to its exact end; RAW count `0x200` requests one
  512-byte callback at aligned offset `0x1900000`, the `misc` partition start;
  and final DONT_CARE count `0xff5ffe00` restores the low-32-bit block count to
  zero. Static lower-path analysis now also derives the RAW source pointer as
  `0x44fff034`, so the byte writer takes its direct path (no bounce), converts
  the request to one sector at USER LBA `0xc800`, and reaches the sector wrapper
  and dispatcher without a deterministic parser-span, alignment, GPT-boundary,
  or exact-unit capacity rejection. The lower writer does not re-enforce the
  nominal `unlock` GPT boundary. This remains host-only: live card/region and
  controller/FIFO/stop/status outcomes are uncaptured, physical acceptance and
  control transfer are unproved, and it does not explain the rejected small
  FILLs. No destructive device operation is justified. Evidence:
  `verify_lidar_sparse_raw_aligned_retarget.py` /
  `generated/lidar-sparse-raw-aligned-retarget.json`, plus
  `verify_lidar_sparse_raw_aligned_lower_path.py` /
  `generated/lidar-sparse-raw-aligned-lower-path.json`.
- **Non-FILL retarget [V, bounded]:** from the original balanced first-fit state,
  the allocator-wrap/DONT_CARE construction separates allocation arithmetic from
  FILL/write activity but has the fixed out-of-range target `0x48454154`. The
  audited unlock-verifier, boot-buffer, natural block-I/O, and successful prior-
  member sequences restore that state. The separately verified malformed-exit
  leak shaper now supplies documented new evidence outside those balanced
  sequences: after exactly ten ordinary leaks, the same wrapped allocation/free
  produces a valid forged-size free node instead of the fixed out-of-range write.
  This does not reopen any C1–C19 control-transfer route and is not device-test
  eligible; the next question is which non-stack consumer, if any, can use the
  forged allocator state.
- **Cross-invocation placement bound [V]:** `singlebootloader` can process up to five independent
  child members, but the audited raw/sparse sequence does not create a surviving lower-address
  hole. A successful sparse child frees its scratch before the next member; raw writes use the
  aligned member pointer with a 0x200-rounded length; any name-preprocessing read bounce is freed
  on both success and error. A later sparse child therefore retains the same lower-hole geometry,
  whose largest finite fill still ends 0x6c before the live fastboot stack. Evidence:
  `verify_lidar_singlebootloader_cross_invocation.py` /
  `generated/lidar-singlebootloader-cross-invocation.json`. This bounded claim
  remains valid for its audited successful-child sequence; the separately
  verified malformed post-allocation parser exit above is an abnormal path that
  bypasses the common free and was outside that sequence.
- **X3 resolved for ARMv7-A semantics [V host/static; physical fault unobserved]:** RCP-97 pins
  ARM DDI 0406B Table A3-2 and the LK's SCTLR.A=1 startup. Every LDM form faults on a failed
  word-alignment check for either SCTLR.A value. Raw Unicorn accepts the odd `0x44FFF061` base,
  but the explicit guard rejects it under both A values and preserves aligned ARM/Thumb controls.
  The self-framing path is therefore retained only as an emulator-fidelity false positive, not
  as physical eligibility; see `generated/lidar-x3-alignment-fidelity.json`.
- The old persistent marker payload is retained as historical design evidence only. Current
  execution-proof iteration is RAM-only, and marker readback would require unavailable BROM/test
  point access (C10/C11).

---

## 6. Open questions / next steps (ranked)

**Current ranking from RCP-97 (supersedes conflicting older items below):**
1. Validate or replace the hand-seeded LK runtime heap/frame/peripheral fixture
   with exact-unit runtime evidence; static Ghidra snapshots and preloader SRAM
   captures do not satisfy this gate.
2. Keep the aligned sparse-epilogue mechanism host-only until that fixture and a
   discriminating observation channel are validated. Do not retry the odd-base
   LDM construction, fixed-sentinel chain, or other closed routes unchanged.
3. Treat physical execution, clean return, reset cause, and recovery as unproved;
   USB timeout/disconnect timing is not an execution oracle.

1. **Seek target selection outside the bounded ordinary allocator grammar.**
   RCP-18 transfers to fixed sentinel `0x41e3c7a8`; RCP-19 bounds execution from
   that exact sentinel state, and RCP-20 exhausts the 16 wrapped-overlap residues
   plus ordinary sole-node split/retain-or-leak/free transitions without finding
   an alternative valid link. RCP-21 also closes the complete static app-thread
   descriptor surface as a new steady-fastboot allocator mutator. RCP-22 further
   excludes allocator function-pointer tables and the shipped PIC-address idiom;
   all 153 decoded allocator-entry references are direct. RCP-23 additionally
   classifies all three decoded callers of the exact strdup-like allocation
   helper as either balanced lookup storage or one-time retained boot values.
   RCP-24 classifies the eight storage-family sites as retained partition/
   filesystem initialization state; their sole repeat path is the already-visible
   flash-dispatch branch guarded by three exact special-partition names, not
   steady `flash:unlock`.
   Continue with a different still-unclassified direct caller family, or a truly
   runtime-computed mutator outside those bounds. Do not retry the bounded
   residue/sentinel/thread-descriptor/pointer-table paths,
   and preserve C1–C19 unless new evidence satisfies the reopen policy.
2. **Obtain new lower-state evidence before another small-write device test.** The exact-unit USER
   capacity has been recovered and excludes a physical USER-capacity shortage, but the existing
   passive fastboot transcript is verified non-discriminating and no LK runtime card+4 /
   `PARTITION_CONFIG` capture was recovered. Any physical follow-up needs separately authorized
   instrumentation that records that state or the first lower nonzero code.
3. **Search only outside the closed audited consumers.** Normal balanced
   pre-parser/transient paths still leave the allocator-metadata target fixed out
   of range, but the abnormal post-allocation exit now supplies a verified
   persistent mutation. Continue X1 by composing that mutation with a different
   control-sensitive consumer; do not assume a scheduler tick can select painted
   state.
4. **Recover the listed unread artifacts** where that can be done host-only. RAM-only
   positive-oracle evidence remains the physical proof requirement; disconnect/reset is not proof.

### Not yet recovered / still unverified
- Whether a real device IRQ fires during a small-lever fill (`live_scheduler_proved=false`).
  The V9 canary's historical suggestion that the painted TCB might never be
  schedulable is **superseded as physical evidence**: its unchanged USB wedge is
  non-discriminating `NO_OBSERVATION`. Eligibility closure for the documented
  painted-`mt_boot` route rests on the static lifetime/allocator model and the
  bounded RCP-35 host A/B, not on that physical canary.
- Whether the common wedge is the DRAM-edge fill fault rather than stage-2 (A5 [I]).
- product-oracle-v11-null-control result.json contents; negative.bin header; rodata dump; images/lidar/lk_a.bin.

---

## 7. Harness & artifacts

- Build: `build_persistent_stage2.py`; run: `run_persistent_stage2.py <stage>` (POSITIONAL arg; stages
  `positive` / `negative` / `shrunkfill` / `2miblever`). Both small-lever preflights PASSED.
- `run_persistent_stage2.py` was patched (not rebuilt) to add the `shrunkfill` and `2miblever` STAGES entries.
- Generated artifacts in `generated/`: `sparse-stage2-persistent-positive{,-negative,-shrunkfill,-2miblever}.bin`.
- Device runs in `device-runs/<timestamp>-<stage>/result.json`; ledgers `device-runs/v10-hijack-*-ledger.jsonl`.
- RE scratch outputs (disasm dumps) in `~/.hermes/cache/scratch/`: `parser_disasm.txt`, `fillhandler.txt`,
  `chunkloop.txt`, `divemmc.txt`, `wbase.txt`, `ground.txt`, `reground.txt`, `sparse_hdr_dump.txt`.
- Capstone venv: `workspace/.venv-re/bin/python3`. Working binary:
  `../rea-analysis/lidar2022-lk-payload.bin`.

## Synchronization checkpoint (2026-12-18, added under RCP-65) — this file now reflects RCP-36..RCP-64

- Authoritative log: RESEARCH-REGISTER.md (2357 lines, SHA-256 18f54654f1c6a401bf27c23a8a374ffc53b1f498a71952d4be19d0f5a405ff50 at sync time). This file previously had zero RCP mentions; this section closes that documentation gap.  [RCP-69 supersession (deleg_be3eef17 finding 2): the pre-sync file contained 24 RCP mentions (backup EXEC-PROOF-STATUS.md.bak-rcp65 sha c835e9d5...46c2 verified); this historical zero-mention statement is SUPERSEDED [V]].
- Latest verdicts: RCP-63 (disas_g_field_writers_v35.py host-only re-run) = RCP-63_G_FIELD_PROVENANCE_PARTIALLY_UNRESOLVED. RCP-64 = independent read-only review deleg_4b153fbe verdict PASS_WITH_FINDINGS — the first non-FAIL review after three consecutive FAILs; 69/69 cited SHA-256 digests matched on-disk artifacts with zero hash mismatches; two nonblocking documentation findings corrected in place with original text preserved.
- Confirmed fixed by RCP-63 and the review: Thumb PC-alignment source values 0x41e18ba9 / 0x41e18905 / 0x41e188ad; T2_callers_of_sink lists 7 callers including the pinned bl at 0x41e1e34e; T2_callers_of_precb lists 16; T8 per-field provenance table (B+0x14 static image pointer, B+0x18 two writers, B+0x8 source unknown, B+0x4 stack_load, B+0x0 immediate 1).
- Boundaries (unchanged): physical_execution_proved=false; control_transfer_proved=host-emulation-only; attacker control of *(G)=0x41e3b170 or of any B-struct field is NOT established; B+0xC=0x41e3af54 (pre-callback blx target) writer still unlocated; no device probe is justified today; v12 remains RETIRED.
- Open items: (1) B+0xC writer location via an image-wide store-effective-address solve — host-only, authorized by user message 2026-12-18, execution pending; (2) evidence regeneration beyond that solve requires explicit per-run authorization (RCP-60 precedent).


## Addendum 2026-12-18 — RCP-66/67/68 sync (host-only)

- RCP-66: v36 image-wide backward store-EA solve ran host-only exit=0; verdict BPLUS0C_WRITER_NOT_FOUND_IMAGE_WIDE_SOLVE_SCOPED was recorded, then INVALIDATED by a positive-control diagnostic and marked SUPERSEDED in place in RCP-67 (original preserved).
- RCP-67: the positive control proved v36 mis-resolved the base register at known B-field writers (r0 traced to 0x41e17d44 instead of B=0x41e3af48). Standing rule adopted: validate zero-hit/negative results with positive controls BEFORE recording.
- RCP-68: v37 forward-dataflow solve (script SHA-256 60eb9242…14ba1c8) ran host-only exit=0 with instruction pins 8/8, arithmetic pins 5/5, positive control 8/8 PASSED; verdict BPLUS0C_WRITER_NOT_FOUND_IMAGE_WIDE_FORWARD_SOLVE_SCOPED — a positive-control-validated scoped negative [I]. The B+0xC (0x41e3af54) writer remains unlocated; r0=B at the 0x41e17d42..0x41e17d52 cluster independently confirmed by literal+pc arithmetic (literal 0x23204 @0x41e17da0 → 0x41e3af48).
- Status unchanged: physical_execution_proved=false; control_transfer_proved=host-emulation-only; no device/USB/storage operation attempted or authorized. RESEARCH-REGISTER.md post-RCP-68 SHA-256 37377d353959f9bc52e5fd502503580784775fed7f5689092cf27b364add86d7 (2404 lines).
## Addendum 2026-12-18 — RCP-69 review sync (host-only)

- deleg_be3eef17 (independent read-only review of RCP-64..RCP-68): PASS_WITH_FINDINGS — 19 digests checked, 0 hash mismatches, 0 blocking findings, 4 nonblocking documentation findings; recorded as RCP-69 in RESEARCH-REGISTER.md.
- Supersession (review finding 2): historical statements that this file previously had zero RCP mentions and that each run requires per-run authorization are SUPERSEDED — the pre-sync backup contained 24 RCP mentions, and the autonomy grant recorded in RCP-65 governs host-only basic checks and tests. Original lines preserved; bracketed in-place annotations applied where anchors were unique.
- Status unchanged: physical_execution_proved=false; control_transfer_proved=host-emulation-only; no device/USB/storage operation attempted or authorized.


---

### RCP-70 Addendum (2026-12-18T09:45:00Z)
Host-only probe resolved two open items from RCP-68:
1. **B+0x08 stored source**: r7 = 0x70*(arg0-1) + 0x41e3af68 — a computed structure pointer, not attacker-controlled. v37 'unk' was an unhandled `mla` model limitation.
2. **Suspect store 0x41e18e9e**: writes constant 1 to **G (double-indirect through *G). NOT a B+0x00/B-struct writer. RCP-68 suspicion confirmed correct.

Register post-SHA: see RESEARCH-REGISTER.md RCP-70 entry.
physical_execution_proved=false — unchanged. No device operation attempted.


---

### RCP-71 Addendum (2026-12-18T10:10:05Z)
Host-only multi-method census of B+0xC (0x41e3af54) writer question:
1. **ZERO writers found image-wide** for B+0xC across three independent detection methods (literal-pool+add-pc, raw word scan, movw/movt scan, register-dataflow census). Positive controls confirm B and G references are detectable.
2. **B-struct access map complete**: offsets +0x00, +0x04, +0x08, +0x10, +0x14, +0x18 have writers; +0x0C is read as a callback pointer by precb (0x41e18e84) via the *G chain (*G=B) but has NO writer.
3. **Call chain mapped**: funcA (1 caller @0x41e0f940) → writes B fields → calls gwr → sets *G=B → precb (16 callers) reads *G=B, loads B+0x0C as callback pointer, guarded by cbz.
4. B+0xC appears to be a read-but-never-written struct field — likely always null at runtime, causing the cbz guard to skip the callback.

Register post-SHA: see RESEARCH-REGISTER.md RCP-71 entry.
physical_execution_proved=false — unchanged. No device operation attempted.

---

### RCP-72 Addendum (2026-12-18T10:28:56Z)
Host-only probes closed out the B/G callback chain as an execution route:
1. **B, G, B+0xC and the 0x41e3af68 array are all in BSS** (beyond file EOF 0x41e33c90) — zero-initialized at boot; no initial values in the image.
2. **The *G chain has exactly one writer** (gwr sets *G=B @0x41e18e2a) **and one indirect call** (precb blx via B+0x0C) — B+0x0C has no writer, so that call path is dead.
3. **gwr B+0x10/+0x14/+0x18 callbacks are fixed stock pointers** (0x41e18ba9 / 0x41e18905 / 0x41e188ad); none of the 625 image-wide blx sites loads from a B-struct field.
4. **Conclusion [I]:** the B/G chain offers no attacker-controlled control transfer. Execution research pivots to the sparse-write corruption primitive (FILL write range vs live targets).

Register post-SHA: see RESEARCH-REGISTER.md RCP-72 entry.
physical_execution_proved=false — unchanged. No device operation attempted.

---

### RCP-73 Addendum (2026-12-18T10:34:53Z)
Host-only census of the crypto/GOT callback route:
1. GOT1 `0x41e339e4` -> *GOT1 = `0x41e3c7b4` (BSS); GOT2 `0x41e33a2c` -> `0x41e38034` (BSS). 19/7 reference sites; positive controls pass.
2. LIVE indirect-call chain: consumers deref *GOT1 and blx through struct fields at +8/+0x10 (`blx` @`0x41e07fbe`, @`0x41e07fce`, @`0x41e0800e`).
3. No direct refs to the target structs; `0x41e3c7b4` = heap_struct+0x14 - overlaps the allocator metadata region (open question).
4. All components lie BELOW heap_base `0x41e4706c` -> unreachable by direct sparse FILL; only a dereferenced (unlink) write could reach them. UNVERIFIED, not claimed.
Next: allocator free/unlink disassembly (write arithmetic + integrity checks) + runtime-writer census of the GOT slots and *GOT1 struct fields.
`physical_execution_proved=false` - unchanged. No device operation attempted.

---

### RCP-74 Addendum (2026-12-18T10:49:31Z)
Host-only mapping of the allocator free/alloc write arithmetic:
1. GOT slots are load-only at runtime (19/7 loads, 0 stores); their BSS targets sit below heap_base.
2. free() (0x41e1eaa8, 61 callers including sparse bounce frees) and the alloc core (0x41e1e9ac) perform unlink-style dereferenced writes whose address AND value both derive from chunk link fields at +0/+4 (insert, forward/backward coalesce, malloc removal).
3. No pointer-integrity checks guard these writes - only ordering/adjacency/size arithmetic.
4. Conclusion [I]: corrupted free-chunk links would give a write-what-where; whether the sparse FILL can overflow into a free chunk header (gates 0x41e1e34e/358/35c, 0x41e18a60, 0x41e13bfc) is the decisive open question - next probe disassembles those gates.
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-75 Addendum (2026-12-18T10:51:54Z)
Host-only mapping of the sparse storage-write path:
1. Allocation ((blk_sz+0x3f) and ~0x3f, align 0x40) at 0x41e1e1fc; per-chunk sink call at 0x41e1e34e with 64-bit offset accumulation (umlal); exact-length gate at 0x41e1e358/35c (return high word 0 and low word == blk_sz).
2. The sink 0x41e13bfc reaches the storage write callback through the *G chain: precb returns *G=B, then blx *(B+0x14) at 0x41e13c16 - B+0x14 holds the fixed stock routine 0x41e18905 (written by gwr at init). This blx is register-borne, invisible to the RCP-72 pc-relative census; target value fixed, not attacker-controlled.
3. Write routine 0x41e18905 reads B+0x08/B+0x04, does 64-bit offset division (0x41e21c98), bounce-alloc via 0x41e188b4, memcpy via 0x41e1f228 with computed length - full length arithmetic open.
4. Decisive open question [I]: is the RAM FILL pattern-write bounded by the allocation? If not (wrapping blk_sz), heap overflow into chunk headers then allocator dereferenced writes (RCP-74). Next probe: chunk loop 0x41e1e244..0x41e1e330 plus callback length arithmetic.
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-76 Addendum (2026-12-18T10:54:21Z)
Host-only mapping of the sparse FILL datapath:
1. FILL pattern-write loop 0x41e1e318..0x41e1e328 fills the memalign buffer with the attacker chunk first word up to fp+(blk_sz & ~3); allocation request is (blk_sz+0x3f)&~0x3f at 0x41e1e1fc.
2. Wrap values (blk_sz 0xffffffc1/0xfffffffe) give request 0 with ~4 GiB fill bound - heap-overflow candidate [I]; allocator minimum-chunk simulation runs in the next probe. (0xffffffc1 is the already-tested positive lever, NO_OBSERVATION; no device operation proposed.)
3. Storage-path blx targets pinned to in-file words via the r5=0x41e338f8 table: array+0x64=*(0x41e33a5c), array+0x68=*(0x41e33944), B+0x18=*(0x41e33908) (funcA writes B+0x18 before gwr, so gwr conditional write is skipped). Fixed stock values; no attacker control.
4. Bounce-buffer memcpy length arithmetic (sector count via 64-bit divide 0x41e21c98) remains open - next probe maps it.
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-77 Addendum (2026-12-18T10:59:43Z)
Host-only sweep-mechanics mapping for wrap blk_sz FILL:
1. Wrap values (0xffffffc1/0xfffffffe) give memalign request 0 (simulated chunk 0x4c, usable 0x40) vs ~4 GiB fill bound - heap-overflow candidate [I].
2. FILL loop 0x41e1e318..0x41e1e328 paints [fp,2^32) plus [0,terminator) every 4 bytes until an unmapped-page fault; from fp=0x41e51000 the path covers the fastboot stack (14459 words) and all five pinned saved-PC/LR slots, reaching the verifiers' DRAM edge 0x45000000 after 13024256 words. Fault point depends on device MMU layout - OPEN.
3. Chunk jump table resolved (base 0x41e1e288): RAW 0x41e1e299, FILL 0x41e1e2e1, DONT_CARE 0x41e1e22f, CRC32 0x41e1e36b. Exception vectors pinned (data abort 0x41e192ec, IRQ 0x41e1930c); handler-path analysis next.
4. Storage-path blx targets are fixed in-image words (0x41e179eb / 0x41e17a13 / 0x41e17a3b).
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-78 Addendum (2026-12-18T11:03:07Z)
Host-only exception-handler mapping:
1. Vectors pinned (IRQ 0x41e1930c, dabt 0x41e192ec, FIQ 0x41e1936c); abort/SWI/undef stubs branch to ARM trampolines 0x41e22040/60/70/78 then self-loop - C16 dead-loop termination confirmed at stub level.
2. IRQ handler switches to SVC mode (msr cpsr_c,#0xd3), pushes the frame on the CURRENT thread stack, calls dispatch blx #0x41e0fe50, and branches to reschedule trampoline 0x41e22098 on nonzero return - IRQ-during-sweep can invoke a context switch on the painted fastboot stack [I].
3. Scheduler head + switch stub mapped (save slot TCB+0x2c, restore via 0x41e22090).
4. Sweep offsets from fp=0x41e51000: fastboot stack at word 14459, saved-PC/LR slots at words 22496-22647.
Next probe: ARM-mode trampoline disassembly, IRQ dispatch call targets, cpsid/cpsie scan, timer eligibility.
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-79 Addendum (2026-12-18T11:04:07Z)
Host-only IRQ/trampoline/timer mapping:
1. Trampolines are literal-pool indirect branches (ldr pc,[pc,#-4]); exact targets need literal pool reads.
2. IRQ dispatch at 0x41e0fe50 handles IDs 0xa4/0x68/0x6e/0x6f; blx r3 at 0x41e0ff4c untraced.
3. Only 2 cpsid/cpsie image-wide; IRQs not explicitly masked during FILL parsing.
4. Timer eligibility: NO timed wait armed in steady fastboot; sole periodic timer (5000ms) below paint; fastboot TCB+wait links below paint. Timer IRQs should not fire mid-sweep [V].
5. Context switch: SAVE writes SP to TCB+0x2c (fastboot: 0x41e50fb0, below paint); RESTORE reads SP from TCB+0x2c then pops from the painted stack [V]. Restore-from-painted-stack is the critical consumption point [I].
Next: trampoline literal pools, restore path disassembly, GIC enable state.
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-80 Addendum (2026-12-18T11:05:39Z)
Host-only trampoline/reschedule mapping:
1. Trampoline literals resolved: SWI->0x41e19678, undef->0x41e1968c, dabt->0x41e196a0, pabt->0x41e196b4, resched->0x41e1a294 (tick handler).
2. Reschedule chain pinned: IRQ dispatch nonzero -> 0x41e22098 -> tick 0x41e1a294 -> scheduler 0x41e19fd0 -> switch stub 0x41e19b14 -> ARM restore at 0x41e22094 (after Thumb bx-pc stubs at 0x41e22080/88/90).
3. Previous 0x41e18efc decode was literal-pool data, not code - void; restore sequence to be re-derived from 0x41e22094.
4. IRQ dispatch blx r3 at 0x41e0ff4c is a handler-table deref (r0 = literal+pc); target read by next probe.
Conclusion [I]: mid-sweep consumption chain pinned except the final restore pop and the hardware IRQ sources during steady fastboot.
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-81 Addendum (2026-12-18T11:07:30Z)
Host-only context-switch restore mapping:
1. Restore routine at 0x41e18efc (ARM): saves current context to current stack, loads r1=*(chosen TCB+0x2c), restores r4-r11/ip/sp/lr from [r1], then bx lr. LR is popped from the chosen thread's stack.
2. PC control point: if fastboot stack is painted by wrap-blk_sz sweep and fastboot is chosen by scheduler, restored LR = pattern word -> bx lr -> PC control [I].
3. Full chain pinned: sweep -> IRQ -> dispatch -> tick 0x41e1a294 -> scheduler 0x41e19fd0 -> switch stub 0x41e19b14 -> restore 0x41e18efc -> bx lr.
4. IRQ dispatch blx target (0x41e0ff4c) reads from BSS 0x41e3925c - runtime-populated handler table, not statically resolvable.
5. Open gates: (a) hardware IRQ sources during steady fastboot, (b) MMU fault point of sweep.
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-82 Addendum (2026-12-18T11:08:16Z)
Host-only hardware IRQ source mapping:
1. 36 arch_irq_enable/disable call sites; none in sparse parser path. IRQ state during FILL is inherited from fastboot thread.
2. No MMIO addresses via movw/movt scan - interrupt controller base loaded differently.
3. Tick handler + fastboot loop mapped. Fastboot blocks on event_wait (0x41e19e44) at 0x41e1cdda between commands.
4. IRQ dispatch blx target is BSS-runtime-populated handler table (0x41e3925c).
Conclusion [I]: mid-sweep IRQ question reduces to interrupt controller enable state during fastboot + whether USB or other hardware IRQs can fire during the sweep window.
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-83 Addendum (2026-12-18T12:08:13Z)
Host-only interrupt-subsystem mapping (probes: probe_irq_controller.py, probe_mmio_usb_irq.py, probe_gic_init.py):
1. Exception vectors confirmed at image base (ARM mode): IRQ b 0x41e1930c, FIQ b 0x41e1936c, data-abort b 0x41e192ec.
2. MMIO blocks identified: 0x10008000, 0x10310000, 0x10320000, 0x11007000 (+ 0x11005000/0x11006000/0x11009000/0x1100a000/0x1100b000), 0x10005000, 0x10007000, 0x11100010+, syscon 0x10000054/0x10001080. Peripheral-function attribution is [I].
3. Controller init writes at 0x41e0fd88-0x41e0fe36: 0 to 0x10310000; loops storing 0 / 0x01010101 / 0xa0a0a0a0 / 0xffffffff through bases 0x10310c00 / 0x10310800 / 0x10310400 / 0x10310180; r3 (unresolved) to 0x10310180..0x1031019c; writes to 0x10320004 and 0x10320010. GICv2 register-name attribution is [I], inferred from offsets.
4. IRQ dispatch 0x41e0fe50 reads ID from 0x1032000c; handlers: 0xa4 -> 0x41e0ff0c, 0x68 -> 0x41e12f20 (0x41e12xxx peripheral-driver region), 0x6e/0x6f -> 0x41e17dc4. Handler 0x41e0ff0c calls an indirect pointer from BSS 0x41e3925c (blx r3 at 0x41e0ff4c), then helper 0x41e0ff00 writes 0xa4 to 0x10320010 and branches to 0x41e22088.
5. Decisive open question: which IRQs are enabled post-init during fastboot FILL processing. Next: map post-init writes to 0x10310100+ and attribute them to drivers.
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-84 Addendum (2026-12-18T12:12:56Z)
Host-only interrupt-enable census (probe_irq_enable_map.py):
1. Pc-relative literal scan of 0x10310100-0x10310200 found exactly one write - the RCP-83 init-time store at 0x41e0fe1c -> 0x10310180. Zero post-init enable writes by this method (the probe single enable-classified hit is a range-overlap artifact of that same write).
2. No literal-based enable of dispatched IRQs 0x68/0xa4/0x6e/0x6f.
3. New decisive object: arithmetic IRQ-number-to-address sequence at 0x41e0fe82 (add.w #0x4080000, add.w #0x188, lsls #2; bit index r4=irq&0x1f; r1 set/clear selector; ldr read at 0x41e0fe9c) - consistent [I] with a read-modify-write mask/unmask helper based at 0x10200000, invisible to the literal census; words/callers unverified, misalignment possible.
Conclusion [I]: runtime IRQ enable state unresolved; helper raw words + callers + argument values are the next probe.
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-85 Addendum (2026-12-18T12:18:33Z)
Host-only recovery and arithmetic resolution of the persisted IRQ-helper probe (script SHA-256 `7234f4d4098b8bb0f165d4b46780bf1bf34787d163df829cd8d5298920d45097`; output SHA-256 `ecbad0354976b07f072ba6d20a1b5bcebf7c9c2bc94e3b17349fe1b380981f00`):
1. The probe's `helper_callers_count=11` spans four helpers, not one unmask helper. Literal-pool words at `0x41e0fee0` and `0x41e0fefc` are data, despite appearing as instructions in the linear listing [V].
2. Helper `0x41e0fee4` uses literal `0x040c4040` at `0x41e0fefc`, computes `(literal+(irq>>5))<<2`, and stores `1<<(irq&0x1f)`, giving base `0x10310100` [V]. Persisted contexts record IRQ `0xa4` at `0x41e0ffd4` -> `0x10310114`/value `0x10`, and IRQ `0x68` at `0x41e13286` -> `0x1031010c`/value `0x100` [V artifact; I reachability]. GIC register-name attribution remains [I].
3. Helper `0x41e0feb4` uses literal `0x040c4300`, giving base `0x10310c00` and a two-bit config read/modify/write [V/I]. Helper `0x41e0fe82` remains a separate set/clear path based at `0x10200620`; its `0x10200000`-block attribution is unresolved [I].
Conclusion [I]: RCP-84's literal-method negative is refined by static enable-write candidates for dispatched IRQs `0x68` and `0xa4`. Init execution, persistence into fastboot, actual IRQ delivery, scheduler selection, and physical execution remain unproved. Research no-new-evidence streak: 0.
A targeted follow-up script (SHA-256 `03e8369de951f24f9e4560c7aea156234d26afd37fb876b24cad23d69c269b2e`) was not executed because the approval callback denied Python/general binary commands; it is not evidence. Next: targeted byte validation, containing-function caller mapping, later-disable census, and matched host A/B. No device operation proposed or authorized.
Register pre-SHA `8346f01a14e23447b32c79cfa4003e6cb6b52c503f45166b531c0d68e64c608e`; status pre-SHA `c93308a84e7c1ed454b579c8093ccadb2b6af49e12898e71f7c2c533f5841c69`; post-SHAs recorded in the recording result. Backups `.bak-rcp85` match those pre-SHAs and were read-back verified.
physical_execution_proved=false; control_transfer_proved=host-emulation-only - unchanged. No device operation attempted.

---

### RCP-86 Addendum (2026-12-18T12:19:53Z)
Host-only cross-artifact confirmation (evidence `probe_gic_init_out.json` SHA-256 `2b9270cdd132bb7d27b0edaf30582a4c9c958637b351c014a9450cc409024207`; `probe_mmio_usb_irq_out.json` SHA-256 `74a6c2980421e8ea100e9de7d55ff0025ff40ab748456f74bdfc82603c7a9ce4`):
1. The persisted GIC init sequence independently records entry `0x41e0ff76`, `movs r4,#0` at `0x41e0ff7e`, calls at `0x41e0ffa2/aa/d4`, and return at `0x41e0ffdc` [V]. Thus `0x41e0ffaa` has selector zero and takes the OR path with mask `0x10` at `0x10200630`; peripheral attribution remains [I].
2. Both artifacts independently record `0x41e0ffd4: bl #0x41e0fee4` [V]. With RCP-85 arithmetic this confirms the static IRQ `0xa4` enable candidate -> `0x10310114`/value `0x10`; it is not runtime proof or independent review.
3. Scoped anchor searches found no containing caller for `0x41e0ff76` or `0x41e130fc` and no second artifact for USB call `0x41e13286`. Known-anchor positive controls were detected, but this remains UNRESOLVED, not a bounded no-caller negative [I].
Conclusion [I]: the `0xa4` static init/enable candidate is strengthened; USB `0x68` remains single-artifact. Init execution, enable persistence, IRQ delivery, scheduler selection, and physical execution remain unproved. Research no-new-evidence streak: 0.
No new probe executed; Python/general binary commands were denied. Next: targeted byte validation, containing-caller maps, later-disable census, and matched host A/B. No device operation proposed or authorized.
Register pre-SHA `1aaf99255302c8a704a457902de0684873ec6165762df9ba03acc0f29f7fb969`; status pre-SHA `0fc2d0ee14f98ca3a83e515cec1477191bbe5312e47dfa8aa0ba3b1d4a41453e`; post-SHAs recorded in the recording result. Backups `.bak-rcp86` match those pre-SHAs and were read-back verified.
physical_execution_proved=false; control_transfer_proved=host-emulation-only - unchanged. No device operation attempted.

---

### RCP-87 Addendum (2026-12-18T12:24:04Z)
Host-only raw Thumb call census (source `probe_irq_raw_call_census.ts` SHA-256 `44795d52888a3e763ed88f12ebdb008a11624e4e4b5b8daf00cf747a7111bc1a`; output `probe_irq_raw_call_census_out.json` SHA-256 `2e1cf44fc8f1bbce89fbd92b672ddcdda5fba65242800d512e233b0cb535aff3`):
1. Fourteen known-site decoder controls passed after correcting the check's BLX PC alignment; 3,915 raw BL/BLX-immediate candidates were decoded [V].
2. The four IRQ-helper targets have exactly the same eleven raw call candidates as the persisted helper artifact; exact bytes and arithmetic are persisted [V raw artifact]. This is not a bounded negative for other disable-write methods [I].
3. New raw candidates `0x41e1c904 -> 0x41e130fc` and `0x41e162b4 -> 0x41e17e08` require targeted window validation; no raw candidate targeted `0x41e0ff76` or `0x41e12f34` [O/V raw bytes; I code membership]. They are not yet validated code callers.
Conclusion [I]: `0x41e1c904 -> 0x41e130fc` is a new USB-init caller lead. Runtime IRQ enable state, init reachability, enable persistence, IRQ delivery, scheduler selection, and physical execution remain unproved. Research no-new-evidence streak: 0.
Python/uv/objdump/cp/dd were denied by the approval callback. The updated Python targeted probe (SHA-256 `f40b815a4471e117e6417b7fd55de36f91bc797dc30df534d5452e5bec08322b`) was not executed and is not evidence; the accepted result uses read-only `od` dumps and the persisted TypeScript decoder. Next: targeted even-address window disassembly, remaining caller maps, later-disable census, and matched host A/B. No device operation proposed or authorized.
Register pre-SHA `df137587bd74108d6dc60e89ef7ccca24d5521163113f7323c8f1878e25dc7e0`; status pre-SHA `1739f87830bd5929f0f08c1ee3d3c962fbb686a67bb6bd2e5995c61a775262a6`; post-SHAs recorded in the recording result. Backups `.bak-rcp87` match those pre-SHAs and were read-back verified before the edits.
physical_execution_proved=false; control_transfer_proved=host-emulation-only - unchanged. No device operation attempted.

---

### RCP-88 Addendum (2026-12-18T12:27:26Z)
Host-only caller closure and focused static chain verification (caller-closure output SHA-256 `1d0353eada1697d60ca5efb324b164ae4578f6ef505ec7e1c15e34995ec0fa9c`; snapshot-map output SHA-256 `b42d6c6ebf85f6faab2cee9e82d1ad3ef56729b43a8cee39b91a1578dfccd8d5`; chain verifier `verify_mtboot_usb_chain.ts` SHA-256 `345b1647ecf74452005462415ef55a3754e90c40ddf05ae53b4eb9fcfd39f2da`; output SHA-256 `b33eaa0dcf406f3ed274f9b893bf8401e88219c23e91dfeef0a4083f9bebb6cd`):
1. Existing Ghidra snapshot containment places `0x41e1c904` inside `FUN_41e1c714` (`0x41e1c714..0x41e1c935`); raw bytes `f6f7fafb` decode to `bl #0x41e130fc` [V raw bytes/provider map; I boundary caveat].
2. No direct raw caller targets `0x41e1c714`, but the sole raw `0x41e1c715` pointer is at `0x41e2f528` in the boot descriptor. The descriptor name is `mt_boot`, entry `0x41e1c715`, flags/reserved zero, matching the existing thread-surface report [V].
3. The focused chain verifier passed 12/12 checks [V host-only focused check, not suite-green or independent review]. Static chain: descriptor `0x41e2f524` -> mt_boot entry `0x41e1c715` -> `0x41e1c904 bl 0x41e130fc` -> `0x41e13286 bl 0x41e0fee4`, the IRQ `0x68` enable candidate to `0x1031010c`/value `0x100` by RCP-85 arithmetic.
4. `0x41e162b4 -> 0x41e17e08` remains unvalidated. `0x41e0ff76` has no direct raw call or raw pointer hit, but computed/register-indirect callers remain open [V raw scan; I reachability].
Conclusion [I]: the USB `0x68` enable candidate now has an artifact-verified static caller chain from mt_boot. Runtime init execution, enable persistence, later masking, IRQ delivery during FILL, scheduler selection, and physical execution remain unproved. Research no-new-evidence streak: 0.
Next: later mask/disable census on the mt_boot/USB-init to steady-fastboot path and matched host fixture A/B. No device operation proposed or authorized.
Register pre-SHA `37407af27a07e335c6ad05d216cee6d4b16ae1c0f0446e6b4844947c3d5ab762`; status pre-SHA `f4bd0055c32372bf52e1bed3b28b7ff1b5044941d6640d6f381b0d1a1f9cb09d`; post-SHAs recorded in the recording result. Backups `.bak-rcp88` match those pre-SHAs and were read-back verified before the edits.
physical_execution_proved=false; control_transfer_proved=host-emulation-only - unchanged. No device operation attempted.

---

### RCP-89 Addendum (2026-12-18T12:45:00Z)
Host-only later-disable census and IRQ 0xa4 handler indirect-call discovery:
1. No GIC-level disable found for IRQ 0x68 or 0xa4 after init. Literal-pool scan for ICENABLER/ISENABLER addresses found references only in init code (0x41e0fe00-0x41e0fe40). All three known call sites to set/clear helper 0x41e0fe82 use the OR (set) path; no BIC (clear) path call identified. Scoped negative for literal and known-helper methods [V scoped; I generalized].
2. **IRQ 0xa4 handler at 0x41e0ff0c makes an indirect call through BSS 0x41E3925C** [V]. Sequence: `ldr r0, [pc, #0x38]` at 0x41e0ff32 loads literal 0x0002931e; `add r0, pc` at 0x41e0ff3a computes 0x41E3925C; `ldr r3, [r0]` at 0x41e0ff44 loads the function pointer; `blx r3` at 0x41e0ff4c calls it. Address recomputed and verified. Target is in BSS (offset 0x3925C > file size 0x33C90).
3. No direct literal reference to 0x41E3925C found image-wide; writer uses PC-relative materialization and remains unidentified [V scoped; I open]. GIC init at 0x41e0ff76 stores to 0x41E39260 (4 bytes after target), not to 0x41E3925C itself.
4. USB IRQ 0x68 handler region (0x41e12e00-0x41e12f40) has zero `blx` register instructions [V scoped].
Conclusion [I]: BSS 0x41E3925C is a potential control-flow hijack target via IRQ 0xa4. Writer unidentified, FILL overflow reachability unproven (target is at lower address than heap 0x41e3c7a0), IRQ delivery during FILL unproven, CPU-level IRQ masking during FILL unmapped. Research no-new-evidence streak: 0.
physical_execution_proved=false - unchanged. No device operation attempted.

---

### RCP-90 Addendum (2026-12-18T13:08:05Z)
Host-only focused IRQ-controller writer/consumer verification; 33/33 focused controls passed:
1. **Writer identified [V]:** init entry 0x41e0ff74 stores r0 to BSS 0x41E3925C at 0x41e0ff82, r2 to 0x41E39260 at 0x41e0ff8e, and r1 to 0x41E39264 at 0x41e0ff96. This supersedes RCP-89's writer-unidentified conclusion and 0x41e0ff76 entry assumption; the original entry remains preserved in the register. Init caller and actual argument values remain unresolved.
2. **Consumer chain [V bytes; I interpretation]:** IRQ 0xa4 dispatch enters 0x41e0ff0c, which updates accumulator `*(0x41E39268)` by the step word, then calls `*(0x41E3925C)` at 0x41e0ff4c with r0=*(0x41E39264) and r1=updated accumulator. Getter 0x41e10008 returns the accumulator.
3. **Higher-level consumer identified [V bytes; I function name]:** `timer_insert` calls the getter at 0x41e1a782, adds the interval register at 0x41e1a788, and stores the deadline at node+0x0c (0x41e1a78a), interval at +0x10 (0x41e1a78c), and callback at +0x14 (0x41e1a794). Existing timer-object cross-checks resolve timer_insert/timer_walk to 0x41E3B310. The earlier `timerWalkCandidate` label is corrected: this site is in `timer_insert`, not the timer walk. A separate mt_boot context stores getter+0x1380+8 to 0x41E3B320.
Conclusion [I]: the static consumer is `timer_insert`, with an additional mt_boot context. Runtime IRQ delivery, init callback value, attacker control, FILL reachability, remaining getter-caller classification, and physical execution remain unproved. Research no-new-evidence streak: 0. This was focused host verification, not independent review or suite-green.
Register pre-SHA `7befb1a7a6c64d5bf8522dcc38c46db386bacf99914c01ba833feb2cf2aab7d3`; status pre-SHA `907cb974aef75201fb151db193f7d1310c8f98edd42c9ba75e54af20e9686508`; post-SHAs recorded in `rcp90-recording-result.json`. Backups `.bak-rcp90` match those pre-SHAs and were read-back verified before the edits. The RCP-89 register post-SHA discrepancy is preserved in RCP-90 as an administrative note.
physical_execution_proved=false; control_transfer_proved=host-emulation-only - unchanged. No device operation attempted.

---

### RCP-91 Addendum (2026-12-18T13:27:06Z)
Host-only permanent IRQ init/consumer census; 48/48 init-chain controls and 26/26, 26/26, 26/26, and 17/17 consumer controls passed:
1. **Init resolved [V bytes; I runtime]:** main `0x41e19f38 -> 0x41e1a870 ->` tail `0x41e1a880 -> 0x41e0ff74` registers static callback `timer_walk|1 = 0x41e1a6ed`, argument `0`, and step `0x0a` in the RCP-90 slots. This supersedes RCP-90's open init-caller/static-argument questions. `0x41e0ff74` is a validated tail target, not a proven standalone function boundary; runtime init and IRQ delivery remain unproved.
2. **Getter consumers classified [V scoped]:** `0x41e1a782` is timer_insert, called directly by the one-shot/periodic setters at `0x41e1a800/0x41e1a818`. `0x41e1ab3c/0x41e1abb8/0x41e1ac2e` are in the ISSI_ESOL LED-animation routine `FUN_41e1aab0`, called from the fastboot thread at `0x41e1cdf0/0x41e1cea4` and from a reboot/countdown context at `0x41e1d594` [I]. `0x41e1c8f0` remains the mt_boot init context; existing geometry records mt_boot not live during flash. The raw census found no direct caller of these targets in the sparse-handler window, but ARM/tail/table/register-indirect and runtime calls remain open.
3. **Direct parser-error-to-LED interpretation corrected [V scoped]:** `0x41e1cda8` tail-branches to common response formatter `0x41e1cd20`, not fastboot entry `0x41e1cdb8`. The response window's six raw direct calls target `0x41e1f17c`, `0x41e1f480`, and USB queue `0x41e1ccb4`, with no direct LED/getter call. The specific direct parser-error-to-LED chain is therefore refuted; indirect calls and asynchronous IRQ delivery are not excluded.
4. **No payload primitive [V scoped; I open]:** callback `0x41E3925C`, accumulator `0x41E39268`, and timer object `0x41E3B310` are below heap base `0x41E4706C` and paint start `0x41E51000`, outside the existing ascending direct-FILL model. Direct metadata negatives for other saved PC/LR slots are not generalized to these objects. Dereferenced unlink remains UNVERIFIED, and RCP-52's single-word coupling does not establish independent address/value control.
No new emulation ran. Python/Capstone reruns of the timer and geometry verifiers were denied by the approval callback and are recorded as execution gaps, not negative results. Runtime IRQ delivery/masking, attacker control, and physical execution remain unproved. Evidence hashes and the preserved administrative hash discrepancy are in register RCP-91; backups `.bak-rcp91` matched the pre-edit bytes. This was focused static host verification, not independent review or suite-green. Next: fresh independent read-only review and a demonstrated independent address/value write plus matched host fixture A/B before any payload reconsideration.
physical_execution_proved=false; control_transfer_proved=host-emulation-only - unchanged. No device operation attempted.

---

### RCP-92 Addendum (2026-12-18T14:34:31Z)
Administrative evidence-drift reconciliation; not independent review and not new technical evidence. Four RCP-91 evidence hashes had drifted: the init and response verifiers and their generated reports. The current init verifier/report are SHA-256 `8fa14766e259e1b06a2a2c8d1a1919edaaae5217005df631f85e77b30e0bef60` / `ad092998a4c260187ede3dfe008b18ca0e1163d06b1563cede4da5d95952be6c` and replayed byte-for-byte with 49/49 controls, including the accumulator add at `0x41e0ff34`. The current response verifier/report are SHA-256 `15b6ab7c490ea43d8722c37fccc6a65bfdb063e376c67129a452c79c3804c2f2` / `cf2c653e556c66f57b4484489b0e84d0be655739cc7feb50c4d968500cf4a5d2` and replayed byte-for-byte with 28/28 controls, including the parser-error call and response-formatter tail branch. The other three RCP-91 verifier/report pairs still match their recorded hashes and retain historical pre-state pins. The older response artifact bytes were not recovered, so no recovered byte-level diff is claimed. Original RCP-91 hashes and findings remain preserved in the register. This administrative checkpoint does not increment or reset the research no-new-evidence streak. Backups `.bak-rcp92` matched register pre-SHA `4a8714bf117cae200083d5f8598b9ce56a98e2ae0edd6968ce17276252d9d76f` and status pre-SHA `7ddd6069cd6d920fd2fdbd0974c11de2e917fbbf53b48990a3da711dcc84a58d`. Next: fresh independent read-only review of RCP-90 through RCP-92; no payload is justified without an independent address/value write and matched host fixture A/B.
physical_execution_proved=false; control_transfer_proved=host-emulation-only - unchanged. No device operation attempted.

---

### RCP-93 Addendum (2026-12-18T15:01:03Z)
Provisional independent read-only technical review; formal gate process-blocked, not technically rejected. Review artifact `rcp93-independent-review.json` SHA-256 `98360e963a33921dc9f7180af610296cd6c3e45d9dcc949d56c63488b7752c9a`. The formal gate returned `rejected` because the criteria file could not be read and no criteria hash was supplied; no formal gate pass is claimed.

**Medium claim-scope finding confirmed [V]:** RCP-91 Finding 2/status item 2 over-promoted raw Thumb getter/LED candidates as classified consumers with validated containment/callers. Direct verifier read confirms nearest-snapshot containment is approximate and raw candidates can be inline data, not validated xrefs. Decode arithmetic for `0x41e1ab3c`/`0x41e1abb8`/`0x41e1ac2e` to `0x41e10008` and caller candidates `0x41e1cdf0`/`0x41e1cea4`/`0x41e1d594` to `0x41e1aab0` is supported, but code membership, boundaries, reachability, and the LED/reboot identities are not. Original RCP-91 wording is preserved and superseded on this point. The init chain/static values, BSS writer, IRQ indirect call/getter chain, and scoped parser-error fallthrough refutation were not contradicted.

No new evidence established attacker control, runtime IRQ delivery/masking, an independent address/value write, matched host fixture A/B, or physical execution. Reviewer limitations include no fresh binary hash/read, complete snapshot parse, verifier/emulation/replay execution, or independent RCP-92 replay. Next: targeted control-flow validation of the raw getter/caller candidates with positive/negative controls and proved boundaries; formal review gate remains open. Research no-new-evidence streak unchanged. Backups `.bak-rcp93` matched register pre-SHA `7dc70ad4f59c589eaba413a44d9da82ee20f989462220d4c861158ebd75f5a32` and status pre-SHA `5210fdf603cdc3a42f9bf7c3fe588dc9312cd2736187a7c3cf576074fedd27cf`; post-SHAs are recorded in `rcp93-recording-result.json`.
physical_execution_proved=false; control_transfer_proved=host-emulation-only - unchanged. No device operation attempted.

---

### RCP-94 Addendum (2026-12-18T15:07:14Z)
Host-only targeted control-flow validation; verifier `verify_lidar_irq_control_flow_boundaries.ts` SHA-256 `e7b490fc9728142fee38d33f0d87df20c2378d72ac3ee61b201df90b132e75f5`, output `probe_irq_control_flow_boundaries_out.json` SHA-256 `59910f3f837ba84bcbea910638a5f799f2052f09d339e144aa627a72d1442969`. All 41 controls passed and replay reproduced the report byte-for-byte.

1. **Fastboot calls scoped [V]:** Capstone/byte checks validate the coherent `0x41e1cdb8` prologue and conditional direct calls `0x41e1cdf0`/`0x41e1cea4` to `0x41e1aab0`; their alternative branches skip the calls. The ASCII-looking prologue bytes are coherent `ldr`-literal instructions, not evidence of data. No fastboot call to the later getter routines is validated.
2. **Getter routines separated [V raw/targeted; I external]:** `0x41e1aab0` has its own return, confined TBB targets, and no direct call to later getter routines. `0x41e1ab38` and `0x41e1ac18` contain locally validated getter sites; `0x41e1ab38` has raw incoming tail branch `0x41e1ac12`, `0x41e1abe4` has raw incoming tail branch `0x41e0df10` and tail-branches to `0x41e1ab38`, and `0x41e1ac18` has no raw incoming direct call/branch. External/table/register-indirect/runtime reachability and LED identity remain unproved; raw zero hits are scoped negatives.
3. **`continue` registration resolved [V bytes/provider; I runtime]:** GOT base `0x41e338f8` plus offset `0x104` selects slot `0x41e339fc`, containing `0x41e1d545`. At `0x41e1d0f6`, `0x41e1d018` registers command string `continue` (`0x41e2d6a0`) through `0x41e1cb74`; pseudocode cross-check supports the relationship. Handler `0x41e1d544` sets `r0=3` and calls `0x41e1aab0` at `0x41e1d594`. This supersedes RCP-91's inferred reboot label with a static fastboot `continue`/countdown context, without proving runtime dispatch, locked-state acceptance, attacker input, later-getter execution, or physical execution.

No new emulation, controlled write, independent address/value write, matched host fixture A/B, runtime IRQ delivery/masking, or attacker control was established. Next: trace `continue` flags/locked-state dispatch and call closure to later getter routines; independent write plus matched A/B remain required before payload reconsideration. Research no-new-evidence streak **0**. Backups `.bak-rcp94` matched register pre-SHA `37d48c784604527b500898323f189f74b5b320097de45db631b0523c04996025` and status pre-SHA `e9bb874cc3a81c73cd82812eb84071b0f65802f3e094f738d2511d5eb14be168`; post-SHAs are recorded in `rcp94-recording-result.json`.
physical_execution_proved=false; control_transfer_proved=host-emulation-only - unchanged. No device operation attempted.

---

### RCP-95 Addendum (2026-12-18T15:37:47Z)
Host-only focused real-sink A/B and full-chain emulation. Focused probe/report SHA-256 `6c85ec57742ae3927a997f0e17a2a8aca2e431fa5da7e3a753e35f8f09feac04` / `99c1d9968ebfc5fd8632506647fca405808cccbf4e3b00639222d54418794b06` (12/12 checks); full-chain probe/report SHA-256 `301238e7d01bb83c332aa82c1fede7ab6cc98ae3bd95d8688fad64211301e68d` / `6e26c257f003d92e3142407f30d8c06d308fe316a6f0156c2f077497687f29af` (15/15 checks). Second runs reproduced both reports byte-for-byte; the RCP-45/RCP-49/RCP-51 baseline reports also replayed byte-identically.

1. **Real lower path [V host execution; I live reachability]:** the shipped sink/pre-callback/byte-writer/sector-wrapper/dispatcher ran without a sink-return hook under an explicit fixture. Offset `0x44fff00144fff001` derives quotient `0x00227ff800a27ff8`; the dispatcher observes only low start LBA `0xa27ff8` (high word `0x227ff8` is not observed at the comparison). Restrictive capacity `0xa27ff7` returns dispatcher error `5` before the controller; exact-boundary `0xa27ff8`, attested `0xe90000`, and permissive `0xffffffff` fixtures reach controller target `0x41e15709`. Thus the attested fixture does not reject this request on capacity. Live card/region/controller state remains uncaptured.
2. **Conditional full chain [V host execution; I fixture dependence]:** real block-device variants return `-5`; the no-block-device negative returns `-19`; post-sign-extension sink state is `r1=-1`. Every variant executes 22,270 real FILL stores, reaches the RCP-45 epilogue with saved LR `V=0x44fff001`, and finishes at `0x44fff000`. This replaces the modeled sink return with real lower-path execution under the explicit allocator/helper/read/controller fixture; it is not physical or live-steady-fastboot proof.

The runtime host/card/controller fields and hardware-boundary returns are explicit fixture assumptions/stubs, not attacker-controlled or device-observed state. The dynamic bounce allocator was not reached. Earlier probe-construction errors were corrected before the final pinned runs and are not evidence. Research no-new-evidence streak: **0**. Next: fresh independent read-only review and validation/replacement of the explicit runtime-state fixture before payload reconsideration. Backups `.bak-rcp95` matched register pre-SHA `28224aeb8098c057ee36fc46c5ae2e33a96e8f1e63b1c17c7cd3086e9b277427` and status pre-SHA `8f2eb4b3a84b3aa71a18fde767332533c02837a53533b3a9c95ea5b8cf3409c4`; post-SHAs are recorded in `rcp95-recording-result.json`.
physical_execution_proved=false; control_transfer_proved=host-emulation-only - unchanged. No device operation attempted.

---

### RCP-96 Addendum (2026-12-18T17:34:50Z)
Host-only focused zero-storage-callback verification, nearest-baseline replay, and read-only fastboot identity; not independent review, suite-green, or a hardware test. Builder `build_zero_callback_oracle.py` SHA-256 `b3aae70aee85b964961d80cba23d0ad064900059bbda124404449c48ccae996a`; source `stage2_zero_callback_oracle.S` SHA-256 `532e69192ba79351d6a14523fb30462b74bac83868fe6824c3aec5417a714d8a`; verifier `verify_zero_callback_oracle.py` SHA-256 `2de81f76e5f4d172cf0a38f82d1209c77d56589b68501a057a2523e024ddd281`; manifest SHA-256 `bad2da9091c3bd4f127a973634952ae34a4fa64f19f87e302980fef22e024b7a`; report `generated/zero-callback-oracle-verification.json` SHA-256 `350fdbcb37a15561b7f3b3e9e896032b666f9923fb323d4831a6495421dd376e`; LK image SHA-256 `6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01`.

1. **Focused host sequence [V host execution; I live reachability]:** all 19 checks passed and a second run reproduced the report byte-for-byte. Under the explicit heap/frame/helper/MMIO fixture, ten leaks plus the wrapped invocation lead to final allocation `0x41e51580`, 22,270 FILL stores, stage-2 entry `0x44fff060`, and saved LR `0x44fff061`. All four cases recorded zero storage-sink calls and no unexpected faults/errors. The positive reaches the real post-stage-2 formatter and stops at the USB queue boundary with `OKAYRCP96` length 9; a separate modeled successful USB return reaches the deliberate halt. Modeled post-stage-2 stack writes stay in their bounded download-buffer window without overlapping stage-2 bytes.
2. **Matched controls [V host execution; I fixture dependence]:** the single-instruction `blx r3`→`nop` negative preserves heap/FILL effects, reaches the same entry/halt, and emits no formatter/USB-queue call. The nine-leak negative returns allocation NULL with no FILL, stage-2 arrival, or response. These results discriminate the modeled mechanism only; live heap state, stack layout, dispatch, USB transport, and physical execution remain unvalidated.
3. **Baseline replay [V]:** `generated/lidar-corrected-live-frame-map.json` SHA-256 `d8cf002e1dfc6b78dd2a335fc9c21b1576a38e2080401fe89fd0f79ddb6dce0c` and `generated/lidar-sparse-leak-metadata-composition.json` SHA-256 `9b6cf32022389638a9704c83e9d4844a4febc455e7d9918e981f82bf961645f6` replayed byte-identically.
4. **Read-only device identity [O]:** the pinned LIDAR enumerated in fastboot and returned `product=LIDAR`, `lk_build_desc=8680deb-20220401_081552`, and `unlock_status=false`. Only enumeration/getvar queries occurred: no download, flash command, storage operation, reboot, mode transition, BROM operation, or candidate send. Identity does not validate the runtime fixture or authorize hardware use.

The initial heap, outer frame, partition helpers, timer MMIO, pre-stage-2 response helpers, and USB return/boundary are explicit fixture inputs or observation hooks. Both stage-2 variants deliberately halt; clean return and physical recovery are unproved. Research no-new-evidence streak: **0**. Next: fresh independent read-only review of the exact package/report, validation or replacement of the runtime-state fixture, a fresh exact-unit baseline and expendability/recovery decision, and separate exact per-operation human authorization for every device send, including a separately authorized matched negative. Backups `.bak-rcp96` matched register pre-SHA `a4927662d62e2b713b540db549b5b1275a7579de043dd3f538c1cd6ea8320e62` and status pre-SHA `837b1a41f51a0d1ac396a21df1cfea0fd1ccc337f356dba6806c2fb5ccf2ef8c`; post-SHAs are recorded in `rcp96-recording-result.json`.
physical_execution_proved=false; control_transfer_proved=host-emulation-only; clean_return_proved=false; recovery_after_halt_proved=false; hardware readiness NOT ESTABLISHED. No candidate device operation attempted or authorized.

---

### Device-operation addendum — read-only BROM baseline attempt 1 (2026-12-18T17:50:48Z)
The user authorized one read-only BROM baseline capture on the pinned LIDAR; no payload send, flash, erase, write, or reboot was authorized. Offline inspection, 35 focused tests, and the recovery self-test passed before the attempt. The capture printed `WAIT_FOR_BOOTROM`, but no `0e8d:0003/2000` endpoint appeared within the 180-second wait window. It exited 1 in `wait_for_mtk` before `connect_da`; no DA connection, exact-unit attestation, storage operation, or capture manifest occurred. Post-attempt read-only enumeration still showed the unit in fastboot. The output directory contains only the empty `transport/` directory.

Classification: `NO_BROM_ENUMERATION` [O]. This is an operational negative, not evidence about exploit reachability or physical execution, and it does not change the research no-new-evidence streak. Evidence: `<evidence>/20261218-rcp96-brom-baseline-attempt1/attempt-result.json` SHA-256 `c7fb6e59c01818792d5695a337f1340822a5ffd5b3f0b43318386f325bd7b3bd`. A retry requires a fresh output directory and separate exact-command approval. `physical_execution_proved=false`; `control_transfer_proved=host-emulation-only`; hardware readiness remains NOT ESTABLISHED.

---

### Device-operation addendum — storage-read-only BROM baseline attempt 2 (2026-12-18T18:13:00Z)
The user authorized the amended storage-read-only retry, including its disclosed volatile handshake scope. The operator performed the power/test-point procedure; `0e8d:0003` BROM appeared as devnum 71 and the short was released at the tool prompt. The process then exited 1 with `REFUSED: No module named 'colorama'`. The failure occurred while `connect_da` imported `mtkclient.Library.mtk_class`, before `MtkConfig` or `Mtk` initialization. No preloader handshake, watchdog change, security bypass, SRAM/DA upload, exact-unit attestation, storage read/write, capture manifest, payload send, flash, erase, or host reboot command occurred. The output directory contains only an empty `transport/` directory. After exit, `0e8d:2000` preloader was observed; the final read-only check found no MTK endpoint and no fastboot device.

Classification: `HOST_DEPENDENCY_IMPORT_FAILURE` [O]. This is an operational negative, not evidence about exploit reachability, physical execution, or storage content, and it does not change the research no-new-evidence streak. Evidence: `<evidence>/20261218-rcp96-brom-baseline-attempt2/attempt-result.json` SHA-256 `c31313b5a697a7164cff79ecc136e2b3a2e4632eccc692b38841158e6bd2f3d9`. The pinned mtkclient virtualenv has `colorama 0.4.6`, Cryptodome, and USB support; offline inspection, all 35 focused tests, and the recovery self-test pass with that absolute interpreter. Any retry requires a fresh output directory and separate exact-command approval. `physical_execution_proved=false`; `control_transfer_proved=host-emulation-only`; hardware readiness remains NOT ESTABLISHED.

---

### Device-operation addendum — storage-read-only BROM baseline attempt 3 (2026-12-18T18:15:37Z)
The user authorized the corrected-interpreter storage-read-only retry with the previously disclosed volatile handshake scope. The process started at 18:13:49.989Z in session `30dd8a18-590d-fac2-017f-b199c06c40c9`; its retained output contains only `PREFLIGHT_CAPTURE_MTKCLIENT_OK` and `WAIT_FOR_BOOTROM`. Session metadata records an end time of 18:13:53.121Z. The kernel USB log then observed `0e8d:0003` BROM on topology `5-1`, devnum 73, at 18:13:57; disconnect at 18:14:01; `0e8d:2000` preloader as devnum 74 at 18:14:02; and fastboot as devnum 76 with serial `<serial>` at 18:14:17. No `MTK_USB_VISIBLE`, exact-unit attestation, DA-ready, or capture-manifest checkpoint was recorded. The output directory contains only an empty `transport/` directory. Post-attempt read-only queries returned `product=LIDAR` and `unlock_status=false`.

Classification: `HOST_LISTENER_NOT_PRESENT_FOR_OBSERVED_BROM_WINDOW` [O for the session/USB timeline; I for session-boundary causation]. The physical test-point entry succeeded; the host listener did not record a catch after its session had ended. The exact process-termination mechanism is not established. No storage read/write, payload send, flash, erase, or reboot command is evidenced. This is a host process-lifetime failure, not evidence about exploit reachability, physical execution, or storage content, and it does not change the research no-new-evidence streak. Evidence: `<evidence>/20261218-rcp96-brom-baseline-attempt3/attempt-result.json` SHA-256 `1b57beb43ea179f5793b1af7d94831ecfe67921dd73954ffad445f682a185465`. Any retry requires a fresh output directory, separate exact-command approval, and a single continuously open/monitored agent session through the physical BROM window. `physical_execution_proved=false`; `control_transfer_proved=host-emulation-only`; hardware readiness remains NOT ESTABLISHED.

---

### Device-operation addendum — storage-read-only BROM baseline attempt 4 (2026-12-18T18:18:15Z)
The user authorized the exact corrected-interpreter retry with the previously disclosed volatile handshake scope. The continuously monitored listener remained open through the physical window and caught `0e8d:0003` BROM as devnum 79 at 18:17:09. Exact-unit attestation matched the pinned MEID hash, preloader, EMI, DA2, sector size, and eMMC USER geometry. The disclosed watchdog disable, volatile Kamakiri SRAM bypass, preloader SRAM double capture, bounded GOT read, and DA1/DA2 uploads occurred; `CHECKPOINT_DA2_READY` recorded `user_bytes=7818182656`.

The capture then completed two identical reads of the 17,408-byte primary GPT. Their SHA-256 did not equal pinned Stage1 `3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503`, so the tool exited 1 with `REFUSED: live current GPT does not match pinned Stage1`. The actual live primary hash was not printed or saved. The refusal occurred before any `expdb` region read and before capture-directory creation. The output directory contains only transport attestation, GOT, hardware-parameter, and preloader-SRAM artifacts. No persistent storage write, erase, flash, exploit-candidate payload send, or reboot command occurred. The host closed its USB handle; read-only enumeration at 18:18:12 still showed BROM devnum 79 and no fastboot device.

Classification: `LIVE_PRIMARY_GPT_PIN_MISMATCH_BEFORE_EXPDB_READ` [O]. This is bounded new device-state evidence: the live primary GPT did not match the Stage1 file that offline inspection labels as current, so that offline file is not a fresh live baseline. The actual live content, whether it matches stock or another generation, and the cause of the mismatch remain unknown; no exploit reachability or physical execution conclusion follows. The research no-new-evidence streak remains **0**, and hardware readiness remains **NOT ESTABLISHED**. Evidence: `<evidence>/20261218-rcp96-brom-baseline-attempt4/attempt-result.json` SHA-256 `7782d5d939f64a4e8cdaa18fa0e1f1c78d86f9a0a99df9f129c6c97c682ad8dc`. Any retry requires a fresh output directory, separate exact-command approval, and an explicitly approved read/capture scope that preserves the actual primary hash before pin evaluation. Returning the unit to fastboot requires separate physical power-cycle approval. `physical_execution_proved=false`; `control_transfer_proved=host-emulation-only`; `clean_return_proved=false`; `recovery_after_halt_proved=false`.

---

### Device-operation addendum — approved recovery after attempt 4 (2026-12-18T18:21:40Z)
The user authorized one operator-performed full power/USB disconnect for 10 seconds with the BROM test-point short removed, followed by normal reconnect. No capture retry, flash, erase, storage operation, payload send, or host reboot command was authorized or performed; only passive observation and read-only identity queries were used.

Fresh kernel evidence recorded the previous BROM devnum 79 disconnect at 18:20:10, transient BROM `0e8d:0003` devnum 80 at 18:20:55, transient preloader `0e8d:2000` devnum 81 at 18:21:01, and Android/fastboot `0bb4:0c01` devnum 82 at 18:21:06. Read-only queries at 18:21:40 found the pinned unit in fastboot with `product=LIDAR`, `unlock_status=false`, and `secure=yes`; the serial is redacted in the preserved evidence. `version-bootloader` and `unlocked` returned empty values.

Classification: `FASTBOOT_RECOVERY_OBSERVED_AFTER_ATTEMPT4` [O]. Return to fastboot after the approved physical power-cycle is directly observed. The cause of the transient BROM/preloader enumeration and the physical short state are not independently established. The earlier background monitor was not registered to the current agent session and its log was absent, so it is not claimed as evidence; fresh journalctl and identity reads are the evidence source. No capture or `expdb` read occurred. This operational recovery does not prove exploit clean return, recovery after an exploit halt, storage content, or hardware readiness. `physical_execution_proved=false`; `control_transfer_proved=host-emulation-only`; `clean_return_proved=false`; `recovery_after_halt_proved=false`; research no-new-evidence streak remains **0**; hardware readiness remains **NOT ESTABLISHED**. Evidence: `<evidence>/20261218-rcp96-recovery-after-attempt4/recovery-result.json` SHA-256 `cc0da00b830560248c2dfdec9b50ea311ad3d420e110cd5ce919914224b1a442`, with redacted kernel USB and post-recovery identity logs plus monitor limitations.

Any capture retry requires a fresh output directory, separate exact-command approval, and an explicitly approved scope that saves the actual primary hash before pin evaluation. Status pre-SHA `274ca31a640a3d8733265b280c16058386505fe594c99062eada727b72b11732`; register pre-SHA `71762f422b4b8f36a6745fd4fe7d6eb2baf26d4e068bfb9782e532db98d1fb08`. Read-back-verified backups are `EXEC-PROOF-STATUS.md.bak-rcp96-recovery-after-attempt4` and `RESEARCH-REGISTER.md.bak-rcp96-recovery-after-attempt4` in the session scratch directory. Post-edit hashes are recorded in `rcp96-recovery-after-attempt4-recording-result.json`.

---

### Administrative addendum — RCP-96 fastboot preparation (2026-12-18T18:36:02Z)
Host-only replay, independent reviews, runner hardening, and read-only identity; not a research checkpoint, hardware test, or device authorization. Evidence: `<evidence>/20261218-rcp96-fastboot-preflight/`; `SHA256SUMS` SHA-256 `2f50f20cdfcc660ed21d2fb7c969fd94e78e0f0849851ab65651078e66891a27`.

1. **Verifier replay [V host execution]:** the exact zero-callback verifier reran against the pinned pre-RCP-96 document snapshots. All 19 checks passed with zero storage-sink calls, faults, or errors; the report was byte-identical to the recorded report SHA-256 `350fdbcb37a15561b7f3b3e9e896032b666f9923fb323d4831a6495421dd376e`. Replay log SHA-256 `32a755042ebcd872a9347f83c87f5df8bee942fe17c5313c25268f8a35c2a001`.
2. **Independent package review [V read-only review]:** `review.json` SHA-256 `50a99eb9a373960400d602475c89d1546252ab6318490b66141a2d3c79f8c0c7`, verdict `PASS_WITH_FINDINGS`, criteria SHA-256 `8e208493a53e8205929a674d69b76a1d2db9f5e78d0dbb39dfdb368707fec6bf`. Findings were low/informational. This satisfies only the fresh independent package/report review gate, not hardware readiness.
3. **Runner reviews and host tests [V]:** the earlier runner review SHA-256 `f410bcaa4b542cb535b7a38139e535e3a48979829599417f0fd5133cb0382459` and final runner review SHA-256 `7ebcf59f4ff4fbce4597c94a34244fc90fd6fd70a7285d37828465753c65b8db` were `PASS_WITH_FINDINGS`. The low deadline-test finding was resolved; follow-up `final-runner-review-resolution.json` SHA-256 `ecf8d127fe9c16a6db1aee6fe54804af11553604bfbe23305f8cd4e2150805e7` returned `PASS` with no blocking findings. Final runner SHA-256 `bb75118577ab6662dbda478dc9d20a4dcae262e57fedf23591f43ec28041cac0`; test source SHA-256 `1bb2fc82158bdb7824cbf750634961ff48528968ef85cc325cf19aa232e61d9c`. All 11 fake-transport tests passed (log SHA-256 `eac0d7c525841e458317362e8bc4af74b51f519941041fbf297814420b0a12ff`), including abort, streaming-INFO, deadline, and redaction controls. Host-only preflight passed (log SHA-256 `ad70fe0162431c83961412475499b3dfed8df7629f774d608aa17b14a0c0c3ad`). The runner now redacts candidate/other serials and bounds each response read by an absolute deadline and an INFO cap.
4. **Static fixture baseline replay [V host static checks]:** corrected-frame report SHA-256 `d8cf002e1dfc6b78dd2a335fc9c21b1576a38e2080401fe89fd0f79ddb6dce0c` and leak-composition report SHA-256 `9b6cf32022389638a9704c83e9d4844a4febc455e7d9918e981f82bf961645f6` replayed byte-identically in fresh scratch. Logs SHA-256 `6d62e4ad575f781612b2f497738e778dc5272c3d5f811ac0afb3642cd86feffe` and `37fe029533d0fcbf816c199b93aaf687e3ae7717f5318f7f70065a941d860fa9`. This validates host fixture provenance only; the live heap/frame runtime fixture remains unvalidated.
5. **Read-only identity [O]:** at 2026-12-18T18:34:17Z the pinned unit enumerated in fastboot with `product=LIDAR`, `lk_build_desc=8680deb-20220401_081552`, `unlock_status=false`, and `secure=yes`; redacted log SHA-256 `7c7cc3cb909162dbae00956009d66119044bdec39402ec22ba2c897039d91ebd`. No download, flash command, candidate send, storage operation, reboot, mode transition, or BROM operation occurred.

`physical_execution_proved=false`; `control_transfer_proved=host-emulation-only`; `clean_return_proved=false`; `recovery_after_halt_proved=false`; hardware readiness remains **NOT ESTABLISHED**. Both stage-2 variants deliberately halt, and even a same-session `OKAY`/`RCP96` response would not alone prove physical execution, clean return, recovery, or storage safety. Live runtime-fixture validation/replacement, a fresh storage baseline and expendability decision, separate exact per-operation authorization for the positive, and separate authorization for any matched negative remain open. The research no-new-evidence streak is unchanged. Status pre-SHA `4eb4d42bb6832107f85446ba2442efa7ec7f992eb2ba7e1d9ffdbecc1503ae05`; register pre-SHA `26cbf383e082626a1035c8e326f004aa6b0fe32ee497e4fefe8949e075c2d0aa`. Backups are `EXEC-PROOF-STATUS.md.bak-rcp96-fastboot-preflight` and `RESEARCH-REGISTER.md.bak-rcp96-fastboot-preflight`; post-edit hashes are recorded in `rcp96-fastboot-preflight-recording-result.json`.

---

### Device-operation addendum — RCP-96 positive-only fastboot attempt (2026-12-18T19:33:44Z)
The user approved the exact positive-only operation after the disclosed possible persistent `unlock`-region mutation and deliberate halt. The approved command and scope are preserved in `<evidence>/20261218-rcp96-fastboot-positive-01/command.txt` and `operation.json`; runner SHA-256 `bb75118577ab6662dbda478dc9d20a4dcae262e57fedf23591f43ec28041cac0`, review SHA-256 `50a99eb9a373960400d602475c89d1546252ab6318490b66141a2d3c79f8c0c7`. The process ran from 19:33:39.367107Z to 19:33:44.612761Z and exited 0 after writing its result; exit 0 is not a device-success verdict.

**Observed sequence [O]:** identity before the sequence was `product=LIDAR`, `lk_build_desc=8680deb-20220401_081552`, and `unlock_status=false`, with the serial redacted. All ten leak images completed their download handshake and received the runner-expected `FAIL` response `Bogus chunk size for chunk type Raw` after `flash:unlock`. The wrap image completed its download and received `OKAY` after `flash:unlock`. The final positive then raised `TransportError('bulk_read: LIBUSB_ERROR_TIMEOUT (-7)')` inside `protocol.download`; its `download` record is null and `flash_command_sent=false`. The record does not identify whether the timeout was for the download-request response or the post-data response, so no claim is made about whether some or all final payload bytes were transferred. The final `flash:unlock` command was not sent, and no `OKAY`/`RCP96` oracle response was observed. The runner classification is `NO_OBSERVATION`.

No matched negative, automatic retry, USB reopen, post-final query, reboot, erase, storage readback, BROM operation, or other follow-up device command occurred. Passive host observation still showed USB `0bb4:0c01` devnum 82 and no active device runner; no post-run fastboot query was issued under the approved scope, so current responsiveness, identity, storage state, and recovery were not revalidated.

Classification: `FINAL_DOWNLOAD_TIMEOUT_NO_ORACLE_OBSERVATION` [O]. This is an operational negative and limited transport observation, not evidence of physical execution, exploit reachability, clean return, or storage content. Expected pre-final `FAIL`/`OKAY` statuses are transport responses only. `physical_execution_proved=false`; `control_transfer_proved=host-emulation-only`; `clean_return_proved=false`; `recovery_after_halt_proved=false`. Live storage behavior was not instrumented: `storage_write_observed=false` must not be read as proof that no persistent write occurred, and possible `unlock`-region mutation remains unknown. Hardware readiness remains **NOT ESTABLISHED**; the research no-new-evidence streak is unchanged. Evidence: `result.json` SHA-256 `388d3f15f13bbb85d6bfd9b0a23f71d6f84314ae115551091f8931da2b68fc8c`, `operation.json` SHA-256 `fc733b1844cc344faceee054afeca0b355a41f29d5b8631daf23779f3781944c`, `verification.json` SHA-256 `f1d31c44f8af68172ab79814ca7829b548be54dea9ed81da7b71a2279ad33b81`, and `SHA256SUMS` SHA-256 `337f6680c62c39bbf6e93e19a80abba698105a74b6aa1880fe626917151d3fa8` in the same evidence directory.

No retry or recovery action was taken. Any retry requires a fresh output directory, separate exact-command approval, review of the final-download timeout and improved download-substep evidence, and the still-open runtime-fixture and fresh storage-baseline/expendability gates. The matched negative requires separate authorization. Status pre-SHA `04367718f0782cde08c80d3571eaad51afd8a29f70c305750199077e0f8c1735`; register pre-SHA `3278cf1ed65c8a8bb31ebe5d73150709ef68c51ee314f13dcfdba33c2ee0156e`. Backups are `EXEC-PROOF-STATUS.md.bak-rcp96-fastboot-positive-01` and `RESEARCH-REGISTER.md.bak-rcp96-fastboot-positive-01` in the session scratch directory; post-edit hashes are recorded in `rcp96-fastboot-positive-01-recording-result.json`.

---

### Post-run passive observation addendum (2026-12-18T19:34:55Z)
After the runner exited, and using only `lsusb`, `journalctl`, and `ps`, the kernel recorded: devnum 82 disconnect at 19:34:38; `0e8d:2000` MT65xx Preloader devnum 83 at 19:34:40, disconnect at 19:34:42; preloader devnum 84 at 19:34:48, disconnect at 19:34:51; and Android/fastboot `0bb4:0c01` devnum 85 at 19:34:55 with the pinned serial, redacted in saved evidence. Three later USB samples remained at devnum 85, with no active device runner.

Classification: `POST_RUN_PRELOADER_THEN_FASTBOOT_REENUMERATION_CAUSE_UNKNOWN` [O]. These are direct USB observations; their cause and relationship to the final download timeout are unknown. No host reboot/mode command or post-run fastboot query was issued. This is not proof of stage-2 execution, clean return, recovery after halt, current fastboot responsiveness, or storage state. The earlier devnum-82 statement was time-bounded to the first passive check and is superseded by this later observation. `physical_execution_proved=false`; `clean_return_proved=false`; `recovery_after_halt_proved=false`; hardware readiness remains **NOT ESTABLISHED**. Evidence: `<evidence>/20261218-rcp96-fastboot-positive-01-post-run/observation.json` SHA-256 `960958b453bf423e3f8d3a06677291c700a9f89832145c182d9c629bb7753be5`, `kernel-usb.log` SHA-256 `91288f6fe8c826a6ac1175bef442943265f74ee9553d8ad9dd5314bc4a8810f9`, and `SHA256SUMS` SHA-256 `98e64ca0f552140f32a1b49072913ec0561bd361b76c368d76729f3de3ca41a5`. Status pre-SHA `40e82bd35b08804d136f9a4a697bf80281a65009129e8050e52c9c1a2be21683`; register pre-SHA `87d09030c36420c24fa977712d92814e825e4486e5da61aa81411b5c47530c23`. Backups are `EXEC-PROOF-STATUS.md.bak-rcp96-fastboot-positive-01-postrun` and `RESEARCH-REGISTER.md.bak-rcp96-fastboot-positive-01-postrun`; post-edit hashes are recorded in `rcp96-fastboot-positive-01-postrun-recording-result.json`.

---

### Evidence-provenance correction (2026-12-18T19:36:30Z)
The first attempt appendix's devnum-82 wording referred to early passive `lsusb` output, not to the corrected verification file. Read-back shows that `verification.json` SHA-256 `f1d31c44f8af68172ab79814ca7829b548be54dea9ed81da7b71a2279ad33b81` and `host-state.txt` SHA-256 `50e6e5c6943efa71cd6eda60738f6f684df6d62c825afc9f356a4b5efbcad6fc` were written at 19:34:41.859Z and capture `0e8d:2000` preloader devnum 83. The redacted kernel log independently records devnum 82 disconnect at 19:34:38 and preloader devnum 83 at 19:34:40. Accordingly, devnum 82 is an early transient observation; the corrected verification file must not be cited as evidence of devnum 82. The post-run addendum and redacted kernel timeline are authoritative for the later sequence.

This administrative provenance correction does not change the runner's `NO_OBSERVATION` result, the absence of an `RCP96` response, or any execution/storage boundary. No device command was issued for this correction. Correction-set pre-SHA: status `6f859e64be0112478833899f286b1ae664d04de0f9d75b48107e6f5f4a5ade9a`; register `21a51d557f7dbd5fd45ccfc3767fcd314326bfe022a645c4d3dc348a9637eb6c`. Backups are `EXEC-PROOF-STATUS.md.bak-rcp96-fastboot-positive-01-provenance` and `RESEARCH-REGISTER.md.bak-rcp96-fastboot-positive-01-provenance`; post-edit hashes are recorded in `rcp96-fastboot-positive-01-provenance-recording-result.json`.

---

### Administrative addendum — RCP-96 command-boundary fix v2 (2026-12-18T21:12:47Z)
Host-only runner/verifier remediation and clean replay; administrative preparation, not a research checkpoint, hardware test, independent v2 review, or device authorization. Evidence: `<evidence>/20261218-rcp96-boundary-fix-v2/`; `observation.json` SHA-256 `7e7553cb9ed48f5d78c96f4d9e63e9dd49bd1196c453fa8eff01a24475ee45cc`, `SHA256SUMS` SHA-256 `191f1fa8522528b3e4b250cc91f6333b6bf474e35bedad71a492b70c04c28d6b`.

1. **Boundary model corrected [V host execution]:** the verifier now executes the real pre-final stock response/formatter path and records that wrap `OKAY` is queued before the forging common epilogue. The corrected model requires parser return before the next command; the early-next control starts at each first response and does not reach stage 2 or the oracle. The final model requires empty-payload `OKAY` followed by `OKAYRCP96`; the matched host negative emits no post-stage-2 oracle response.
2. **Runner hardened [V host tests]:** exact leak/wrap/download payload checks, partial `request`/`data_write`/`final_response` download records, one bounded deadline across both final responses, fail-closed pre-final command boundaries, `storage_write_observed=null`, nonzero unsuccessful exit, and `LIVE_EXECUTION_ENABLED=False` are present. The runner SHA-256 is `b84139bc3f9b78cee5eb6f11cfb1c456d7aef7c91333ae7f0e4297e44ec3402c`; tests SHA-256 `831c3b3ac3eefc12da77315dd7a792fac742f9c629a59607ee7cf16a63927082`.
3. **Clean replay reproduced [V host execution]:** 23/23 runner tests passed. A fresh builder/verifier replay passed 26/26 checks with zero faults and zero errors, verdict `ZERO_CALLBACK_ORACLE_BOUNDARY_MODEL_PASS`; its manifest and report were byte-identical to the workspace copies, SHA-256 `ed5b3c0b7b879fbb05e8036e1635ebcdea5bfe67470ec6fb88272bb566007a8f` and `d665e736f010d05d46ae32a43c0f28124216a6df571d4489d5f792abf24d65f5`. Builder SHA-256 `46802046618a978b57a743fdd17ba75dd2b62877e9b3eef60556efa70dfd3dfb`; verifier SHA-256 `b0167e4aa3ca4a621249f4f2c7bbe174437b2fe65134b0065f022d425a30a8db`.

No device, USB, storage, retry, matched-negative, reboot, erase, readback, or recovery operation was performed for this fix. `physical_execution_proved=false`; `control_transfer_proved=host-emulation-only`; `live_command_boundary_proved=false`; `clean_return_proved=false`; `recovery_after_halt_proved=false`; storage mutation remains unknown; hardware readiness remains **NOT ESTABLISHED**. Fresh independent v2 review, a validated live completion mechanism, runtime-fixture validation/replacement, a fresh exact-unit baseline/expendability decision, and separate exact per-operation authorization remain open. The administrative recording does not change the research no-new-evidence streak. Pre-SHA: status `8572107117ea9a127f21e391c25e123d2632bb8f33e49dbfd7552cf78184f1ae`; register `f422681170dbe3d6c591e74026f6608131ed1934cde4db848d5f326fb58eee50`. Backups are `EXEC-PROOF-STATUS.md.bak-rcp96-boundary-fix-v2` and `RESEARCH-REGISTER.md.bak-rcp96-boundary-fix-v2` in the session scratch directory; post-edit hashes are recorded in `rcp96-boundary-fix-v2-recording-result.json`.

---

### Device-operation addendum — RCP-96 operator-waived positive-only fastboot attempt 2 (2026-12-18T22:39:12Z)
The user waived independent review and explicitly approved an uninstrumented run that continues after unproved parser return, acknowledging possible persistent `unlock`-region mutation and a deliberate stage-2 halt. The user then approved the exact command with `YES, RUN RCP96 POSITIVE-02`. The operator's asserted BROM restore route was not validated or invoked. The exact command is preserved in `command.txt`; the separate waived runner SHA-256 is `acccd72c2a310624925f8da37858da6d8feedf56d81f22685395520f7f2f58cd`, operator-waiver SHA-256 `8e33c4cb31ef50bb27cedae7ba8610ab18bcf5f7ba4512234f3fcf6747c781b9`, and the pinned runner remains unchanged at `b84139bc3f9b78cee5eb6f11cfb1c456d7aef7c91333ae7f0e4297e44ec3402c`.

**Observed sequence [O]:** the process ran from 22:39:07.491133Z to 22:39:12.740668Z and exited 1. Identity before the sequence was `product=LIDAR`, `lk_build_desc=8680deb-20220401_081552`, and `unlock_status=false`, with the serial redacted. All ten leak images completed their download handshakes and received the expected `FAIL` response `Bogus chunk size for chunk type Raw` after `flash:unlock`. The wrap image completed its download and received empty-payload `OKAY` after `flash:unlock`. Continuation after each pre-final response is recorded as `unproved_operator_waived`, not completion proof. The final positive raised `TransportError('bulk_read: LIBUSB_ERROR_TIMEOUT (-7)')` at `download.request` after 5000.162 ms; its request, data-write, and final-response records are null, and `flash_command_sent=false`. No `OKAY`/`RCP96` oracle was observed. The runner classification is `NO_OBSERVATION`.

No matched negative, automatic retry, USB reopen, post-final query, reboot, erase, storage readback, BROM operation, recovery action, or other follow-up device command occurred. No post-run USB enumeration or fastboot query was issued under the approved scope, so current enumeration, responsiveness, identity, storage state, and recovery were not revalidated; host process inspection found no active device runner.

Classification: `FINAL_DOWNLOAD_REQUEST_TIMEOUT_NO_ORACLE_OBSERVATION` [O]. This is a new device-operation observation and permanent operational negative, but only a limited transport observation: it is not proof of physical execution, exploit reachability, clean return, recovery, or storage content. `physical_execution_proved=false`; `control_transfer_proved=host-emulation-only`; `live_command_boundary_proved=false`; `clean_return_proved=false`; `recovery_after_halt_proved=false`; `storage_write_observed=null`. Storage behavior was not instrumented and possible persistent `unlock`-region mutation remains unknown. Hardware readiness remains **NOT ESTABLISHED**; the research no-new-evidence streak is **0**. Evidence: `<evidence>/20261218-rcp96-fastboot-positive-02/`; `result.json` SHA-256 `ced59b182090de5ea110db0071aec6d42fc7f15238ea7c6dc5286206bcffe486`, `operation.json` SHA-256 `45384660c5f081fc1617187fc3913d7836ccbaa567e3299ac3a10a6d3d08ac26`, `verification.json` SHA-256 `35abbe15cab978da848f2924980de0c6d19c671517a95c26573c6093efc31050`, and `SHA256SUMS` SHA-256 `cfbe464d11ba9ec538af27bb8075e62fb20581c5036bbe152f4a53fb8de27101`.

Any retry requires a fresh output directory, separate exact-command approval, review of the repeated final-download timeout and improved download/transport evidence, and the still-open runtime-fixture and fresh storage-baseline/expendability gates. The matched negative requires separate authorization. Status pre-SHA `31fab8a269c65b277b6564191184d8210be2d6e153261d9a585dfbe56f59a4bc`; register pre-SHA `1b2010bd3a412d56e412b934af10708e62aa459ade41833bf4e336d59821a05b`. Read-back-verified backups are `EXEC-PROOF-STATUS.md.bak-rcp96-fastboot-positive-02` and `RESEARCH-REGISTER.md.bak-rcp96-fastboot-positive-02` in the session scratch directory; post-edit hashes are recorded in `rcp96-fastboot-positive-02-recording-result.json`.

---

### RCP-97 Addendum (2026-12-18T23:19:23Z) — X3 resolved; X1 host mechanism identified, physical gate open
Host-only ARM-semantics and emulator-fidelity work; no device operation or independent review. `verify_lidar_x3_alignment.py` SHA-256 `8e549ff3ef263a3ae2313126d4b5045f47730b6cb1bf29ca10d708a8d573b1d3` passed **10/10 checks**, report `generated/lidar-x3-alignment-fidelity.json` SHA-256 `a3bfa394cc084d95ce37cb4828a9be31b24eb89fa8526491b601a4a7069372ff`.

1. **X3 resolved [V host/static; physical fault unobserved]:** the pinned LK startup sets SCTLR.A=1 and clears M/C. ARM DDI 0406B Table A3-2 requires an alignment fault for every LDM form on a failed word-alignment check for either A value. Raw Unicorn accepts odd base `0x44fff061`; the explicit guard rejects it under A=0 and A=1, while aligned ARM/Thumb controls transfer. `EXACT-GEOMETRY-IRQ-RESULT.md` is therefore marked superseded for hardware semantics. This is an emulator-fidelity correction, not a physical exception or reboot observation.
2. **Alignment-hardened chains [V host execution; I fixture dependence]:** `verify_lidar_zero_callback_alignment.py` SHA-256 `37fbc94fbf07a135ad6e1d712a4a5d1d46b42f24d17fd97ec1023859ab9f039f` passed **6/6 checks**, report SHA-256 `489eb553006dc23f47e5347f27cc141f74363999efa993a3883d6aff2343d3aa`; `verify_lidar_real_sink_alignment.py` SHA-256 `d1bcac5ea0a9b3ff2b149385b0d94f84dcdfcb0110267c1929e35451b3d913eb` passed **6/6 checks**, report SHA-256 `20ab45c0fc3a3386731491edbae6acd3a4c357f4e0367785f6159b26b1148824`. Both aligned host chains retain their prior modeled outcomes with zero alignment events and zero sink calls in the zero-callback case. The guard covers emulated data accesses, not a complete CPU/MMU/USB/interrupt/reset model.
3. **X1 mechanism matrix [V host synthesis]:** `verify_lidar_x1_x3_mechanism_matrix.py` SHA-256 `ca5bfc5d59127a644a6101fff1eb6cb2ab30c6e6f3c3900793fef73a240f9b2d` passed **8/8 checks**, report `generated/lidar-x1-x3-mechanism-matrix.json` SHA-256 `14e68cde245b1d0b808280b948188dd23750165e8f61ad96c44787946fcfe561`. The identified host mechanism is the aligned sparse-epilogue saved-LR overwrite and free/return to a payload-selected Thumb address. Physical reachability remains unproved because the runtime fixture is hand-seeded and no exact LK runtime snapshot is available.

All four reports replayed byte-identically. `physical_execution_proved=false`; `control_transfer_proved=host-emulation-only`; `clean_return_proved=false`; `recovery_after_halt_proved=false`; hardware readiness **NOT ESTABLISHED**. No closed route was reopened and no payload, USB, storage, reset, or recovery command was issued. Next gate: exact-unit runtime-fixture validation/replacement and a discriminating observation channel; USB timeout/disconnect timing remains non-determinative. Backups and post-append hashes are recorded in `<cache>/scratch/rcp97-final-replay/rcp97-recording-result.json`.

---

### RCP-98 Addendum (2026-12-18T23:44:51Z) — host-only X1/X3 complete to the physical-evidence boundary
Host-only static/dynamic emulator work; no device operation or independent review. The six prior X3/alignment/mechanism/USB reports replayed byte-identically with **49/49 checks passing**. New abort, transport-fault, and synthesis verifiers add **38/38 passing checks**, each reproduced byte-identically.

1. **Real USB queue and transport-fault matrix [V host/static; I fixture dependence].** `verify_lidar_real_usb_queue.py` passed **9/9** (report SHA-256 `c92b46882113b49a5c615174a9d20996b586533fb2ff87abca6a7508077a074f`) and `verify_lidar_zero_callback_real_usb.py` passed **10/10** (report SHA-256 `caa50c31a2f7ce902d809de5135f364129dd2a9e8ed03a7f433cd2a7c237c35d`). The real queue logic now executes in the composed chain, but transport completion and exact-unit state remain synthetic. `verify_lidar_zero_callback_transport_faults.py` SHA-256 `4321c16dc49dfe0e386bddcfa877d371cf311f1c07a4b4a54aa9d21622b6d565` passed **15/15**, report `generated/zero-callback-transport-faults.json` SHA-256 `d0e137eba8eeaaf5424c7c58e0a5dd84c8351cd3608347c47116143804bda3f6`. Real response callers discard queue `r0`; wrap/final write and event errors do not change modeled stage-2 arrival or deliberate halt. The matched negative still suppresses `OKAYRCP96`. This is not physical transport or execution evidence.
2. **C16 label correction with terminal conclusion retained [V host/static/dynamic].** The historical verifier/design note swapped prefetch and data abort. The actual data path is vector `0x41e00010` → `0x41e192ec` → `0x41e22070` → `0x41e196a0`; prefetch is `0x41e0000c` → `0x41e192d0` → `0x41e22078` → `0x41e196b4`. `verify_lidar_abort_paths.py` SHA-256 `ae3026b5513bb3550e94ebfbaa7c6b77185406ee6b82f2aba024319d93173d95` passed **12/12**, report `generated/lidar-abort-path-fidelity.json` SHA-256 `92db793bb3bbacb69a6902d903e2821f8b03ce7d0b5c81dada97fc19ad16ba8e`: both real paths print the correct string, disable IRQs, and reach `0x41e10042` without return under synthetic exception state. The original C16 script/report/note and the corrected versions are hash-pinned in register RCP-98; C16 remains closed.
3. **Additive fidelity matrix [V host synthesis].** `verify_lidar_x1_x3_fidelity_matrix.py` SHA-256 `16313298b6b2fd4f56104ed8f38a9fb5093316f48a19703e4d426119dafc1531` passed **11/11**, report `generated/lidar-x1-x3-fidelity-matrix.json` SHA-256 `480a99092053b8dcff12007b301995e5874d44c11d1371a874172b3b760f1387`, verdict `X1_X3_FIDELITY_MATRIX_PASS__PHYSICAL_RUNTIME_GATE_OPEN`.

**Scope decision:** host-only X1/X3 research is complete to the current evidence boundary. X3 is resolved; X1 has an aligned sparse-epilogue host mechanism whose modeled transfer does not require USB queue success. Physical reachability remains unproved because the runtime fixture is hand-seeded and no exact-unit LK runtime snapshot or discriminating physical observation is available. `physical_execution_proved=false`; `physical_reboot_reproduced=false`; `control_transfer_proved=host-emulation-only`; `clean_return_proved=false`; `recovery_after_halt_proved=false`; hardware readiness **NOT ESTABLISHED**. No closed route was reopened and no payload, USB, storage, reset, or recovery command was issued. Next gate: exact-unit runtime-fixture validation/replacement and a separately authorized discriminating observation channel. Backups and post-edit hashes are recorded in `<cache>/scratch/rcp98-host-fidelity/recording/rcp98-recording-result.json`.

---

### RCP-99 Administrative Addendum (2026-12-18T23:48:04Z) — isolated replay verified; recording reference corrected
A fresh host-only scratch replay ran the ten RCP-96 through RCP-98 verifiers twice. Each run passed **113/113 checks**; all ten reports matched the repository byte-for-byte after each run, and the two logs were byte-identical. Evidence: `<cache>/scratch/rcp98-independent-replay-20261218T234700Z/repo/`; `replay-summary.json` SHA-256 `f3120694962bd57f11a3f6122beb40cee3cd12b60d35dc051fb613e8c51e9885`; both logs SHA-256 `326edec3e309c8c394a025eb04ec89411562e3982a4f6f741b5dbb3197ecf2e1`. This is reproducibility confirmation, not new technical evidence, independent review, or physical validation.

The RCP-98 recording-result file cited above was absent during read-back. RCP-99 supersedes that broken reference; replay and post-edit metadata are in `<cache>/scratch/rcp99-replay-recording/rcp99-recording-result.json`. The technical conclusion is unchanged: host-only X1/X3 work is complete to the current evidence boundary, with X3 resolved and an aligned sparse-epilogue X1 host mechanism. Physical reachability remains unproved because the runtime fixture is hand-seeded and no exact-unit LK runtime snapshot or discriminating physical observation is available. `physical_execution_proved=false`; `physical_reboot_reproduced=false`; `control_transfer_proved=host-emulation-only`; `clean_return_proved=false`; `recovery_after_halt_proved=false`; hardware readiness **NOT ESTABLISHED**. No device command was issued.

Status pre-SHA `be08b11ce9ce016cfda15a82deecfb04fad9cc481fc99243e791ed52d25d9c62`; register pre-SHA `4c7304e16d444fa86185d9ab9220b6d4f28cddde17e30912c0e34becb98ffd39`. Read-back-verified backups and post-edit hashes are recorded in `<cache>/scratch/rcp99-replay-recording/`.

---

### RCP-100 Device-Operation Addendum (2026-12-18T23:57:26Z) — approved X1/X3 negative control; NO_OBSERVATION
The user approved the exact negative-only operation and listed waivers with `APPROVE X1X3 NEGATIVE CONTROL 01`. Evidence: `<evidence>/20261218-x1x3-negative-control-01/`; `SHA256SUMS` SHA-256 `13bba601e4e1b74968ebe2512e26351c1349daed73d4ab9de6b08bcf6e79d696`; `result.json` SHA-256 `039ac4a9557953daa0320804744d4edba2367adb465dc3ad15a9f6252a7b13e7`; `kernel-usb.log` SHA-256 `09633bdb62a7db3e9256393d017ba5400a8a8b616f7b2e345b4eab3527166748`. The hash-bound waiver SHA-256 is `bb362c7ac5bb0462fb6cfcbdfb04285d51b97102d609519be734f8f877dfe191`; runner SHA-256 `5d0f293e8e58589232614c734480129c6c22a8644a576234cc735074bdb12155`. Independent review, a fresh storage baseline, and the unproved command boundary were waived only for this package; the asserted BROM route was not validated or invoked.

**Observed [O]:** the run started at `2026-12-18T23:56:00.857120Z`, finished at `2026-12-18T23:57:26.113843Z`, and exited 1. Identity matched the pinned LIDAR/build/unlock state; the serial is redacted. Ten leak download/`flash:unlock` pairs returned the expected `FAIL` payload, and the wrap pair returned empty-payload `OKAY`. The final negative `download:` request then timed out in `download.request` after `5000.23 ms` with `TransportError('bulk_read: LIBUSB_ERROR_TIMEOUT (-7)')`. No `DATA` response, final payload bulk write, final `flash:unlock`, final response, or `RCP96` was recorded. Classification: `NEGATIVE_NO_OBSERVATION`; the negative control did not complete.

**Passive USB observations [O]:** the redacted kernel log recorded fastboot disconnect at `23:56:57Z`, preloader enumeration at `23:56:59Z`, disconnect at `23:57:02Z`, a second preloader enumeration at `23:57:08Z`, disconnect at `23:57:11Z`, and fastboot re-enumeration at `23:57:14Z`. These are transport observations, not proof of execution, storage mutation, clean return, recovery, or reset cause.

**Boundaries and next gate [D]:** this run does not discriminate X1 or validate the hand-seeded runtime fixture. The final payload was not written by the runner, and the timeout does not establish whether the request reached device code. `physical_execution_proved=false`; `physical_reboot_reproduced=false`; `control_transfer_proved=host-emulation-only`; `live_command_boundary_proved=false`; `clean_return_proved=false`; `recovery_after_halt_proved=false`; `storage_write_observed=null`; hardware readiness remains **NOT ESTABLISHED**. No positive artifact, retry, post-final query, host USB reopen, reboot, erase, storage readback, BROM operation, or recovery command was performed. Any further device operation requires fresh exact authorization; exact-unit runtime-fixture validation/replacement and a discriminating observation channel remain the next technical gate.

Status pre-SHA `4d9b3a641272f9292715c1995e11feadabb6831770730d5b334fa13183f00240`; register pre-SHA `15c7e7a75b12bdb3e81f3a5b5e236060d999c63c93849438893da858dc36f79d`. Read-back-verified backups and post-edit hashes are recorded in `<cache>/scratch/rcp100-negative-control-recording/`.

---

### RCP-101 Device-Operation Addendum (2026-12-19T00:05:07Z) — approved X1/X3 positive control; NO_OBSERVATION
The user approved the exact positive-only operation and listed waivers with `APPROVE X1X3 POSITIVE CONTROL 01`. Evidence: `<evidence>/20261219-x1x3-positive-control-01/`; `SHA256SUMS` SHA-256 `d2d3af0794a8b40663d1287806009a02541c6f2b35c562cbf1ba3e629ae8f080`; `result.json` SHA-256 `83cce29cecdc0def43387874841f566c5fdf6c056ba161cfcd1979fab02d3202`; `kernel-usb.log` SHA-256 `5854364aed5994dd89218d2523a48bd5f4759b0a5dd0b21200363938a4a4f473`. The hash-bound waiver SHA-256 is `aa58568a8e91fb9e001d686a3fa2a2b54bc2788939ad972dcb86b9d6dc9693bc`; runner SHA-256 `8e6959a9a47d7c8887ac5e5df76f20444b2d139571043fa2346997cd8e9ff2c0`. Independent review, a fresh storage baseline, and the unproved command boundary were waived only for this package; the asserted BROM route was not validated or invoked.

**Observed [O]:** the run started at `2026-12-19T00:03:42.679678Z`, finished at `2026-12-19T00:05:07.928823Z`, and exited 1. Identity matched the pinned LIDAR/build/unlock state; the serial is redacted. Ten leak download/`flash:unlock` pairs returned the expected `FAIL` payload, and the wrap pair returned empty-payload `OKAY`. The final positive `download:` request then timed out in `download.request` after `5000.165 ms` with `TransportError('bulk_read: LIBUSB_ERROR_TIMEOUT (-7)')`. No `DATA` response, final payload bulk write, final `flash:unlock`, final response, or `RCP96` was recorded. Classification: `NO_OBSERVATION`; the positive control did not complete.

**Passive USB observations [O]:** the redacted kernel log recorded fastboot disconnect at `00:04:39Z`, preloader enumeration at `00:04:40Z`, disconnect at `00:04:43Z`, a second preloader enumeration at `00:04:50Z`, disconnect at `00:04:53Z`, and fastboot re-enumeration at `00:04:56Z`. These are transport observations, not proof of execution, storage mutation, clean return, recovery, or reset cause.

**Boundaries and next gate [D]:** this run does not discriminate X1 or validate the hand-seeded runtime fixture. The final payload was not written by the runner, and the timeout does not establish whether the request reached device code. RCP-100 and RCP-101 both stopped at the final `download:` request boundary, without identifying the cause. `physical_execution_proved=false`; `physical_reboot_reproduced=false`; `control_transfer_proved=host-emulation-only`; `live_command_boundary_proved=false`; `clean_return_proved=false`; `recovery_after_halt_proved=false`; `storage_write_observed=null`; hardware readiness remains **NOT ESTABLISHED**. No negative artifact, retry, post-final query, host USB reopen, reboot, erase, storage readback, BROM operation, or recovery command was performed. Any further device operation requires fresh exact authorization; exact-unit runtime-fixture validation/replacement and a discriminating observation channel remain the next technical gate.

Status pre-SHA `7177f86c7f4ea8a1e388e45dc055f3ab9e7ce4a7e42ce6bb2b59a631f8dc7e65`; register pre-SHA `527875cd4df8f9ff7fdcdf895bfbaab4d25fab8343980a8ecf82762e0803d58f`. Read-back-verified backups and post-edit hashes are recorded in `<cache>/scratch/rcp101-positive-control-recording/`.

---

### FILL chunk addendum (2026-12-19) — alternative control-transfer primitive

The FILL chunk is a new candidate mechanism that uses the forged free node state (S=0x41E51560, after 10 leaks) to allocate from the forged free node (Q=0x15C00). The fill writes the pattern V=0x44FFF001 (stage-2 Thumb address) to the buffer, corrupting the saved-LR/PC slots. The corrupted stack allows control transfer to the stage-2 payload.

**Key difference from DONT_CARE:**
- DONT_CARE: allocation+free corrupts the heap → data abort → watchdog reset
- FILL: fill overflow corrupts the stack → control transfer (no reboot needed)

**Parameters:** `blk_sz=0x15BF8`, `fill pattern V=0x44FFF001`, `chunk_type=0xCAC1` (FILL), `chunk_sz=0`, `chunk_total_sz=16`.

**Verification:** the FILL chunk verifier (`verify_lidar_fill_chunk_write_primitive.py`) confirms `control_transfer: CONTROL_TRANSFER_PROVED_HOST_ONLY` and `immediate_derived_write_outside_heap_or_sentinel: false`. The FILL chunk is a valid control-transfer primitive using a different mechanism from DONT_CARE.

**Boundaries:** `physical_execution_proved=false`; `control_transfer_proved=host-emulation-only`; `hardware_readiness=NOT ESTABLISHED`. The FILL chunk is an alternative to the DONT_CARE chunk; both use the forged free node state.

**Evidence:** `verify_lidar_fill_chunk_write_primitive.py`, `emulate_fill_control_transfer_v2.py`, `generated/lidar-fill-chunk-write-primitive.json`, `generated/lidar-fill-control-transfer-emulation-v2.json`.
