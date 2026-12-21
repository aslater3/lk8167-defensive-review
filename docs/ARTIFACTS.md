# Generated-artifact manifest and claim-evidence register

Closes the two actionable P1 items from the second evidence review
(extended provenance; claim-evidence register). Commit-pinned: f38d81d
(manuscript corrections through that commit; see git log for the manifest
revision that introduced each classification).

## 1. Generated binary artifacts

### sparse_poc_lidar.bin — 608 bytes

- sha256: `16581f4c500c574348fb31b09227ce4739df97c4e655a2ae4b4a32811c678864`
- Generator rule (deterministic, verified bit-exact 2026-12-12):
  `sparse_header(0xFFFFFFC1, 0, 1) + fill_chunk(0xFFFFFFC1, 0x44FFF061)`
  (44 bytes) left-justified with 0x00 to offset 0x60, then `stage2.bin`
  (512 bytes) appended → 608 bytes.
- Producer: `target1_multi_lk_emu.py` (`sparse_header`, `fill_chunk`,
  `_dev_stage2` builders); producing commit for the builder code: 7193344.

### stage2.bin — 512 bytes

- sha256: `d4f672b4814153e64befc46141f4eab966a544bd0b41a7b09d2ea8cd33e7b66f`
- Generator rule: `_dev_stage2()` — 12 Thumb16 halfwords
  (4800 4900 4a00 2300 b082 2500 9501 9500 4c00 47a0 e7fe bf00) plus literal
  pool at +0x18 (PART_OFF=0, FLAG_SRC=0x44FFF0C0, LEN=0x200,
  SINK=0x41E13BFC) left-justified to 512 bytes. Literal immediates computed
  from `(io+4) & ~3`; the decode was verified with capstone during stage-2
  construction (session record; the JSON itself holds execution/sink records,
  not the disassembly).
- Producing commit for the builder code: 7193344.

### Exception-path evidence (static, per build)

- `exception_path_lidar.asm` — vector stubs, 4 Thumb handlers, dispatcher
  tail, halt routine (0x41e1003c = `blx 0x41e191c4; b .` dead loop)
- `exception_path_2019.asm` — 2019 handlers (`bl 0x41e1aab4` ×4) + dispatcher
  tail (halt call `0x41e1ac74` → `0x41e2002c`) + dead loop (`0x41e11510`)
- `exception_path_2023.asm` — 2023 handlers (`bl 0x41e1a5cc` ×4) + dispatcher
  tail (halt call `0x41e1a78c` → `0x41e1fb48`) + dead loop (`0x41e111c0`)

All three builds share the identical non-returning halt shape: counter →
IRQ-disable → dead loop. The abort path never unwinds on any build.

### Context-switch transfer demo (Addendum 6)

- `context_switch_transfer_demo.py` — executes the firmware's own
  `arm_context_switch` (0x41E18EFC) against a painted saved-context frame;
  PC lands on the painted value for both ARM (0x44FFF060) and Thumb
  (0x44FFF061) paint variants. Harness supplies only the two thread-struct
  fields the scheduler itself passes. Static chain: IRQ shim 0x41e1930c →
  dispatcher 0x41e0fe50 → reschedule 0x41e220f8 → tick 0x41e1a294 →
  scheduler 0x41e19fd0 → switch 0x41e19b14 → 0x41e18efc.
- `scheduler_transfer_demo.py` — full dispatch path: the binary's own
  scheduler (0x41e19fd0 bitmap scan + queue dequeue + state stores) and
  context switch execute through the complete dispatch chain in one
  emulator run with harness-supplied scheduler state; PC arrives at the
  painted Thumb stage-2 marker address (0x44fff060) and the scheduler's
  own bitmap bit is cleared by its own code. Arrival observation; effect
  verification is the composed demo's (Addendum 6c). See Addendum 6b.
- `composed_chain_demo.py` — single-session composition: real parser paint
  (phase 1, frozen at the lr-slot store) → real scheduler + context switch
  (phase 2, same memory) → PC on the painted value, stage-2 marker
  executed. No stitched sessions. See Addendum 6c.
- `scheduler_chain_lidar.asm` — committed disassembly of the full
  scheduler chain (shim/dispatcher/tick/scheduler/tail/trampolines/
  context switch), produced with capstone 5.0.7 from
  `images/lidar/lk_a.bin` (payload `ad322bf2…`); producing commit for the
  addenda-6 evidence: this file's introduction commit (see git log).
- `demo_runs_2026-12-12/` — run records for all three demos: full stdout,
  stderr TAIL (complete stderr capture is not retained), returncode,
  producing commit, script sha256, and execution environment
  (python/unicorn/capstone versions). Regenerated from the clean a9d5ab5
  worktree (see producing-revision note below).

Producing-revision note (revised per adjudication 5, F01/F03): the three
demo SCRIPTS were introduced at 9cc9016 (context-switch), 7a8021a
(scheduler) and 81a0a1b (composed); the composed script's effect-check
changes were introduced at bd57f6d. The earlier run records committed at
bd57f6d mistakenly carried 81a0a1b as their producing revision while
containing bd57f6d output fields (dirty-worktree run, mislabelled) —
regenerated 2026-12-12 from the clean a9d5ab5 worktree with script
sha256s (introduction of the corrected records: a9d5ab5). The evidence
file `scheduler_chain_lidar.asm` and the run-record files were first
INTRODUCED at bd57f6d (adjudication 4); the records were CORRECTED at
a9d5ab5 (adjudication 5); the disassembly appendix was EXTENDED to the
full parser window at 5ff5ff4 (post-adjudication-5 correction) and its
data annotations normalised in this revision. The manuscript
baseline pinned at the top of this file (f38d81d) predates all of them.

Both artifacts are HARNESS_GENERATED (no device contact). They are *inputs
to* a would-be physical test, retained as historical research artifacts —
see the unvalidated-for-hardware banner in AUDIT-REPORT.md Addendum 3.

## 2. Result-record interpretation (raw JSONs stay untouched)

| JSON field | Interpretation |
|---|---|
| `oob_writes` | EMULATOR_OBSERVED — count of out-of-chunk heap writes by the fill loop during that run |
| `sentinel` | EMULATOR_OBSERVED — whether the mapped canary word was intact at run end |
| `exec_proven: true` | HARNESS_MODELLED — the harness planted stage-2 and started a run at it; NOT observed end-to-end execution. Superseded by the two-phase note in README. |
| `sink_calls` | EMULATOR_OBSERVED — calls to the *emulated* sink stub; not evidence of physical storage effects |
| `phase2.stage2: true` | EMULATOR_OBSERVED — the phase-2 emulator (started by the harness at stage-2 entry) executed the blob |
| `phase2.phase2_err` | EMULATOR_OBSERVED — the phase-2 run ended on an invalid instruction (unmodelled code after the sink stub); expected, immaterial to the sink call itself |

## 3. Claim-evidence register (major conclusions)

| Claim | Evidence | Type | Confidence | Limitation |
|---|---|---|---|---|
| FILL underallocates for blk_sz ≥ 0xFFFFFFC1 (3 builds) | disassembly 0x41e1e23a–4a (lidar), 0x41e1fa7e (2019), 0x41e1f59a (2023); alloc records in results JSON | STATIC_OBSERVED + EMULATOR_OBSERVED | High | Emulator allocator model approximates dlmalloc |
| Ascending fill paint overruns the chunk (3 builds) | `target1_oob_write` cases: oob_writes=1, sentinel broken, ×3 | EMULATOR_OBSERVED | High | Bounded input; not full-device path |
| Normal-input controls clean (6 cases) | `baseline_valid_raw`, `fill_normal`: 0 OOB, sentinel intact, ×3 | EMULATOR_OBSERVED | High | Control coverage = these inputs only |
| Paint crosses thread stack; aborts at DRAM edge (lidar) | device_chain_result.json: 8192 C-words 0x44010000–0x44017ffc, fault @0x46001000 | EMULATOR_OBSERVED | High | Map layout is the harness's device model |
| Abort → PC transfer into stage-2 | **RETRACTED / DISPROVEN** (STATIC_CONTRADICTION) — LK abort handler halts on all 3 builds (traced: lidar `0x41e1e7ec`→`0x41e1003c` `b .`; 2019 `0x41e2002c`→`0x41e11510`; 2023 `0x41e1fb48`→`0x41e111c0`) | Disproven for the LK abort path | — | A physical PoC would hang, not transfer; corruption findings unaffected |
| Stage-2 reaches sink with chosen (off,src,len) | phase2.sink_calls | EMULATOR_OBSERVED (of a stub) | Medium | Sink ABI unconfirmed; stub ≠ real eMMC path |
| Pre-parse write/erase-shaped sink call (3 builds) | lidar 0x41e1e0b0; 2019 0x41e1f8c2; 2023 0x41e1f3de | STATIC_OBSERVED | Medium | Call semantics (erase vs write) unresolved — inferred |
| Octave physical testing unsafe without BROM | structure above + owner's no-BROM statement | INFERRED | High (conditional) | Depends on owner's recovery-path claim |
| Target 2 (temp-unlock) no bypass demonstrated | gate 0x41e01e52, RSA 0x41e19c64, commit 0x41e019a8 | STATIC_OBSERVED | Medium | Bounded scope; not a safety proof |
| Targets 3/5 no vulnerability demonstrated | report sections; zero xrefs for swdl/kbpf | STATIC_OBSERVED | Medium | Absence of evidence within reviewed scope |
| Target 4 not LK-resident | zero code references to KBPF/preloader fns | STATIC_OBSERVED | Medium | "Where it resides" NOT_ESTABLISHED |
| Scheduler chain static decode (shim→…→switch, lidar) | `scheduler_chain_lidar.asm` (capstone 5.0.7, addresses per Addendum 6) | STATIC_OBSERVED (author-verified; NOT independently re-verified — see review 4 F01) | Medium | Reviewer declined instruction-level re-verification |
| Transfer via `arm_context_switch` from painted frame (standalone) | `context_switch_transfer_demo.py` + run record | EMULATOR_OBSERVED (harness-conditioned: r0/r1 supplied) | High (in-emulation) | Preconstructed state; no scheduler run |
| Full dispatch path transfer (standalone) | `scheduler_transfer_demo.py` + run record | EMULATOR_OBSERVED (harness-conditioned: scheduler state supplied) | High (in-emulation) | Fixture wiring for tail r1 documented in script |
| Paint→transfer composition, one emulator instance + one memory image | `composed_chain_demo.py` + run record; store effect *0x45fff000=0xc0ffee10 verified | EMULATOR_OBSERVED (two harness-mediated phases) | High (in-emulation) | FULL limitation set applies (AUDIT-REPORT.md Addendum 6c statement): harness-supplied state, modelled transition, helper stubs outside dispatch path, observation-hook semantics |
| Stage-2 instruction effects after transfer | composed demo store check (before=0x0 → after=0xc0ffee10) | EMULATOR_OBSERVED | High (in-emulation) | Effect verified for the planted blob's own store only |
| Normal-flow PC-control routes other than preemption (controlled paint, post-loop return, RAW/CRC) — none found | Addendum 5 (bounded investigation of four categories; algebra + disassembly) | STATIC_OBSERVED + arithmetic | Historical (superseded by Addenda 6-6c for the preemption route only) | Bounded scope, not exhaustive coverage; controlled-paint algebra is conclusive for its category |
| Physical execution control on device | — | NOT_ESTABLISHED | — | No physical run performed or scheduled; emulator observations carry harness conditions |
| Parse-window instruction absence (no cpsid/cpsie/msr among decoded insns, [0x41e1e148,0x41e1e6c0)) | scheduler_chain_lidar.asm appendix (565 decoded + 3 annotated data halfwords) | STATIC_OBSERVED (decoded subset; undecoded spots annotated) | High (for the decoded subset) | Decoded-coverage claim only; runtime interrupt state remains NOT_ESTABLISHED |
| On-device tick timing / interrupt state / scheduling occurrence | — | NOT_ESTABLISHED | — | Requires hardware; no timing model offered |
