# Review adjudication — independent review of 2026-12-12

Scope: response to the independent review of commit 1628a06. Every claim below
was re-checked against the repository state, not assumed.

## Confirmed by re-inspection

1. **exec_proven terminology (§4)** — CONFIRMED DEFECT. The `prove_execution`
   cases in `target1_multi_results.json` carry `exec_proven: true`, and that
   label overstates: it records "the harness executed a stage-2 blob it had
   itself planted", not observed end-to-end execution. Accepted; superseded by
   the phase-1/phase-2 modelled-transfer note in the README.
2. **Normal-input controls (§2)** — CONFIRMED. `baseline_valid_raw` and
   `fill_normal` record `oob_writes=0, sentinel intact` on all three builds;
   the malformed-FILL cases record corruption on all three.
3. **Storage sink in device-shaped run (§5)** — CONFIRMED. Phase 2 records one
   sink call (`part_off=0, length=512`) via the emulated wrapper; "absence of
   storage calls" in parser-only runs means nothing about full-path behavior.
   The 512-byte write is part of the PROOF artifact, not a persistent write.
4. **Script safety (§6)** — CONFIRMED. `run_poc_lidar.sh` defaults are
   destructive-adjacent: L41/L45 stage+flash with failure suppressed
   (`|| true`), L36 asserts recovery semantics not validated for Octave-class
   devices. Do not run unmodified against hardware.
5. **Test-count classification (§8)** — CONFIRMED with one correction: the
   malformed-FILL corruption is a *positive* on 3 cases; the RAW-OOB-read
   cases only record an enlarged sink length (indirect); execution-proof cases
   are inconclusive. 9 supportive / 6 inconclusive matches the records.
6. **SAFE terminology (§9)** — ACCEPTED. The verdicts in AUDIT-REPORT.md mean
   "no vulnerability demonstrated in the reviewed scope", not proof of safety.
   Read them that way.

## Corrections to the review

- **Provenance (§7)**: the review's worry is resolved — payload extraction is
  deterministic and verified. `PROVENANCE.md` (this commit) records the rule
  (`payload = image[0x200 : 0x200 + dsize]`, magic/dsize header fields) and
  matches all three recorded payload hashes exactly, including the review's
  own quoted values (fc17254d…, 84b95a0d…). The review's "does not establish"
  was accurate at the time; it is now established.
- **Review's own figures**: the review quotes "phase 1 sink calls: none" —
  correct; and "phase 2 storage sink call 1" — correct. No correction needed;
  recorded here to close the loop.

## Remediation status

| Review item | Status |
|---|---|
| P0 observed/inferred separation | DONE — this file + README exec notes |
| P0 withdraw RAM-only safety claim | NOTED — README already flags the script as owner-run; scripts kept for the record but marked unvalidated |
| P0 correct test reporting | DONE — counts above; JSON untouched (raw record) |
| P1 provenance | DONE — PROVENANCE.md |
| P1 parser mitigation / regression | OUT OF SCOPE here — research repo, no product patch |
| P1 storage safety assessment | DONE — device_chain notes |
| P2 disclosure | Owner's call; no third-party data involved |

Nothing in this commit changes any emulator input, image byte, or result JSON:
documentation and provenance only.


## Second evidence review (2026-12-12, same day) — adjudication 2

A second independent evidence review graded the repo 6.4/10 and raised 30
findings. All 30 were re-checked against the files; corrections applied in
commit 7193344:

- F05: Addendum 3 "PROVEN (emulator)" list renamed OBSERVED-IN-EMULATOR with
  an explicit "MODELLED, NOT OBSERVED" bullet for the abort→PC transfer.
- F13: step count corrected to 33,558,489 (transcription error, Δ=200,000).
- F14/F09: README now states the 5+1 lidar-only case split and the correct
  Target-3/4 bounded verdicts.
- F15: Addendum-2 banner discloses pc_control_demo_result.json was never
  committed (scratch-only).
- F18/F19/F24: superseded-status banner added to Addendum 3; the addendum's
  "non-destructive default" claim is now marked REJECTED (potentially
  destructive; sink ABI unconfirmed).
- F08/F10: SAFE verdicts now carry the bounded-terminology banner ("no
  vulnerability demonstrated within reviewed scope", not proof of safety).
- F25/F26 (provenance): confirmed closed by the reviewer's independent
  hash verification.

Remaining open items (accepted, not yet actioned):

- [x] P1 claim-evidence register (evidence taxonomy per conclusion) — ARTIFACTS.md §3
- [x] P1 extended manifest covering the generated binaries — ARTIFACTS.md §1
  (sparse_poc_lidar.bin/stage2.bin hashed; generator rule verified bit-exact)
- [x] P1 interpretation record for the raw JSONs — ARTIFACTS.md §2
- P2 no numerical or citation discrepancies remain (verified: step count,
  case counts, file references all reconciled in 7193344).

The second review's own numbers were checked: its quoted payload sizes/hashes,
case classifications and script line numbers all matched the repo.


## Third evidence review (2026-12-12) — adjudication 3

A third independent review audited Addendum 4 (the abort-handler disproof).
All findings re-checked against the files; corrections applied in the
adjudication-3 commit:

**Accepted and fixed:**
- A04: halt routine's counter-dependent branch now documented (both branches
  terminate; counter gates only the first-entry IRQ-disable call).
- A05: the trampoline table has FOUR entries (`0x41e220a0/c0/d0/d8`), not
  three; the mapping is positional; corrected in Addendum 4.
- A07: the SMC path (`0x41e193e8`) is now described as a separate termination
  path, not part of the traced abort sequence.
- A08: per-build Octave exception traces COMPLETED (handlers → dispatcher →
  halt → dead loop for both builds); classification upgraded
  STATIC_INFERRED → STATIC_OBSERVED (High). Evidence committed as
  `exception_path_2019.asm` / `exception_path_2023.asm`.
- A10: "recovery only via BROM" softened — the handler analysis does not
  enumerate recovery mechanisms; that remains owner-provided context.
- A12: committed `exception_path_lidar.asm` (+ 2019/2023 files) so the
  categorical disproof is independently checkable.
- P01/P02: Addendum 3's unwind narration now carries a RETRACTED banner; the
  abort-unwind item removed from the "pending hardware" list (now marked
  disproven, struck through).
- P06/S08: README physical-testing guidance withdrawn for ALL builds (the
  execution-proof rationale no longer exists; a run has no proof value).
- S01–S06: both physical-test scripts rewritten with WITHDRAWN headers;
  halt/wedge is no longer described as an execution-proof signature.
- P12: device_chain_lidar.py docstrings corrected (phase 2 marked
  COUNTERFACTUAL/historical; the "physical proof of execution" claim
  retracted).
- §4 taxonomy: ARTIFACTS.md separates evidence type (STATIC_CONTRADICTION)
  from claim status (Disproven); pinned-commit reference updated; the
  capstone citation corrected (decode verified in-session, not in the JSON).

**Not accepted (with reasons):**
- A02/A03 stand as the reviewer accepted them.
- A04's "broader than the presented trace": now moot — both branches
  documented and both terminate.
- A09: agreed and already conditional in the text ("expected", not
  "observed"); no change needed beyond what P06 fixes.

The reviewer's proposed authoritative-conclusion wording is adopted
substantially verbatim in README "Execution-control state".

## Fourth evidence review (2026-12-12) — adjudication

Baseline 81a0a1b. Reviewer: independent documentation/evidence-discipline
audit of Addenda 5/6/6b/6c (21 findings: 1 blocker, 14 major, 6 minor).

Accepted and fixed:
- F02 (trampoline mis-decode `bx r2` → corrected `bx pc`, bytes 78 47) —
  the only factual error; fixed in Addendum 6 text.
- F01 (no committed disassembly evidence) — `scheduler_chain_lidar.asm`
  added (shim→dispatcher→tick→scheduler→tail→switch, capstone 5.0.7).
- F03 (interrupt-state overclaim) — instruction-absence observation now
  separated from the runtime IRQ-state inference (NOT_ESTABLISHED).
- F04 (unmeasured timing window) — window-size language removed; static
  bound vs measured time distinguished.
- F06 (single-instance ≠ autonomous execution) — 6c claim reworded to
  "one instance, two harness-mediated phases".
- F07 (helper-substitution disclosure) — now explicit in 6c text.
- F08 (arrival vs execution) — the demos' observation semantics now
  documented; stage-2's own store effect (0x45fff000 = 0xc0ffee10) is the
  completion evidence, memory-checked in the committed run.
- F09 (frame-paint observation) — hook comment now states single-event
  semantics.
- F10 (bookkeeping generalisation) — 6b wording narrowed to the specific
  observed bitmap store.
- F11 (fixture state in conclusions) — carried into the register rows and
  the limitation statement.
- F12 (run records) — full revision-pinned records committed under
  `demo_runs_2026-12-12/`.
- F14 (exhaustive-search assertion) — reworded as bounded investigation.
- F15 (Addendum-5 stale conclusion) — marked HISTORICAL/superseded.
- F16 (Addendum-6 premature end-to-end) — scoped to the standalone step.
- F17 (sole-remaining-gap collapse) — replaced by a complete limitation
  statement listing all four condition classes.
- F20 (README inventory) — new files added to the contents table.
- F21 (new-experiment provenance) — producing-revision note added to
  ARTIFACTS.md; demos now have committed run records.
- F22 (authoritative conclusion) — extended with the conditional
  emulator-observation status of Addenda 6-6c.
- F23 (physical-testing scope) — withdrawn-procedure wording retained;
  scheduler route explicitly does not reinstate it.

Rejected: none. The reviewer's proposed claim-evidence table was adopted
into the register rows above (as rows, not as a reclassification of the
corruption finding, which stands).

Net effect on the headline claim: the scheduler-transfer mechanism
remains EMULATOR_OBSERVED with the harness conditions now disclosed in
the claim register; the on-device question (timing + interrupt state)
remains NOT_ESTABLISHED and hardware-gated.

## Fifth documentation audit (2026-12-12) — adjudication

Baseline bd57f6d (post-adjudication-4). Reviewer: documentation audit of
the adjudication-4 remediation (17 findings: 1 blocker, 8 major, 6 minor,
2 positive). Rating 7.4/10.

Accepted and fixed in this adjudication:
- F01 (BLOCKER, producing revision): confirmed — the committed
  composed-chain run record contained bd57f6d-only output fields while
  naming 81a0a1b (a dirty-worktree run, mislabelled). All three records
  regenerated from the clean worktree at the remediation commit, now
  carrying producing_commit + clean-worktree flag + script sha256 +
  environment; round-trip checked (record commit/sha == disk/HEAD).
- F02 (effect evidence attributed to 6b): confirmed — the store-effect
  sentence was in Addendum 6b; moved out, 6b now claims arrival only and
  points at 6c for effect verification.
- F03 (producing-revision note conflates production and introduction):
  note rewritten — script introduction commits vs evidence-file
  introduction commit distinguished, the mislabelled-record incident
  disclosed.
- F04 (run-record description): now states stderr is a TAIL (complete
  capture not retained) and lists the actual metadata fields.
- F05 (Addendum 5 absent from register): bounded-negative row added
  (historical status, bounded scope, algebra conclusive for its category).
- F06 (physical execution control): separate NOT_ESTABLISHED row added.
- F07 (composed register row limitations): row now links to the complete
  four-class limitation statement in Addendum 6c.
- F08 (README IRQ overclaim): README now states the instruction-absence
  observation and marks on-device IRQ state NOT_ESTABLISHED.
- F09 (6b timing assertion): "multi-millisecond window (IRQs on)"
  removed; aligned with Addendum 6's no-duration-claimed wording.
- F10 (6/6b "end to end" scope): overall-status block reworded to
  standalone-only with explicit chronology note that 6c supersedes it.
- F11 (README bookkeeping): narrowed to the specific bitmap-store
  observation.
- F12 (authoritative conclusion): fourth limitation class
  (observation-hook semantics) added.
- F13 (docstrings): scheduler demo docstring now says arrival (effect
  verification in 6c); composed docstring now discloses helper
  substitutions and the observation phases (freeze hook + store-effect
  check).
- F14 (contradictory comments): obsolete one-instruction/movs-0x42
  comment removed; single description of the count=4 store-effect
  procedure remains (value corrected to 0xc0ffee10).
- F15 (unsupported parser-window citation): confirmed — the window was
  NOT in the evidence file. First fix appended a parser-window dump that
  was itself found INCOMPLETE at review 6 (capstone's linear sweep
  stopped at 0x41e1e2d6 on zero padding); corrected at 5ff5ff4 with full
  [0x41e1e148, 0x41e1e6c0) coverage — 565 decoded instructions + 3
  annotated undecodable data halfwords, zero cpsid/cpsie/msr among
  decoded entries. The citation is now true; coverage independently
  confirmed by review 6 (99.0% explicit bytes, remainder zero padding).
- F16 (trampoline consistency): confirmed resolved (positive).
- F17 (adjudication-4 "fixed" statuses): this section supersedes the
  status table; partially-resolved items are now actually resolved.

Rejected: none.

Records regenerated at: a9d5ab5 (clean worktree, scripts sha-verified).

## Sixth documentation audit (2026-12-12) — adjudication

Baseline 5ff5ff4 (post evidence-correction). Reviewer: documentation
audit of the adjudication-5 remediation (18 findings: 0 blockers, 0
major, 10 minor, 8 confirmations-of-fix). Rating 9.0/10. Independent
verifications by the reviewer: 3/3 script sha256s vs producing commit,
git blob agreement, parser-window coverage (99.0% explicit bytes,
remainder zero padding).

Accepted and fixed in this adjudication (editorial close-out):
- F02: manifest regeneration references corrected bd57f6d → a9d5ab5
  (two places).
- F03: producing-revision note now distinguishes INTRODUCTION
  (bd57f6d), CORRECTION (a9d5ab5) and EXTENSION/annotation-normalisation
  (5ff5ff4, this revision) of the evidence files.
- F04: parser-window appendix header now states the end address as
  exclusive: [0x41e1e148, 0x41e1e6c0).
- F05: .hword annotations now show RAW bytes (a7ff / ffff / fcff) with
  the interpreted LE value in the annotation, matching the byte
  convention of every decoded row.
- F06: instruction-absence header qualified — the claim covers the
  DECODED instructions; undecoded data halfwords are annotated; runtime
  interrupt state stays NOT_ESTABLISHED.
- F07: adjudication-5 F15 entry rewritten — discloses that the first
  appendix was incomplete (sweep stopped at 0x41e1e2d6) and was
  corrected at 5ff5ff4; stale 161/160 figures removed.
- F09: separate register row added for the parse-window instruction-
  absence observation (STATIC_OBSERVED, decoded-subset scope, with the
  NOT_ESTABLISHED runtime classification cross-referenced).
- F11: "structurally live" phrase replaced with a conditional inference
  statement (IF a tick is delivered... — occurrence NOT_ESTABLISHED).
- F12: report now cites marker ARRIVAL (legacy key, per script
  semantics) and the store-effect verification as separate recorded
  results; annotated sample JSON added.
- F13: scheduler_transfer_demo register/inventory wording narrowed to
  harness-conditioned chain execution + arrival.
- F15: context-switch demo docstring now documents arrival-only
  observation semantics and points at the composed demo for effect
  verification.
- F17: composed docstring phrase narrowed — the corruption observation
  is the lr-slot overwrite in the paint band, not a verified-complete
  saved frame; "marker executes" replaced with the arrival/effect split.

Rejected: none. F01/F04/F08/F10/F14/F16/F18 confirmed resolved
(positive); reviewer's hash and coverage verifications accepted.

NOTE (provenance discipline): F15/F17 docstring edits change the demo
scripts' sha256s; the run records in demo_runs_2026-12-12/ were
regenerated AFTER these edits from the clean worktree at this
adjudication's commit, so record hashes match the committed scripts.
