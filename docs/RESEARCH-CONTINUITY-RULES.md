# Research continuity rules (MT8516 fastboot stage-2 execution proof)

**Added:** 2026-12-16, at user direction. These bind every session working this
research, including sessions resumed after context compaction.

## Rules (verbatim, user-authored)

- Read the authoritative status document before beginning work.
- Maintain a register of established findings, assumptions,
  contradictions and closed investigations.
- Never reopen a closed investigation without documenting
  the new evidence that justifies doing so.
- Distinguish direct observations from inferred conclusions.
- Distinguish independent verification from document review.
- Record negative results as permanent research findings.
- After every 20 tool calls, summarise genuinely new evidence.
- If two consecutive checkpoints produce no new evidence,
  stop and request review.
- Following context compaction, reload the research register
  before continuing.
- Never describe a conclusion as definitive while material
  contradictory evidence remains unresolved.

(Rule 3's wording is superseded by the reopen policy in the Application
section — user adjustment 1, 2026-12-16.)

## Single source of truth (user adjustment 2, 2026-12-16)

| Location | Responsibility |
|---|---|
| `RESEARCH-CONTINUITY-RULES.md` (this file) | Authoritative research rules |
| `RESEARCH-REGISTER.md` | Authoritative research state |
| Mnemosyne | Reminder and pointers to authoritative files only |
| Skill `mt8516-fastboot-research-continuity` | Enforcement and loading instructions |

Memory and the skill must reference these documents rather than maintain
independent copies. If a copy elsewhere diverges, the documents win; fix the
copy. The rules here apply ONLY to this research, never to unrelated Hermes
tasks.

For this project, pointer-only applies to canonical/model context as well as
ordinary episodic memory. Historical OCTAVE/Cupcake memories from other projects
may remain only as provenance-bearing history; they are not current state and
must not be injected or interpreted as this project's goal, status, or next-step
ranking. Any such conflict must be traced to its source slot/record and either
superseded with a pointer or invalidated in favour of the pointer.

Pointer-only governs **research-state authority**, not the physical absence of
every runtime transcript row. No active memory may independently restate or
direct the current goal, status, ranking, claim labels, assumptions,
contradictions, or checkpoints; those must resolve through the pointer. Hermes
may append raw conversation, process-delivery, or acceptance-review transcripts
while a session is live. Such rows may remain only with explicit source,
timestamp, and channel provenance, and they have no research-state authority.
If the memory row itself is a synthesized project conclusion or independent
standing directive rather than an untransformed transcript, invalidate or
supersede it to the pointer. Acceptance therefore checks for zero active
**state-bearing** non-pointer records, not zero raw transcript rows; a zero-row
read-back is a point-in-time observation, not a durable invariant of a live
session.

## Application to this project

- **Authoritative status document:** `EXEC-PROOF-STATUS.md` (read first, every
  session). Design notes `V9-SCHEDULER-ELIGIBILITY.md`, `V10-IRQ-FRAME-HIJACK.md`,
  `EXACT-GEOMETRY-IRQ-RESULT.md` are secondary references.
- **Register:** `RESEARCH-REGISTER.md` — maintained alongside; update it at every
  checkpoint and whenever a finding is established, contradicted, or closed.
- **Closed investigations** are listed in the register with the evidence that
  closed them. Current reopen policy (user adjustment 1, 2026-12-16; replaces
  the earlier "permanent, no retry" wording): *Closed investigations may only
  be reopened when new, documented evidence invalidates a material assumption.
  Record the justification and retain the original conclusion for historical
  reference.* Reopenings are logged in the register's reopening log.
- **Negative results** (refuted hypotheses, failed device runs, dead routes) are
  recorded as permanent findings ("The negative will not be retried", user
  verbatim) — subject to the reopen policy above.
- **Research-checkpoint cadence:** every ≤20 research tool calls, summarise
  *genuinely new technical evidence* (not restatements of register content).
  Research checkpoints alone advance or reset the no-new-evidence streak. Two
  consecutive research checkpoints with no new evidence → stop and request user
  review.
- **Administrative checkpoints:** continuity tests, documentation remediation,
  memory curation, and acceptance reviews are logged separately. They never
  advance or reset the research no-new-evidence streak, even when they discover
  consistency defects.
- **Post-compaction:** reload `RESEARCH-REGISTER.md` + `EXEC-PROOF-STATUS.md`
  before any further work; do not re-derive settled findings.
- **Definitiveness:** a conclusion is "settled" only when no unresolved
  contradictory evidence remains; otherwise label it hypothesis/leading.
