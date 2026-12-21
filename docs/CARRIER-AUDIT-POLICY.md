# Carrier audit policy for RAM-oracle iterations

## Default: reuse the pinned clean baseline

Exact-unit RAM-only product-oracle iterations may reuse a previously passing baseline
report. A fresh BROM/DA audit is no longer required before every matched payload.
The runner still verifies the report's exact SHA-256 and requires:

- forced-tick baseline variant and passing verdict;
- exact temporary carrier GPT hash;
- unchanged protected Kaeru first MiB;
- exact baseline marker sector;
- exact target MEID;
- zero writes and no reboot during the audit.

This exemption is limited to the pinned V7 RAM-oracle class: a 236-byte sparse image
downloaded to stock fastboot, one `flash:unlock`, bounded EP0 stimulation stopped on
the first timeout/error, response read, and at most one same-session product query.
Repeated audits after earlier payloads found the carrier GPT, Kaeru region, and marker
unchanged.

## Inverted trigger: require a fresh audit after state-change risk

Require a new exact-unit BROM/DA audit before the next payload after any of:

- an observed persistent write or erase;
- an operation whose persistent write outcome is unknown;
- GPT/carrier activation, restoration, or replacement;
- recovery or cleanup writes;
- a unit/serial/MEID mismatch;
- a missing, corrupt, or hash-mismatched baseline report;
- unexpected partition, marker, Kaeru, or boot-chain evidence;
- a newly introduced payload path that is not covered by the existing RAM-only
  post-run evidence.

A timeout, LK watchdog reset, or return to fastboot after an unchanged pinned V7
payload does not by itself dirty the carrier baseline. It remains non-proof of PC
control.

Pass `--carrier-report-not-before-unix <boundary>` when the fresh-after-write gate is
active. Omitting that boundary explicitly selects `reused_clean_baseline`; the exact
report pin and content checks still apply.

This policy does not combine payload authorization gates. Matched negative and
positive sends remain separate, one-shot, non-retrying operations. For each materially
new artifact, run the positive variant first. Run the matched negative only after an
interesting positive observation needs a specificity control. Do not repeat an
unchanged payload after a timeout/watchdog signature: the next send must embody a
materially different hypothesis or timing condition. This policy does not authorize
restoration or any persistent write.