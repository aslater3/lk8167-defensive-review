# DEVICE-TEST-ADDENDUM-20261214.md — Locked-LIDAR device run records (2026-12-14)

**Status: owner-authorized device test executed 2026-12-14 01:00–02:20 UTC on device
`<serial>`. This addendum records what was run, what was observed, what was
concluded, and what remains unresolved. It supersedes the "no device contacted"
provenance note for the dated entries below only; all prior audit work remains
static/emulation-only.**

## 1. Device identity state at test time

| Variable | Pre-session (01:00 UTC) | Post-reboot (01:10 UTC) |
|---|---|---|
| product | LIDAR | LIDAR |
| secure | yes | yes |
| unlock_status (kaeru volatile) | true | false — cleared by reboot |
| lk build | `674eac9-20190926` (kaeru) | `8680deb-20220401_081552` (genuine stock) |
| pl build | `2b6f82c-20190926_195940` | same |
| antirback | `0x0001` | `0x0001` |
| unlock_code | `0x8d03c1c91ee132b4` (visible via getvar — device displays it openly) | same |

The kaeru unlocked state is volatile (RAM-only, cleared by reboot). All exploit
testing after the first reboot ran against the genuine locked 2022 LK build —
the audited image is byte-identical to the running image (3-way sha256 identity:
`rea-analysis/lidar2022-lk-payload.bin` == stock `lk_b.bin` body == device lk_a
pull, sha `6d71f9b522bf2954…`).

## 2. Exploit attempt 1 — hookprobe reset-vector chain (negative result)

Harness: `host-tests/lidar2022-payload/run_hookprobe_exploit_locked2022.py`
(records under `mt8516_cupcake_research/host-tests/lidar2022-payload/runs/20261214T010557Z-hookprobe` and `20261214T010924Z-hookprobe`).

Trigger: `fastboot flash unlock <10 MiB GPT-crafted blob>` — hardware-proven to
reach the flash handler on locked hardware (allowlisted command).

Result: **HOOK_SILENT, two runs, identical**. `Writing 'unlock' FAILED
(remote: 'unlock code error')` both times; post-reboot oracle `product: LIDAR`
(no marker). Device unharmed, still locked, stock LK intact.

Interpretation at the time: write-rejected-at-authorization (H1) front-runner.
Later static work (§4) revised this — see below.

## 3. Exploit attempt 2 — sparse-FILL PoC via generic `flash lk` (blocked at gate)

`fastboot stage sparse_poc_lidar.bin` → OKAY (608 B staged into RAM).
`fastboot flash lk sparse_poc_lidar.bin` → **FAILED: "the command you input is
restricted on locked hw"** — the dispatcher lock gate rejects generic `flash`
before any handler runs. The sparse parser is never reached on this path.

## 4. Static corroboration on the running build (post-device evidence)

- Sparse magic `0xED26FF3A` appears **exactly once** in the whole 2022 LK —
  literal at `0x41e1e678`; header-check function at `0x41e1e568`, chunk
  processor at `0x41e1e100`.
- The FILL under-allocation bug (Target 1) is present in the 2022 build:
  `FUN_41e1f1ca(buf, (blk_sz + 0x3F) & 0xFFFFFFC0)` — with PoC
  `blk_sz=0xFFFFFFC1` the 32-bit arithmetic truncates to **0** → 12-byte floor
  chunk → ascending paint of ~4 GB. Byte-verified in decompile.
- Lock-gate string `"the command you input is restricted on locked hw"` at
  `0x41e2d589` has **zero literal-pool refs** — the gate is per-command,
  table-driven. Second gate string `"oem flags command is restricted on locked
  hw"` confirms table structure.
- Command table at `0x41c0dc0` (13 names); handlers reached via `ldr`+`bx`
  through registered pointers, not direct BL.
- **Dispatch bifurcation (the decisive finding):** the registered flash handler
  `FUN_41e1e569` checks the sparse magic **first**; only the else-branch (raw
  path `FUN_41e1dea8`) contains the unlock-code verification. A sparse-magic
  image submitted to an allowlisted carrier therefore bypasses the unlock-code
  check on locked hardware — statically.
- **Raw-path fall-through:** `FUN_41e1dea8` compares the partition-name arg
  against four strings. Three compare-equal paths jump **straight** to the write
  tail with hardcoded partition ids (1, 2, 3) and offset 0 — no visible
  verification on those paths. Only the fourth path runs unlock/signature
  verification; on verify failure it prints `unlock code error` (console-only —
  **this unit has no visible UART, so the message never reaches the host USB
  log**) and then **falls through into the partition-id-3 write anyway**.
- `flash:unlock` is registered as allowlisted (group-A) — hardware-proven: the
  handler runs while locked (the `unlock code error` response is the handler's
  own, not the gate's).

## 5. Exploit attempt 3 — sparse PoC via `flash:unlock` (01:52 UTC)

Record: `device-runs/20261214T015224Z-sparse-unlock/` (run.log, trigger.json,
VERIFY.md).

```
stage sparse_poc_lidar.bin → OKAY (0.017s)
flash unlock sparse_poc_lidar.bin →
  Sending 'unlock' (0 KB)  OKAY
  Writing 'unlock' FAILED (remote: 'This partition doesn't exist')
```

**Result: the sparse magic WAS accepted (no `unlock code error` — the raw-path
verification that rejected attempts 1's GPT blob did not run), but the sparse
branch failed partition lookup** (`This partition doesn't exist` — lookup of the
write target for name `unlock` failed) and wrote nothing. Device remained in
fastboot, fully responsive.

This is a **partial positive**: parse-before-verify confirmed live on locked
hardware; the chain dies one step later at partition resolution, because `unlock`
is not a real partition name in this build's table.

## 6. Post-test device state and recovery attempt

After attempts 1 (two 10 MiB writes) the device stopped booting to Linux — every
`fastboot reboot`/`continue` re-entered fastboot within seconds (10+ min of
polls). LK itself healthy (fastboot fully functional, getvar normal).

Assessment after instruction-level re-analysis: the raw fallback does **not**
use a GPT/static-table partition index. At `FUN_41e1dea8`, `boot0` sets `r5=1`,
`boot1` sets `r5=2`, while `partition` and the failed `unlock` path set `r5=8`;
`FUN_41e13bfc` then receives that value as the eMMC hardware-region selector.
Thus `8` means eMMC **USER**, offset zero. The two 10 MiB writes covered USER
LBAs 0–20479 (GPT, kb, dkb, lk_a, tee1, and lk_b). The 608 B sparse probe wrote
nothing (§5) and is excluded.

**Recovery attempt (02:03 UTC):** `flash unlock` with the exact-unit GPT
`gpt-primary-34sectors.img` (sha `d207bc86…`, captured 2026-11-19), incorrectly
padded to 10 MiB with zeros. **CORRECTION (post-publication):** later BROM
identity evidence proved `<dump>` belongs to a different
unit (raw MEID `047954…`, hash `cc313d…`), while <serial> reports raw
MEID `<meid>…`, hash `de9267…`, and USER size 7,818,182,656. The 11-19 GPT is
the correct exact-unit layout; the destructive error was the 10 MiB transfer,
which zeroed the boot-critical regions after the valid 17,408-byte GPT.
Device then left fastboot on `fastboot reboot` and did **not** reappear on USB
(no MTK VID) or LAN (full subnet sweep, adb port probe) as of 02:20 UTC. Most
likely: powered off / unplugged, or wedged pre-USB-enumeration. Recovery path
if it returns in BROM mode (`0e8d:0003/2000/2008`): use only the `de9267…`
exact-unit recovery sources under `local/device`; never use
`<dump>` for this unit.

## 7. Conclusions

1. **Parse-before-verify is real on locked hardware** — a sparse-magic payload
   delivered via an allowlisted `flash:*` command bypasses the unlock-code
   check. First live-confirmed deviation from the stock gate model on this unit.
2. **The chain as crafted is not deliverable via fastboot on this build**: the
   sparse branch resolves its write target by partition name and `unlock` does
   not resolve in the on-disk GPT; generic `flash` is lock-gated before the
   handler.
3. **Where the raw-path fall-through actually writes** (resolved from instruction
   semantics and the `FUN_41e13bfc` call contract): `'boot0'` selects eMMC
   hardware region 1, `'boot1'` selects region 2, and `'partition'` or failed
   `'unlock'` selects region 8 = eMMC USER. The destination offset is zero.
   The two 10 MiB writes therefore covered USER LBAs 0–20479, overwriting GPT,
   kb, dkb, lk_a, tee1, and lk_b. This explains both the subsequent fastboot-only
   state and why the padded “restore” was destructive beyond the GPT.
4. **Failure modes are contained**: FILL writes RAM only; a tickless halt
   recovers by power-cycle; nothing in the tested chain writes lk/tee/preloader
   through the sparse path. The observed boot-loop regression came from the
   raw-path fall-through writes, not the sparse chain.
5. **Recovery-source correction:** BROM MEID and geometry prove the 11-19
   `gpt-primary-34sectors.img` is the exact-unit GPT. The differing Downloads
   GPT belongs to another LIDAR. The failed restore was destructive because it
   sent 10 MiB instead of 17,408 bytes, not because the 11-19 GPT was stale.

## 8. Negative-result register

| Run | Time (UTC) | Delivery | Result |
|---|---|---|---|
| hookprobe unlocked-mode | 01:03 | `flash unlock` (GPT blob) | HOOK_SILENT (kaeru state — weaker claim) |
| hookprobe locked #1 | 01:05 | `flash unlock` (GPT blob) | HOOK_SILENT, genuine locked 2022 build |
| hookprobe locked #2 | 01:09 | `flash unlock` (GPT blob) | identical trigger + oracle — reproducible negative |
| sparse via `flash lk` | 01:47 | generic flash | gate-rejected before handler |
| sparse via `flash unlock` | 01:52 | allowlisted carrier | parse reached (no unlock-code error) → partition lookup failed, no write |
