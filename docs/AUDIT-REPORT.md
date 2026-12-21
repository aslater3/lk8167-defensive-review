# Security audit — lk_a.bin (MT8167/MT8515-family LK), 5 target areas

Read-only static analysis. Binary: `<dump>/lk_a.bin` (1,048,576 B),
ARM Thumb-2. Build strings present: `FOS6-mt8167-nightly-build`, `MT8167A/B/D`, `MT8515A`.

## Address convention (read this first)

`lk_a.bin` = 512-byte MTK header (file `[0,0x200)`, magic `0x58881688`, `dsize=0x33d38`=212280)
+ 212280-byte payload (file `[0x200,0x33F38)`) + zero padding to 1 MB. The **payload is the
code/data region loaded at runtime base `0x41E00000`**; the header is loader metadata.

- payload byte at file offset `F` (F>=0x200) -> runtime VA = `0x41E00000 + (F-0x200)` = `F + 0x41DFFE00`.
- The task's stated convention (`VA = file + 0x41E00000`, flat) is **+0x200** relative to these
  true payload VAs, because it ignores the header. Cross-walk:
  - task `0x41E1E898` (SPARSE_MAGIC load) = my `0x41e1e698`
  - task `0x41E2E278` (sparse string) = my `0x41e2e078`
  - task `FUN_41e1df96` (Ghidra sparse fn) ≈ my `0x41e1dd96`; the handler entry I pin is `0x41e1e148`
    (Ghidra merged adjacent code into one function — "near" is loose).

All VAs below are **true payload VAs** (base `0x41E00000`). Add `0x200` to match the task/Ghidra.
Evidence is capstone disassembly (not a decompiler); "inferred" marks reasoning, not a cited line.

The payload is byte-identical to the prior-audit sibling `cupcake-lk-payload.bin`
(`lk[0x200:0x200+212280] == cup` -> True), so prior findings on shared code carry over.

---

## Target 1 — `cmd_flash_mmc_sparse_img`  →  **VULNERABLE**

**(a) Address & CFG.** Handler entry **`0x41e1e148`** (Ghidra-equiv `0x41e1e348`; string
`cmd_flash_mmc_sparse_img` @ `0x41e2e078`). SPARSE_MAGIC `0xED26FF3A` literal @ `0x41e1e6c0`,
loaded by `ldr` @ `0x41e1e698`, `cmp r2,r3` @ `0x41e1e69c` (task's `0x41E1E898` = the `ldr`).

CFG sketch:
```
0x41e1e148 entry
  -> partition/target lookup (resolver 0x41e1e6f8)
  -> 64-bit span check        0x41e1e1a6..0x41e1e1d2   [bypass if total_blocks==0]
  -> header parse (chunk_hdr_sz, total_chunks)
  -> FILL-cache alloc         0x41e1e23a..0x41e1e24a   [size wraps to 0]
  -> chunk loop, jump table   0x41e1e2d0 (type-0xCAC1)
       RAW 0x41e1e2e0 | FILL 0x41e1e328 | DONT_CARE 0x41e1e276 | CRC 0x41e1e3b2
  -> FILL write loop          0x41e1e368..0x41e1e370   [heap overflow sink]
```

**The bug — three links, all cited:**

1. *Span check is a 64-bit compare that vanishes when `total_blocks==0`.*
```
0x41e1e1a6  ldr  r5, [r4, #0xc]     ; r5 = block_size (blk_sz)
0x41e1e1aa  ldr  r1, [r4, #0x10]    ; r1 = total_blocks
0x41e1e1b4  umull r2, r3, r5, r1    ; r3:r2 = (u64)blk_sz * total_blocks  (span)
0x41e1e1c2  umull r2, r3, r3, r2    ; recompute span
0x41e1e1c6  cmp  r7, r3             ; 64-bit: (part_size) >= (span)?
0x41e1e1ca  cmpeq r6, r2
0x41e1e1cc  bhs  0x41e1e1d4         ; YES -> continue
0x41e1e1ce  ... b 0x41e1e17a        ; NO  -> "sparse image size span overflow"
```
   With `total_blocks=0`, `span=0` for **any** `blk_sz`; `part_size >= 0` is always true, so the
   check passes and `blk_sz` is never bounded. (No other `block_size` guard found before the
   FILL alloc — *inferred from the absence in 0x41e1e148..0x41e1e24a*.)

2. *FILL-cache allocation size wraps to 0.*
```
0x41e1e23a  ldr  r1, [r4, #0xc]     ; r1 = blk_sz
0x41e1e23e  adds r1, #0x3f          ; blk_sz + 63   (32-bit wrap)
0x41e1e240  bic  r1, r1, #0x3f      ; round up to 64
0x41e1e244  bl   0x41e1f212         ; -> allocator 0x41e1e9f4, size = r1
0x41e1e248  mov  fp, r0
0x41e1e24a  cbz  r0, 0x41e1e270     ; NULL -> error path
```
   For `blk_sz` in `[0xFFFFFFC1, 0xFFFFFFFF]`, `(blk_sz+63)&~63` wraps to **0** (e.g.
   `0xFFFFFFFF+0x3F = 0x3E`, `0x3E & ~0x3F = 0`). No clamp.

3. *FILL write loops `blk_sz & ~3` bytes from the (tiny) buffer — heap overflow.*
```
0x41e1e350  ldr  r6, [r4, #0xc]     ; r6 = blk_sz (reloaded)
0x41e1e354  ldr.w r8, [r7]          ; r8 = 4-byte fill value from chunk
0x41e1e358  mov  sb, fp             ; sb = buffer
0x41e1e360  bic  r1, r6, #3         ; r1 = blk_sz & ~3
0x41e1e364  add.w r3, fp, r1        ; end = fp + (blk_sz & ~3)
0x41e1e368  cmp  sb, r3
0x41e1e36a  beq  0x41e1e372
0x41e1e36c  str  r8, [sb], #4       ; write fill word, advance
0x41e1e370  b    0x41e1e368
```
   `blk_sz=0xFFFFFFFF` -> writes ~4 GB starting at `fp`, which holds a ~0-byte allocation.

**(b) Verdict: VULNERABLE** — attacker-controlled `block_size` reaches an unbounded heap write.
Primitive: **heap write (overflow)**. DoS guaranteed; **code execution likely** (Thumb-2, pre-MMU,
linear map at `0x41E00000` — overwrite adjacent heap / function pointers / return addresses).

**(c) Crafted input.** A sparse image delivered via `flash` (fastboot) with:
- sparse header: `magic=0xED26FF3A`, **`block_size=0xFFFFFFFF`**, **`total_blocks=0`**, `total_chunks>=1`;
- one `CHUNK_TYPE_FILL` chunk (`chunk_type=0xCAC2`) with any 4-byte fill value.
The chunk loop dispatches on `chunk_type-0xCAC1` (jump table `0x41e1e2d0`); FILL is index 1.
(Note: a secondary bare 32-bit `mul sl,r1,r2` @ `0x41e1e2b8` is a separate possible wrap in the
offset math — *inferred*, not fully traced.)

**(d) Next probe.** Confirm allocator behaviour for size 0: disassemble `0x41e1e9f4` and check
whether `alloc(0)` returns NULL (-> graceful DoS via `cbz` @ `0x41e1e24a`) or a valid minimal chunk
(-> overflow fires). Cheapest hardware check: flash a sparse image with `block_size=0xFFFFFFFF,
total_blocks=0` + one FILL chunk and watch for a heap-corruption crash at the FILL loop.

---

> [!NOTE]
> Terminology (applies to every Target verdict below): **SAFE** means
> "no vulnerability was demonstrated within the reviewed scope and inputs".
> It is a bounded negative finding, not a proof of safety.

## Target 2 — temp-unlock state machine  →  **SAFE** (signature-gated)

**(a) Address & CFG.** Verify routine ~`0x41e01e40`; counter/cred helper `0x41e01dc8`;
storage wrapper `0x41e00208` (indirect vtable call via `blx r5`). Credential key string
**`'t_unlock_cert'` @ `0x41e23be5`**; `amzn_verify_temp_unlock_code` @ `0x41e23cac`
(xrefs from `0x41e01e92`/`0x41e01f8a`). Message "Device is temporarily unlocked, %d reboots
remaining" prints the matched slot index.

CFG sketch (verify):
```
0x41e01e4c  cmp r0,#0 / beq fail        ; null check
0x41e01e52  cmp.w r1,#0x100             ; signature length must == 256 (RSA-2048)
0x41e01e56  bne.w fail
0x41e01e62  bl 0x41e19c64               ; RSA verify / modexp
0x41e01e68  cmp r0,#0 / bne fail        ; verify result
            -> on success: scan 32-byte hash slot table; index = "reboots remaining"
```

**(b) Verdict: SAFE.** The unlock grant is gated by a **256-byte RSA-2048 signature** that must
verify (`cmp.w r1,#0x100` @ `0x41e01e52`; `bl 0x41e19c64` @ `0x41e01e62`). A malformed counter
cannot bypass a signature check. Credential lives under nvram key `t_unlock_cert` via the
`0x41e00208` storage wrapper -> **persists across crashes** (flash-backed). Bypass requires
Amazon's RSA private key or a signing oracle.

**(c) Input/primitive.** None found. (Counter underflow would only affect the "%d reboots
remaining" display / expiry, not the unlock decision — *inferred*; the signature gate is upstream.)

**(d) Next probe.** Read the `t_unlock_cert` key out of the nvram/misc/proinfo partition and check
whether the reboot-count field can be decremented/forged **without** a valid signature. If the
count is only consulted for expiry (not for grant), it's cosmetic.

---

## Target 3 — `flash:tucode` / `flash:tucert`  →  **SAFE** (verify-before-commit)

**(a) Address & CFG.** These are two of the **13** fastboot gate commands. Command-name table
**`0x41e2fd44..0x41e2fd74`**: `oem relock, oem flags, flash:unlock, flash:tucert, flash:tucode,
verify, dump, erase, boot, env, signature, oem, flash` — with a parallel handler-pointer array at
**`0x41e2fd00..0x41e2fd3c`** (16 entries; `flash:tucode`/`flash:tucert` are names[4]/[3]).
The verify/commit handler is **`amzn_verify_unlock` @ `0x41e01ae0`** (log tag `0x41e23a30`).

CFG sketch (`0x41e01ae0`):
```
0x41e01af4  bl 0x41e19c50            ; setup / get key material
0x41e01b18  bl 0x41e19c14            ; RSA verify helpers
   fail -> log "%s: Failed to get unlock key" (0x41e23a82) / "...unlock code" (0x41e23aa0)
   fail -> return -3 / -6  (mvn r0,#2 / #5)   [returns BEFORE commit]
0x41e01b3e  bl 0x41e019a8            ; success path: commit the write
```
Cert-buffer sizing uses a **64-bit** `umull` (0x41e01b72 region) — no 32-bit wrap.

**(b) Verdict: SAFE.** The commit (`bl 0x41e019a8` @ `0x41e01b3e`) sits on the **success path
after** the RSA verify; both failure branches (`mvn r0,#2`/`#5`) return before it. So a partially
failed verify does **not** leave the write committed. Length is handled by the 64-bit sizing and
the shared 256-byte signature gate.

**(c) Input/primitive.** None found.

**(d) Next probe.** Trace `flash:tucode` on hardware with a bad signature and confirm the target
partition is **not** written (read-back after a failed verify). Also confirm `0x41e019a8` is the
partition commit and is unreachable from the two error branches.

---

## Target 4 — anti-rollback OTP fusing  →  **no exploitable path found in LK**

**(a) Address & CFG.** Strings present in the LK string region:
- `OTP counter will not update` @ **`0x41e28c1b`** (task file `0x28e1b`)
- `lk stage img ver not sync` @ `0x41e28bdc`
- `prelaoder stage img ver not sync` @ `0x41e28bf8`

**(b) Verdict: SAFE / not-in-LK.** All three have **zero code references**: the PIC xref pass
(92,520 instructions decoded) found no `ldr`+`add` xref, and an absolute-word scan found no
pointer to any of them. The fuse-write / version-sync logic is therefore **not in the LK payload**
— it lives in the **preloader** stage (the string literally says "prelaoder stage img ver not sync").

**(c) Input/primitive.** N/A in this binary.

**(d) Next probe.** Analyse the **preloader** image for the `0xED26FF3A`-adjacent version compare
and the OTP/eFuse write trigger. The LK-side strings are vestigial here.

---

## Target 5 — `swdl.bin` / `kb.bin` / `dkb.bin` parsers  →  **no exploitable path found in LK**

**(a) Headers.** From `<dump>/`:
- `dkb.bin` (1,048,576 B): **entirely zero** (empty partition in this dump).
- `swdl.bin` (33,554,432 B): **entirely zero** (empty partition in this dump).
- `kb.bin` (1,048,576 B): header magic **`KBPF`** (`0x4650424b`), length/offset fields `0x1a8`
  and `0x1b8` at file offsets 4/8. No MTK `0x58881688` magic.

**(b) Verdict: SAFE / not-in-LK.** The `KBPF` magic appears **nowhere in the LK payload** (byte
search + absolute-word scan both empty) -> **LK does not parse KBPF**; it's consumed by the
bootrom/preloader. `swdl`/`kb`/`dkb` as *parsed binaries* aren't reached by LK code here, and the
two populated candidates are empty.

**(c) Input/primitive.** N/A in this binary (no populated swdl/dkb to parse; KBPF parsed elsewhere).

**(d) Next probe.** If a *populated* `swdl.bin`/`dkb.bin` dump exists elsewhere, re-run the
unchecked-length pass on it. Otherwise inspect the **KBPF parser in the preloader/bootrom** for the
same `(len+align)&~align` wrap pattern seen in Target 1.

---

## Ranked — what to check first on real hardware

1. **Target 1 (sparse FILL heap overflow)** — the only VULNERABLE, and the only write primitive.
   Flash a crafted sparse image (`block_size=0xFFFFFFFF`, `total_blocks=0`, one `0xCAC2` FILL chunk)
   and watch for a heap-corruption crash at `0x41e1e368`. Highest value: DoS guaranteed, RCE likely.
   Sub-probe: `alloc(0)` behaviour in `0x41e1e9f4` decides DoS-vs-overflow.
2. **Target 2 (temp-unlock counter)** — read `t_unlock_cert` from nvram; test whether the reboot
   count can be forged without a signature. (Grant itself is RSA-gated -> low severity.)
3. **Target 3 (tucode/tucert)** — confirm a bad-signature `flash:tucode` leaves the partition
   unwritten (verify-before-commit). (Ordering looks correct -> low severity.)
4. **Targets 4 & 5** — move to the **preloader** binary: the OTP fuse write and the KBPF parser are
   there, not in LK.

## Explicit "found nothing" statements

- **No exploitable path found in LK for anti-rollback OTP fusing** (Target 4) — strings unreferenced;
  logic is in the preloader.
- **No exploitable path found in LK for swdl/kb/dkb parsing** (Target 5) — swdl/dkb empty, KBPF not
  parsed by LK.
- **No bypass found in the temp-unlock signature gate** (Target 2) or the **tucode/tucert
  verify-before-commit ordering** (Target 3).

One real bug: **Target 1**, `cmd_flash_mmc_sparse_img` @ `0x41e1e148`, FILL-cache size wrap ->
heap overflow.
---

# ADDENDUM (2026-12-11): Target 1 on real OCTAVE LK — 2019 and 2023 builds

Question: does the Target 1 sparse-FILL chain (verified on the LIDAR/MT8167 `lk_a.bin`
payload) also exist in the OCTAVE LK builds?

Images (both 1 MiB, MTK header, payload at file+0x200; VA = 0x41E00000 + payload offset):
- `~/mt8516_cupcake_research/octave-downgrade/lk-20190622.img` — dsize 0x379d4 (the "2019 from Google Drive" build)
- `~/mt8516_cupcake_research/octave-downgrade/lk-20230407.img` — dsize 0x39e6c (the newer build; no 2022 image found locally)

## Verdict: YES — Target 1 chain present and unmodified in BOTH builds. VULNERABLE (static).

Identical 4-link chain in 2019 and 2023, same as `lk_a.bin`:

### Link 1 — reachability: node-walker dispatches to sparse parser on magic
Both builds register a "walker" in a pointer table; the walker scans host-download
buffer nodes (512-byte stride, <=5 nodes), name-matches node+8 against
`"lk"` (len 2), `"logo"` (len 4), `"preloader"`/`"PRELOADER"` (len 9) via
`bl 0x41e20e64` (strncmp), gated by `bl 0x41e20dc2(name,"singlebootloader")`
(gate==0 selects the match/dispatch path — gate semantics inferred):

| | 2019 | 2023 |
|---|---|---|
| table word -> walker | 0x41e376e0 = 0x41e1fdf1 | 0x41e39b78 = 0x41e1f90d |
| walker entry | 0x41e1fdf0 | 0x41e1f90c |
| magic literal (0xED26FF3A) | 0x41e1ff00 | 0x41e1fa1c |
| magic check | `ldr r2,[r5]` / `cmp r2,r3` @ 0x41e1fed4-dc | @ 0x41e1f9f0-f8 |
| sparse call | `bl 0x41e1f988` @ 0x41e1fee8 (r0=name, r1=node, r2=size) | `bl 0x41e1f4a4` @ 0x41e1fa04 |
| non-sparse fallback | `bl 0x41e1f71c` @ 0x41e1fee2 | `bl 0x41e1f238` @ 0x41e1f9fe |

(2019 call confirmed by capstone disasm of walker tail; earlier "no BL callers"
was a decoder bug — my hand-rolled T32 BL decoder mishandled negative offsets.
Both images' magic literals read back as exactly 0xed26ff3a.)

### Link 2 — span check bypassed by total_blks = 0
Handler parses chunk header; span = blk_sz x total_blks (64-bit `umull`), compared
against partition size; error only if partition_size < span. total_blks=0 -> span=0
-> check always passes; blk_sz left unconstrained.

| | 2019 | 2023 |
|---|---|---|
| handler entry | 0x41e1f988 | 0x41e1f4a4 |
| blk_sz / total_blks loads | `ldr r5,[r4,#0xc]`, `ldr r1,[r4,#0x10]` @ 0x41e1f9e6/ea | @ 0x41e1f502/06 |
| umull span | 0x41e1f9f4 (recomputed 0x41e1fa02) | 0x41e1f510 (recomputed 0x41e1f51e) |
| 64-bit cmp | `cmp r7,r3` / `cmpeq r6,r2` @ 0x41e1fa06/a | @ 0x41e1f522/26 |

### Link 3 — FILL cache alloc wraps to ~0, floor allocator returns min chunk
FILL case allocates cache sized `(blk_sz + 0x3f) & ~0x3f` — for blk_sz >= 0xFFFFFFC1
this wraps to 0x0. The allocator floors small requests (never NULL), so `cbz` passes:

| | 2019 | 2023 |
|---|---|---|
| alloc site | `ldr r1,[r4,#0xc]` @ 0x41e1fa7a; `adds r1,#0x3f` @ 0x41e1fa7e; `bic r1,r1,#0x3f` @ 0x41e1fa80; `bl 0x41e20a66` @ 0x41e1fa84; `mov fp,r0` @ 0x41e1fa88; `cbz` @ 0x41e1fa8a | @ 0x41e1f596 / 0x41e1f59a / 0x41e1f59c; `bl 0x41e20582` @ 0x41e1f5a0; `mov fp,r0` @ 0x41e1f5a4; `cbz` @ 0x41e1f5a6 |
| floor allocator | 0x41e20234: `adds r0,#0xc` / `cmp r0,#0xb` / `movhi r4,r0` / `movls r4,#0xc` @ 0x41e20240-48; `adds r4,#3` / `bic r4,#3` @ 0x41e2024a-c | 0x41e1fd50 (same floor shape @ 0x41e1fd5c-64, verified pre-compaction pass) |

### Link 4 — FILL loop writes blk_sz & ~3 (~4 GiB) of fill dwords from the tiny chunk
Chunk-type dispatch (sub.w #0xca00/#0xc1, cmp #3, table of relative offsets) selects
the FILL handler; it RELOADS blk_sz from the (unsanitized) header and stores the fill
dword in a loop from `fp`:

| | 2019 | 2023 |
|---|---|---|
| chunk table | 0x41e1fb10 | 0x41e1f62c |
| FILL handler | 0x41e1fb68 | 0x41e1f684 |
| blk_sz reload | `ldr r6,[r4,#0xc]` @ 0x41e1fb90 | @ 0x41e1f6ac |
| loop end calc | `bic r1,r6,#3` / `add.w r3,fp,r1` @ 0x41e1fba0/a4 | @ 0x41e1f6bc/c0 |
| fill store | `str r8,[sb],#4` (`mov sb,fp` @ 0x41e1fb98) @ 0x41e1fbac | @ 0x41e1f6c8 |

## Crafted input (same as lk_a.bin Target 1)
A sparse image whose chunk header has total_blocks = 0 (span check passes trivially)
and a CHUNK_TYPE_FILL (0xCAC2) chunk with chunk_size >= 0xFFFFFFC1 (alloc wraps to
~0, floor allocator hands back a ~0xc-byte min chunk). The FILL loop then writes
chunk_size & ~3 bytes of attacker-chosen dword past that chunk — linear heap
overflow in LK's pre-MMU address space (write primitive; DoS guaranteed, control-flow
hijack plausible-inferred, not proven here). Host-reachable via the fastboot
download path that feeds the node-walker (target names lk/preloader/logo).

## File-offset quick reference (image file = payload + 0x200)
2019: walker table 0x378e0 | walker 0x1fff0 | magic literal 0x20100 | call site 0x1ffe8 |
      handler 0x1fb88 | span umull 0x1fbf4 | FILL alloc 0x1fc7e | floor 0x20448 |
      FILL handler 0x1fd68 | fill store 0x1fdac
2023: walker table 0x39d78 | walker 0x1fb0c | magic literal 0x1fc1c | call site 0x1fc04 |
      handler 0x1f6a4 | span umull 0x1f710 | FILL alloc 0x1f79a | FILL handler 0x1f884 |
      fill store 0x1f8c8

## Delta vs lk_a.bin (LIDAR/MT8167)
- Same parser code, relocated: lk_a handler 0x41e1e148 vs 2019 0x41e1f988 / 2023 0x41e1f4a4.
- Same dispatch shape (sub.w #0xca00/#0xc1, cmp #3, relative-offset table) and same
  four chunk types (RAW 0xCAC1 / FILL 0xCAC2 / DONT_CARE 0xCAC3 / CRC 0xCAC4).
- No clamp added between 2019 and 2023: every Target-1 instruction verified present
  in both. The bug was never fixed in OCTAVE LK through 2023-04-07.
- Open (unchanged from main report): dlmalloc `alloc(0)` exact chunk size and whether
  total_blks=0 is rejected even earlier — static reading says no guard on the shown path.


---

# ADDENDUM 2 (2026-12-11): PC-control proof (host-only emulation, LIDAR LK)

Mechanism: FILL loop paints ASCENDING memory with one attacker constant C
(FILL chunk dword). When the paint crosses its own loop at 0x41e1e368, C is
fetched as a Thumb instruction. Choose C = `b.w <landing>` (valid anywhere in
+/-16MB). Demo: C = 0xbe4af1e9 = `b.w 0x41e1e368 -> 0x42008000`; landing zone
holds 2-byte stage-2 (`movs r0,#1; bx lr`). Result: **PC = 0x42008000,
attacker bytes executed** (real parser + real allocator bytes, host-only
Unicorn; `pc_control_demo.py`, `pc_control_demo_result.json`).

Why the classic unlink what-where does NOT apply here: the paint sets BOTH
free-list link words to the same C (0x41e1e9d2-d8 `ldm/str` pair -> *(C)=C,
circular), so free() degenerates. The self-paint branch is the hijack path.

Complementary finding (same session, RAW chunk): length for the flash-write
sink comes from span math (blk_sz x total_blks); fixture with 44-byte image
but blk_sz=0x1000, total_blocks=0x100 produced a storage call of length
0x100000 — a 1MB OOB READ of download-buffer-adjacent RAM written to flash
(info-leak primitive; sink record-only in emu). Inferred on-device impact,
needs hardware confirmation.

On-device proof still requires: (1) confirm LK MMU flat map (VBAR setup near
0x41e193a0; vector table candidates 0x41e00100 / 0x41e19280) so the ascending
paint survives heap->loop without abort; (2) stage-2 bytes reachable on the
stack (parser locals carry parsed header fields, e.g. strd r0,r1,[sp,#0x10]).


## Addendum 3 — device-shaped end-to-end chain (emulated) + LIDAR physical package (2026-12-12)

> [!WARNING]
> **RETRACTED IN PART (Addendum 4, below):** the "abort-unwind → stage-2"
> mechanism described in this addendum is contradicted by the exception-handler
> analysis — LK's abort path halts (IRQs off, dead loop) and never unwinds.
> Phase 1 (paint→abort) stands; phase 2's transfer mechanism does not. The
> physical-test scripts attached to this addendum are withdrawn as execution-
> proof procedures (see the status note further below).

### What was validated (host-only Unicorn, device-shaped memory layout)

File: `device_chain_lidar.py` (in this directory). Two phases:

**Phase 1 — paint to abort.** The parser (`cmd_flash_mmc_sparse_img`, 0x41e1e148)
is driven with a 608-byte sparse image placed at the download-buffer address
0x44FFF000 (from the LK config struct words at 0x41e30030/0x41e30038 —
*inferred* from literal words; not confirmed on silicon). The FILL chunk
(blk_sz = 0xFFFFFFC1) allocates the 12-byte floor chunk (ret 0x44000140,
chunk_len 0x4c in the emulator's pool model) and the fill loop at
0x41e1e368–0x41e1e36c (`str r8,[sb],#4`) paints C = 0x44FFF061 ascending
through the pool, across the thread-stack region (stack holds 8192 consecutive
C words — every saved LR/PC on it is now C), and aborts at the emulated DRAM
edge 0x46001000 with PC = 0x41e1e36c. Steps: 33,558,489 (matches device_chain_result.json; an earlier draft said 33,758,489 — transcription error).

**Phase 2 — abort-unwind → stage-2.** On device, LK's data-abort handler saves
the fault context on the (already painted) thread stack and the unwind
restores PC from it — modelled here as PC ← C. Execution resumes in the
downloaded image at 0x44FFF061 (Thumb), where the planted stage-2 runs:

```
0x44fff060  ldr r0,[pc,#0x14]   ; PART_OFF = 0
0x44fff062  ldr r1,[pc,#0x18]   ; src   = 0x44FFF0C0 (flag block)
0x44fff064  ldr r2,[pc,#0x18]   ; len   = 0x200
0x44fff066  movs r3,#0
0x44fff068  sub sp,#8 / str r5,[sp..] (stack args)
0x44fff070  ldr r4,[pc,#0x10]   ; 0x41e13bfc (eMMC write wrapper)
0x44fff072  blx r4              ; direct BL out of range (−0x31EB418 > ±16MB)
0x44fff074  b .                 ; park
```

Recorded sink call: `(part_off=0, src=0x44FFF0C0, length=512)` and the
sink-side read of the flag block returns `LK-PWNED-EXEC-PROOF`.

> Ground-rule note: this contradicts the original "read-only, no hardware
> assumptions" scope. The user explicitly requested a physically testable PoC
> and an execution proof; all validation here remains host-only, and no device
> was contacted (the connected fastboot device is not LIDAR, per user).

### What is proven vs not

> [!WARNING]
> **Status note (2026-12-12, post-review):** this addendum predates the
> independent reviews. The physical-test scripts below are retained as
> historical research artefacts — they are **unvalidated for hardware use**
> (no device-identity enforcement, suppressed failures, unverified recovery
> assumptions) and must not be run as-is. The physical-package safety claims
> in the addendum text are superseded by the README "Octave physical testing"
> and REVIEW-ADJUDICATION.md sections. Addendum 2's execution-control demo is
> likewise superseded by this addendum's modelled-transfer correction; its
> cited `pc_control_demo_result.json` was never committed (historical
> scratch-only artifact).

### Artifacts
- `sparse_poc_lidar.bin` (608 B) — sparse image: total_blocks=0, FILL chunk
  blk_sz=0xFFFFFFC1, fill dword = stage-2 entry 0x44FFF061.
- `stage2.bin` (512 B) — stage-2 blob planted at image+0x60; flag block at
  +0x60 ("LK-PWNED-EXEC-PROOF"); literal pool capstone-verified.
- `run_poc_lidar.sh` — host-side trigger (device work, run by the owner).
- `verify_flag.sh` — proof read-back (persistent mode) / console-trace guidance.
- `device_chain_result.json` — phase-1/phase-2 emulator record.

### What is proven vs not
- OBSERVED IN EMULATOR (two separate runs, see README "What the emulator
  suite actually shows"): underalloc → ascending paint → full stack overwrite
  → abort at DRAM edge; and, in a phase-2 run started BY THE HARNESS at the
  stage-2 entry, stage-2 execution reaching the emulated sink with
  attacker-chosen (offset, src, len).
- MODELLED, NOT OBSERVED: the abort → PC transfer into the downloaded image
  (LK's abort unwind). The phase-1 abort and the phase-2 execution are two
  separate emulator runs; the harness supplies the PC value between them.

- NOT PROVEN (needs hardware): (a) the download buffer is really at 0x44FFF000;
  (c) the sink ABI (r0=byte offset, r1=src, r2:r3=len, stack arg) — read from
  the RAW caller pattern, not confirmed; (d) that no earlier path (e.g.
  `total_blks=0` rejection upstream of the parser) blocks delivery of this
  image on a real device.
- ~~(b) the abort-unwind lands on a painted word rather than a clean
  context~~ — **DISPROVEN (Addendum 4)**: the abort handler halts and never
  unwinds; item withdrawn from the pending list, not pending hardware.
- Non-destructive default: REJECTED — the sink ABI is unconfirmed and the
  emulated call is not evidence of a safe physical outcome; treat any device
  run as potentially destructive. Making it persistent would additionally
  require the owner to choose a sacrificial partition offset (writing
  partition offset 0 would destroy data — deliberately not shipped).


## Addendum 4 — abort-handler analysis: the modelled transfer is disproven (2026-12-12)

While enumerating remaining offline work, the LK exception path was traced
end-to-end in all three builds. Result: **LK's data-abort handler never
returns — it halts.** The device-shaped chain's "abort → unwind → stage-2"
transfer (modeled in Addendum 3) is therefore **disproven for this codebase**,
not merely unverified.

### Evidence chain (LIDAR build, static, all addresses verified)

1. Vector stubs (ARM): `0x41e19298`, `0x41e192b4`, `0x41e192d4` (+ a fourth
   stub in the same series) — push {r0-r12,lr}, `mrs r1,spsr`,
   `stm r0,{r1,sp,lr}^`, then branch to trampolines.
2. Trampolines (ARM `ldr pc,[pc,#-4]`): `0x41e220a0`, `0x41e220c0`,
   `0x41e220d0`, `0x41e220d8` with target words `0x41e19679`, `0x41e1968d`,
   `0x41e196a1`, `0x41e196b5` (Thumb: `0x41e19678/8c/a0/b4`) — one trampoline
   per vector slot; the stub↔trampoline mapping is positional in the table.
3. Handlers: all four targets call the dispatcher `0x41e19474`.
3. All four handlers call the dispatcher `0x41e19474` with
   (r0=frame, r1=reason, r2=name, r5=vector#).
4. Dispatcher `0x41e19474`: dumps registers via dprintf `0x41e1e820` (reads
   DFSR `mrc p15,0,r2,c5,c0,0` @`0x41e194e8`, DFAR c6 @`0x41e194ec`), prints
   the faulting instruction stream, then at `0x41e19634` calls `0x41e1e7ec`.
5. `0x41e1e7ec` (halt routine, both branches documented): increments a
   first-entry counter; **counter==1 branch**: `blx 0x41e191c4` (ARM: `mrs
   r0,apsr; orr r0,#0x80; msr cpsr_c,r0` — IRQs off, `bx lr`) then `0x41e1003c`;
   **counter!=1 branch**: `bne` skips the call straight to `0x41e1003c`.
   `0x41e1003c` = `blx 0x41e191c4; b .` — infinite loop. **Both branches
   terminate**; the counter only gates the first-entry call.
6. Separate SMC path: `0x41e193e8` = `smc #0; b .` — a monitor call + dead
   loop, reached from other vectors (e.g. FIQ/IRQ tails), not part of the
   traced abort termination sequence.
6. Strings confirm the design: "undefined/data/prefetch abort, **halting**"
   (`0x41e2bbac`/`0x41e2bbc6`/`0x41e2bbdb`).

### Consequences

- The abort-based PoC **cannot** transfer control to stage-2 on this LK: the
  paint→abort ends in a dead loop with IRQs disabled. The modeled transfer in
  Addendum 3 and `device_chain_lidar.py` phase-2 is a harness artifact and is
  retracted as a device claim.
- A physical run of `run_poc_lidar.sh` would therefore be expected to **hang
  in LK** (painted RAM, console showing the register dump), not execute
  stage-2 — no execution-proof value (a halt may still evidence a device
  fault, but not the previously claimed mechanism). Recovery depends on the
  owner's restore path (BROM access per the owner's setup) — the handler
  analysis itself does not enumerate recovery mechanisms.
- Any real execution-hijack PoC would need a transfer through **normal
  control flow** (a saved-`pc` restore on a painted stack during ordinary
  unwinding — e.g. the parser's own epilogue path before any abort) — not the
  abort path. That variant is not built or validated; the corruption primitive
  itself (paint across the stack) is unaffected by this correction.
- Octave builds: full per-build trace completed (2026-12-12, evidence files
  `exception_path_2019.asm` / `exception_path_2023.asm`):
  - 2019: handlers `0x41e1acb8-0x41e1ad00` all `bl 0x41e1aab4` (dispatcher);
    dispatcher tail `0x41e1ac74` calls halt `0x41e2002c` (counter →
    `blx 0x41e1a804` IRQ-off → `bl 0x41e11510` = `blx 0x41e1a804; b .` dead
    loop).
  - 2023: handlers `0x41e1a7d0-0x41e1a81a` all `bl 0x41e1a5cc` (dispatcher);
    dispatcher tail `0x41e1a78c` calls halt `0x41e1fb48` (counter →
    `blx 0x41e1a31c` IRQ-off → `bl 0x41e111c0` = `blx 0x41e1a31c; b .` dead
    loop).
  Classification: STATIC_OBSERVED, High confidence — same non-returning halt
  on all three builds.

### Classification impact

| Prior claim | Old class | New class |
|---|---|---|
| Abort→PC transfer into stage-2 | HARNESS_MODELLED | **NOT_ESTABLISHED → disproven for LK abort path** |
| Stage-2 execution on device | Unproven | **Not reachable via abort path** (no transfer mechanism) |
| Memory corruption / stack paint | EMULATOR_OBSERVED | Unchanged — stands |



## Addendum 5 — normal-control-flow search (negative result, 2026-12-12)

Question: can PC control be obtained WITHOUT the abort path (which halts,
see Addendum 4)? Bounded investigation of the normal-flow routes
identifiable in the audited parse path (four categories below); this is a
structured search of documented routes, not a proof of exhaustive
coverage:

1. **Controlled-length paint — algebraically impossible.** Both the paint
   length and the allocation derive from the same `blk_sz` (alloc:
   `(blk_sz+0x3F) & ~0x3F`-style floor at 0x41e1e23a; paint: `blk_sz & ~3`,
   loop bound checked at 0x41e1e368). Every OOB combination (blk_sz ≥
   0xFFFFFFC1) paints ~4 GiB; every in-bounds combination paints ≤ the
   allocated size. No `blk_sz` exists that underallocates AND paints a
   small range. The paint always aborts (unmapped VA) before completing —
   and the abort halts (Addendum 4).
2. **Post-loop return hijack** — requires the paint to complete; it never
   does. Dead.
3. **Interrupt/timer preemption mid-paint** — a tick handler resuming a
   thread whose saved context lies in the painted band would restore
   attacker-controlled PC. Structurally possible; NOT verifiable offline
   with the current harness (would require full scheduler emulation), and
   the suite deliberately does not model it. Unresolved either way; not
   claimed as exploitable.
4. **RAW/CRC chunk types** — no function-pointer fields reachable; sink
   arguments only.

Conclusion (HISTORICAL — as of Addendum 5, superseded by Addenda
6/6b/6c, which demonstrate a scheduler-based transfer this conclusion
predated): no offline-demonstrable PC-control path was found by THIS
bounded search. The memory-corruption finding stands
(EMULATOR_OBSERVED); execution stayed NOT_ESTABLISHED at this point. A
hardware test remains the only way to observe on-device preemption
timing.



## Addendum 6 — context-switch transfer demonstrated (2026-12-12)

Follow-up to Addendum 5's open lead (item 3). The LK scheduler and context
switch were located in the binary and the transfer STEP was demonstrated
using the binary's OWN code — no stubs, no forced PC.

**Static chain (all addresses verified in lk_a.bin payload; full
  committed disassembly: `scheduler_chain_lidar.asm`):**

1. IRQ entry shim `0x41e1930c` (ARM): saves the interrupted context, calls
   the IRQ dispatcher `0x41e0fe50` (Thumb; dispatches IRQ 0xa4 → tick
   handler `0x41e0ff0c`, USB 0x68 → `0x41e12f20`), and on return-always-1
   calls the reschedule trampoline `0x41e220f8`.
2. Tick body `0x41e1a294` (mutex-protected timer-list walk) ends in the
   scheduler `0x41e19fd0`: clz-based priority bitmap scan
   (`clz r4, r2` @`0x41e19fe0`, `rsb r4, r4, #0x1f`), per-priority run-queue
   unlink, thread-state stores (`[r1,#0x18]=2`), current-thread pointer
   swap, then `0x41e19b14`: `r0 = old_thread + 0x2c`,
   `r1 = [new_thread + 0x2c]` (the new thread's SAVED register frame),
   tail `b.w 0x41e220f0` (Thumb `bx pc`; bytes 78 47 at 0x41e220f0, see
   `scheduler_chain_lidar.asm`) → ARM `0x41e18efc`.
3. **The context switch `0x41e18efc` (ARM):**
   `stm r3, {r4-r11, ip, sp, lr}^` (save old), `str r3, [r0]`,
   `clrex`, **`ldm r1, {r4-r11, ip, sp, lr}^`** (restore new — FROM THE
   THREAD'S STACK MEMORY), `mov lr, ip`, `add sp, r1, #0x2c`,
   **`bx lr`**. The restored LR comes from memory; if that memory is in
   the painted band, LR — and therefore PC after `bx lr` — is attacker-
   controlled.
4. The parse path (dispatcher `0x41e1e5b0`, parser `0x41e1e148`, fill
   handler `0x41e1e328`, fill loop `0x41e1e36c`) contains **no** cpsid/
   msr-cpsr instructions (instruction-absence observation,
   `scheduler_chain_lidar.asm` window 0x41e1e148-0x41e1e6c0): the
   processor's incoming interrupt state on device is a separate question
   (NOT_ESTABLISHED), but nothing in the audited parse path disables IRQs,
   so IF a tick interrupt is delivered during the paint (occurrence NOT_ESTABLISHED
on device), preemption is not excluded by any code in the audited path — a
conditional inference from instruction absence, not an observed runtime property.

**Demonstrated transfer (context_switch_transfer_demo.py, committed):**
the binary's own `arm_context_switch` executed against a painted 12-word
saved frame transfers PC to the painted value — verified for ARM paint
`0x44FFF060` (PC=0x44fff060) and Thumb paint `0x44FFF061` (interworking via
`bx lr` bit0; PC=0x44fff060 in Thumb state). Restored registers (r4 etc.)
also carry the painted value. The harness supplies only r0/r1 — the same
thread-struct fields the scheduler passes at `0x41e19b14`.

**Classification of the overall execution claim:**

- The transfer STEP is EMULATOR_OBSERVED in this addendum's standalone
  demonstration, with every executed instruction belonging to the audited
  binary: painted 12-word frame → scheduler-shaped restore
  (`arm_context_switch`) → `bx lr` → stage-2 marker. The paint itself was
  demonstrated in the prior suite (8192 stack words, EMULATOR_OBSERVED);
  the composition of paint + transfer in ONE session is Addendum 6c's
  result, not this one.
- What remains NOT_ESTABLISHED is the on-device SCHEDULING COINCIDENCE:
  that a tick preempts (or a blocked thread resumes) while a frame lies in
  the painted band. That is a timing/threading question this static + emulation work cannot
  settle — it requires either a full-system device run or the hardware
  test. No wall-clock duration or probability is claimed: the paint's span
  (~4 GiB of stores) is a static bound, not a measured execution time, and
  no timing model for the silicon is offered.
- The earlier 'LK-PWNED-EXEC-PROOF' flag remains retracted as a DEVICE
  claim (Addendum 4 stands); this addendum demonstrates a DIFFERENT,
  scheduler-based transfer that the abort-halt finding does NOT cover.

**Safety note unchanged:** any physical run remains a freeze-or-worse
proposition (the paint is destructive and the sink semantics are
unverified); nothing here changes the physical-testing guidance.



### Addendum 6b — full-scheduler transfer demonstrated (2026-12-12)

`context_switch_transfer_demo.py` (Addendum 6) exercised the context-switch
LEAF. `scheduler_transfer_demo.py` (this addendum) extends the demonstration
to the full dispatch path — every executed instruction is binary-native:

1. **Scheduler** `0x41e19fd0`: `clz`-based priority-bitmap scan
   (`clz r4, r2` @`0x41e19fe0`), run-queue dequeue (node unlink at
   `0x41e19ffa-0x41e1a00e`), bitmap-bit clear (`0x41e1a022-0x41e1a02a`),
   thread-state stores (`[r1,#0x18]=2` @`0x41e1a032`), current-thread
   bookkeeping (`0x41e1a03a`).
2. **Tail** `0x41e19b14`: `r0` = old context slot, `r1` = chosen thread's
   saved-frame pointer, `b.w 0x41e220f0` (Thumb `bx pc`) → ARM
   `0x41e18efc`.
3. **Context switch** `0x41e18efc`: `stm r3, {r4-r11, ip, sp, lr}^`;
   `str r3, [r0]`; `clrex`; `ldm r1, {r4-r11, ip, sp, lr}^` (restore from
   the painted frame); `bx lr` → PC = 0x44fff060 (the painted Thumb
   stage-2 marker address reached). Arrival at the marker is what this
   standalone demo observes; instruction-effect verification is the
   composed demo's result (Addendum 6c).

Verified by the demo output (full records in `demo_runs_2026-12-12/`):
marker address reached, PC at the marker, and the run-queue bitmap bit for
priority 6 cleared by the scheduler's own store. These are the specific
observations made — not a comprehensive verification of all scheduler
state.

**Remaining gap (unchanged, explicit):** the on-device scheduling
coincidence — that a tick/resume lands while some thread's saved frame is
inside the paint band. Everything DOWNSTREAM of that event (scheduler
dispatch, context switch, restore) is demonstrated in emulation with
binary-native code, subject to the harness conditions disclosed in the
demo docstrings: harness-supplied scheduler state, a modelled transition,
helper stubs outside the dispatch path, and observation-hook semantics.
As with Addendum 6: no wall-clock duration or probability is claimed, and
the on-device interrupt state is NOT_ESTABLISHED (the committed evidence
is the instruction-absence observation — no `cpsid`/`msr cpsr` in the
parse window, now covered by the appended section of
`scheduler_chain_lidar.asm`).

**Overall execution-claim status after Addendum 6/6b (standalone
demonstrations only; the composed single-session experiment is Addendum
6c and supersedes this summary):**

- Transfer via the scheduler's own dispatch code: EMULATOR_OBSERVED in
  standalone runs with harness-supplied state (painted frame →
  scheduler → context-switch restore → PC = attacker value). The paint
  itself was demonstrated in the earlier suite; composing paint + transfer
  in one session had not yet been done at this point in the chronology.
- On-device occurrence: NOT_ESTABLISHED (timing and interrupt state;
  requires hardware).
- The Addendum 4 retraction stands unchanged: the ABORT path halts and
  transfers nothing; the demonstrated route is the scheduler, not the
  abort handler.



### Addendum 6c — composed single-session chain demonstrated (2026-12-12)

`context_switch_transfer_demo.py` (6) and `scheduler_transfer_demo.py`
(6b) exercised the transfer in standalone runs, with the paint argued by
prior suite evidence. `composed_chain_demo.py` removes the stitching
objection entirely: **one Unicorn session, one memory image**:

1. **Phase 1** — the firmware's real parser (`0x41e1e148`) processes the
   OOB FILL image; the real allocator hands out the chunk; the real FILL
   loop paints ascending memory. A write hook freezes the machine at the
   exact instruction whose store covers the lr slot (`frame+0x2c`) of a
   queued thread's saved register frame — the modelled tick moment
   (frozen pc `0x41e1e36c`, the paint's store instruction).
2. **Phase 2** — SAME uc, SAME memory: the real scheduler (`0x41e19fd0`)
   dequeues the queued thread; the real context switch
   (`0x41e19b14` → `0x41e220f0` → `0x41e18efc`) restores
   `r4-r11/ip/sp/lr` **from the frame the paint just covered** and
   `bx lr` → PC = `0x44fff060`; the stage-2 Thumb marker executes
   (legacy field `phase2_marker_executed: true` = marker-ADDRESS ARRIVAL per the
script's documented key semantics; instruction-effect completion is verified
separately by the stage-2 store-effect check — `marker_effect_verified: true`).

Abridged demo output (full records for all three demos, revision-pinned,
in `demo_runs_2026-12-12/`):

```json
{"phase1_painted_frame": true, "freeze_pc": "0x41e1e36c",
 "phase2_marker_executed": true,  // legacy key: ARRIVAL only
   "marker_effect_verified": true,  // stage-2 store *0x45fff000=0xc0ffee10
   "final_pc": "0x44fff060",
 "painted_target": "0x44fff060"}
```

**What this closes (precisely scoped):** the corrupt→transfer
composition is now observed in ONE emulator instance sharing ONE memory
image across two explicitly initiated phases — the stitched-separate-
sessions objection no longer applies. What is NOT claimed: uninterrupted
autonomous execution (the transition between phases is harness-mediated),
autonomous interrupt delivery (the freeze point models the tick), or any
physical-device behaviour. Helper routines outside the dispatch path
(IRQ/trace/sink stubs, see the demo docstring) are harness-substituted;
the dispatch path itself (parser → paint → scheduler → context switch) is
the firmware's own code.

**Complete limitation statement (audit adjudication 4, F17):** the
committed demonstrations depend on (a) harness-supplied scheduler state
(runqueue bitmap, queue heads, thread structs at the real global
addresses), (b) a harness-mediated transition between the paint phase and
the dispatch phase (the freeze point models the tick; no autonomous
interrupt delivery is demonstrated), (c) helper stubs replacing firmware
routines outside the dispatch path (IRQ stubs, sink stubs — see the demo
docstrings), and (d) observation-hook semantics (see F08's resolved
record). Whether the tick lands mid-paint on silicon remains unmeasurable
offline — it is one open question among these, not the only one.
