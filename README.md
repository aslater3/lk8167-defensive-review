# lk8167-defensive-review — MT8516 LK fastboot exploit: defensive review

Static + emulation-only analysis of the Amazon LIDAR-family LK bootloader
(MT8167, `lidar-diag-lk_a.bin`, 1 MiB, sha256 `6d71f9b5…`) and its fastboot
sparse-image handling path.

**Purpose:** provide a defensive reviewer with everything needed to confirm or
refute the exploit chain — the target binary, the stage-2 exploit sources,
the verification harness, and the disassembly of the relevant LK internals.

## What this is

The LK fastboot implementation in this MT8516 LIDAR unit has a sparse-image
parser that can be driven into an overflow via a crafted `FILL` chunk. The
overflow corrupts saved control-state on the stack, enabling control transfer
to an arbitrary stage-2 payload without requiring a reboot or BROM recovery.

This repo contains:

- **The target binary** (`binaries/lk_a.bin`) — the LK being analyzed.
- **Exploit sources** (`exploit/`) — stage-2 `.S` assembly and build scripts.
- **Verification harness** (`verifiers/`) — Python and TypeScript verifiers,
  Unicorn emulators, and disassembly-provenance scripts.
- **Disassembly** (`disasm/`) — targeted disassembly of LK internals relevant
  to the exploit path (sparse parser, flash dispatcher, exception handlers).
- **Documentation** (`docs/`) — research register, status, and narrative docs.
- **Examples** (`examples/`) — diagnostic LK source and sample device run records.

## Key claims (from the research register)

| Claim | Status |
|-------|--------|
| Sparse FILL chunk causes stack corruption | **host-only confirmed** |
| Control transfer to stage-2 payload | **host-emulation-only** |
| Physical execution on device | **not proved** |
| Hardware readiness | **not established** |

The exploit is framed as a **defensive audit finding**: the LK sparse parser
has an unbounded FILL loop that can overflow into saved registers. A reviewer
can confirm the mechanism by reading the disassembly and running the verifiers,
or refute it by finding a boundary the analysis missed.

## Quick start

```sh
# Run the FILL chunk write-primitive verifier (host-only)
python3 verifiers/verify_lidar_fill_chunk_write_primitive.py

# Run the control-transfer emulation
python3 verifiers/emulate_fill_control_transfer_v2.py

# Check the product oracle (v12)
python3 verifiers/verify_product_oracle_v12.py
```

Most verifiers require `unicorn` and `capstone`:

```sh
pip install unicorn capstone
```

## Reading order

1. `docs/EXEC-PROOF-STATUS.md` — current status and findings.
2. `docs/RESEARCH-REGISTER.md` — authoritative claim labels and history.
3. `disasm/sparse_parser_41e1e148.asm` — the sparse parser where the overflow occurs.
4. `exploit/stage2_product_oracle_v12.S` — the stage-2 payload source.
5. `verifiers/verify_lidar_fill_chunk_write_primitive.py` — the key verifier.

## Sanitization

This repo is sanitized for public review:

- Device serial → `<serial>`
- MEID → `<meid>`
- Local paths → relative or `<repo>`
- "Unlock" framing → "control transfer" where it describes the exploit goal

Binary artifacts (LK, expdb captures, diagnostic builds) are retained as-is.

## Committed binaries

| File | SHA-256 | Notes |
|------|---------|-------|
| `binaries/lk_a.bin` | `c28c41a4…` | LIDAR unit LK container (1 MiB) |
| `binaries/lidar2022-lk-payload.bin` | `6d71f9b5…` | LK payload used by verifiers (207 KB) |
| `binaries/lk_payload.bin` | `ad322bf2…` | Payload extracted from `images/lidar/lk_a.bin` |

The verifiers reference `binaries/lidar2022-lk-payload.bin` (hash `6d71f9b5…`).
This is the LK payload from the original cupcake research; it is the binary
against which the disassembly and verifiers were developed.

## Provenance

Source repo: `lk8167-audit` (internal, Dec 2026).
Target binary: `lidar2022-lk-payload.bin` — LK payload from the LIDAR unit.
Build system: ARM GCC (arm-none-eabi), Thumb-2, little-endian.