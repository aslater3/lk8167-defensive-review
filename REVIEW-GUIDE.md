# Defensive Review Guide

This guide explains what to look for when reviewing the exploit.

## The exploit in one paragraph

The MT8516 LK fastboot implementation parses sparse Android images. A `FILL`
chunk in a sparse image specifies a run-length-encoded fill region. The LK's
`fill_chunk` handler (at `0x41E1E148` in the LK binary) writes the fill pattern
into a heap-allocated buffer. If the buffer is too small (because the chunk
header declares a larger size than the allocated block), the fill overflows
past the allocated region and corrupts saved registers on the stack — including
the return address and frame pointer of the caller. A carefully chosen fill
pattern (`V = 0x44FFF001`) overwrites the saved PC with a Thumb-mode address,
transferring control to a stage-2 payload embedded in the same sparse image.

## What to verify

### 1. The overflow mechanism

Read `disasm/sparse_parser_41e1e148.asm`. The key function is `fill_chunk`
(starting around `0x41E1E148`). Look for:

- The loop that writes the fill pattern.
- The bounds check (or lack thereof) on the write count.
- The stack frame layout (where saved registers live relative to the buffer).

### 2. The stage-2 payload

Read `exploit/stage2_product_oracle_v12.S`. This is the assembly source for the
stage-2 payload. It's written in Thumb-2 and expects to be entered with:

- `R0` = eMMC USER region pointer
- `R1` = byte offset (`0x00F00000`)
- `R2` = source address (`0x44FFF088`)
- `R3` = length (`0x200`)

The payload calls `FUN_41e13bfc` (a helper in LK) with these arguments.

### 3. The verifier

Run `verifiers/verify_lidar_fill_chunk_write_primitive.py`. This script:

- Models the LK heap state after 10 leak downloads.
- Constructs the FILL chunk with `blk_sz = 0x15BF8`.
- Checks that the fill pattern reaches the saved control-state slots.
- Reports `CONTROL_TRANSFER_PROVED_HOST_ONLY` if the mechanism is valid.

### 4. The emulation

Run `verifiers/emulate_fill_control_transfer_v2.py`. This script uses Unicorn
to execute the actual LK instructions and observes the control transfer. It
confirms that the fill pattern overwrites the saved PC and that execution
reaches the stage-2 payload.

## Key findings

| Finding | Evidence |
|---------|----------|
| FILL chunk overflow corrupts stack | `verify_lidar_fill_chunk_write_primitive.py` |
| Control transfer to stage-2 | `emulate_fill_control_transfer_v2.py` |
| Physical execution on device | not proved (host-only) |
| Hardware readiness | not established |

## What "defensive" means here

The original research goal was to achieve control transfer (the "unlock"). The
defensive framing asks: **what does this tell us about the LK implementation?**

- The sparse parser has an unbounded FILL loop.
- The heap allocation doesn't account for the fill pattern size.
- The stack frame is adjacent to the fill buffer.
- A crafted sparse image can corrupt the return address.

These are findings about the **robustness of the LK fastboot implementation**,
not just about the exploit.

## Questions for the reviewer

1. Is the overflow mechanism correct? (Check the disassembly.)
2. Does the stage-2 payload actually do something useful? (Check the `.S` source.)
3. Is the verifier sound? (Run it and check the output.)
4. Is the emulation faithful? (Check the Unicorn setup.)
5. What's missing? (Boundary conditions, other code paths, etc.)

## Files

| Path | Purpose |
|------|---------|
| `binaries/lk_a.bin` | The LK binary (target) |
| `exploit/stage2_*.S` | Stage-2 payload sources |
| `exploit/build_*.py` | Build scripts |
| `verifiers/verify_*.py` | Verification scripts |
| `verifiers/emulate_*.py` | Unicorn emulators |
| `verifiers/disas_*.py` | Disassembly-provenance scripts |
| `disasm/*.asm` | Targeted disassembly |
| `docs/*.md` | Research documentation |
| `examples/` | Diagnostic LK + sample runs |