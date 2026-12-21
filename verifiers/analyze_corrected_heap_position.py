#!/usr/bin/env python3
"""Corrected heap-position analysis for the X1/X3 wrap command.

Critical finding: FORGED_START (0x41E51560) == INITIAL_NODE + 10*LEAK_BLOCK.
The existing verifier (verify_lidar_sparse_allocator_metadata_retarget.py)
analyzes the aliasing at the INITIAL heap position (0x41E50FE8), but the
wrap command actually executes at the POST-LEAK position (0x41E51560).
The metadata aliasing pattern is DIFFERENT at these two positions.

This script models the exact post-leak heap state and analyzes what the
wrap command actually does at that position.

Host-only. No device operation.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "generated" / "next-iteration" / "corrected-heap-analysis.json"
OUT.parent.mkdir(parents=True, exist_ok=True)

LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
LK_SHA = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"

# Constants from prior verifiers
DRAM_EDGE = 0x45000000
HEAP_MAGIC = 0x48454150
FREE_SENTINEL = 0x41E3C7A8
INITIAL_NODE = 0x41E50FE8
INITIAL_SIZE = 0xE1F8
LEAK_BLOCK = 0x8C
FORGED_START = 0x41E51560
FORGED_SIZE = 0x4845415C
LOWER_HOLE_END = 0x41E5F1E0

# Corrected frame map
FASTBOOT_SAVED_LR = 0x41E671DC
OUTER_SAVED_PC = 0x41E671AC
SPARSE_SAVED_LR = 0x41E67174
ALLOCATOR_SAVED_PC = 0x41E6710C
STACK_LO = 0x41E5F1EC
STACK_HI = 0x41E671EC

MASK = 0xFFFFFFFF


def align_up(v, a=0x40):
    return (v + a - 1) & ~(a - 1)


def alloc_request(bs):
    return ((bs + 0x3F) & MASK) & ~0x3F


def allocator_block(req, alignment=0x40):
    v = (req + 0xC) & MASK
    v = v if v > 0xB else 0xC
    v = (v + 3) & MASK
    v &= ~3
    if alignment:
        v = (v + max(alignment, 0x10)) & MASK
    return v


def analyze_at_position(blk_sz, heap_pos, heap_size, label):
    """Analyze wrap behavior at a specific heap position."""
    request = alloc_request(blk_sz)
    block = allocator_block(request)

    # The allocator splits the free node at heap_pos
    # Allocated block: [heap_pos, heap_pos + block)
    # Trailing free node: [heap_pos + block, heap_pos + heap_size)
    trailing = heap_pos + block
    trailing_size = heap_size - block

    # Return metadata: returned pointer is aligned
    returned = align_up(heap_pos + 0xC)

    # Return metadata write addresses
    meta_magic = returned - 0xC
    meta_backing = returned - 0x8
    meta_size = returned - 0x4

    # Trailing node field addresses
    trail_next = trailing
    trail_prev = trailing + 4
    trail_size = trailing + 8

    # Check aliasing
    aliases = {}
    if meta_magic == trail_next:
        aliases["magic→next"] = hex(meta_magic)
    if meta_magic == trail_prev:
        aliases["magic→prev"] = hex(meta_magic)
    if meta_magic == trail_size:
        aliases["magic→size"] = hex(meta_magic)
    if meta_backing == trail_next:
        aliases["backing→next"] = hex(meta_backing)
    if meta_backing == trail_prev:
        aliases["backing→prev"] = hex(meta_backing)
    if meta_backing == trail_size:
        aliases["backing→size"] = hex(meta_backing)
    if meta_size == trail_next:
        aliases["size→next"] = hex(meta_size)
    if meta_size == trail_prev:
        aliases["size→prev"] = hex(meta_size)
    if meta_size == trail_size:
        aliases["size→size"] = hex(meta_size)

    # What values are written to aliased fields?
    writes = {}
    if "magic→next" in aliases:
        writes["trailing_next"] = hex(HEAP_MAGIC)
    if "magic→prev" in aliases:
        writes["trailing_prev"] = hex(HEAP_MAGIC)
    if "magic→size" in aliases:
        writes["trailing_size"] = hex(HEAP_MAGIC)
    if "backing→next" in aliases:
        writes["trailing_next"] = hex(heap_pos)
    if "backing→prev" in aliases:
        writes["trailing_prev"] = hex(heap_pos)
    if "backing→size" in aliases:
        writes["trailing_size"] = hex(heap_pos)
    if "size→next" in aliases:
        writes["trailing_next"] = hex(block)
    if "size→prev" in aliases:
        writes["trailing_prev"] = hex(block)
    if "size→size" in aliases:
        writes["trailing_size"] = hex(block)

    # Predict free() behavior
    # free(returned) reconstructs the block and inserts into free list.
    # It reads the trailing node's next pointer to find insertion point.
    trailing_next_value = writes.get("trailing_next", hex(FREE_SENTINEL))
    trailing_next_int = int(trailing_next_value, 16)

    # If trailing_next is a valid pointer, free() writes to trailing_next + 4
    # If trailing_next is HEAP_MAGIC (0x48454150), write target is 0x48454154
    if trailing_next_int == HEAP_MAGIC:
        free_write_target = HEAP_MAGIC + 4
        above_dram = free_write_target >= DRAM_EDGE
    elif trailing_next_int == FREE_SENTINEL:
        free_write_target = FREE_SENTINEL + 4
        above_dram = free_write_target >= DRAM_EDGE
    else:
        free_write_target = trailing_next_int + 4
        above_dram = free_write_target >= DRAM_EDGE

    return {
        "label": label,
        "blk_sz": hex(blk_sz),
        "heap_pos": hex(heap_pos),
        "heap_size": hex(heap_size),
        "alloc_request": hex(request),
        "allocator_block": hex(block),
        "trailing": hex(trailing),
        "trailing_size": hex(trailing_size),
        "returned": hex(returned),
        "metadata_writes": {
            "magic_at": hex(meta_magic),
            "backing_at": hex(meta_backing),
            "size_at": hex(meta_size),
        },
        "trailing_fields": {
            "next_at": hex(trail_next),
            "prev_at": hex(trail_prev),
            "size_at": hex(trail_size),
        },
        "aliasing": aliases,
        "corrupted_values": writes,
        "trailing_next_after": trailing_next_value,
        "free_write_target": hex(free_write_target),
        "write_above_dram": above_dram,
        "predicted_data_abort": above_dram,
    }


def main():
    assert hashlib.sha256(LK.read_bytes()).hexdigest() == LK_SHA

    results = {
        "classification": "host-only corrected heap-position analysis",
        "lk_sha256": LK_SHA,
        "dram_edge": hex(DRAM_EDGE),
        "key_finding": (
            "FORGED_START (0x41E51560) == INITIAL_NODE + 10*LEAK_BLOCK. "
            "The existing verifier analyzes aliasing at the INITIAL position "
            "(0x41E50FE8), but the wrap executes at the POST-LEAK position "
            "(0x41E51560). The aliasing pattern differs between these positions."
        ),
        "analyses": {},
        "physical_execution_proved": False,
        "device_operation": "none",
    }

    # === Analysis 1: Initial position (what the existing verifier models) ===
    print("=== Position 1: INITIAL (0x41E50FE8) — existing verifier's model ===")
    a1 = analyze_at_position(0xFFFFFF81, INITIAL_NODE, INITIAL_SIZE, "initial")
    results["analyses"]["initial_position"] = a1
    print(f"  trailing={a1['trailing']}, returned={a1['returned']}")
    print(f"  aliasing: {a1['aliasing']}")
    print(f"  corrupted: {a1['corrupted_values']}")
    print(f"  free write target: {a1['free_write_target']}")
    print(f"  above DRAM: {a1['write_above_dram']}")
    print(f"  data abort predicted: {a1['predicted_data_abort']}")
    print()

    # === Analysis 2: Post-leak position (where wrap actually executes) ===
    print("=== Position 2: POST-LEAK (0x41E51560) — actual wrap position ===")
    post_leak_pos = INITIAL_NODE + 10 * LEAK_BLOCK
    post_leak_size = INITIAL_SIZE - 10 * LEAK_BLOCK
    a2 = analyze_at_position(0xFFFFFF81, post_leak_pos, post_leak_size, "post_leak_10")
    results["analyses"]["post_leak_10"] = a2
    print(f"  heap_pos={a2['heap_pos']}, heap_size={a2['heap_size']}")
    print(f"  trailing={a2['trailing']}, returned={a2['returned']}")
    print(f"  aliasing: {a2['aliasing']}")
    print(f"  corrupted: {a2['corrupted_values']}")
    print(f"  free write target: {a2['free_write_target']}")
    print(f"  above DRAM: {a2['write_above_dram']}")
    print(f"  data abort predicted: {a2['predicted_data_abort']}")
    print()

    # === Analysis 3: Alternative wrap at post-leak position ===
    print("=== Position 3: POST-LEAK with blk_sz=0xFFFFFFC1 ===")
    a3 = analyze_at_position(0xFFFFFFC1, post_leak_pos, post_leak_size, "post_leak_C1")
    results["analyses"]["post_leak_C1"] = a3
    print(f"  block={a3['allocator_block']}, trailing={a3['trailing']}, returned={a3['returned']}")
    print(f"  aliasing: {a3['aliasing']}")
    print(f"  free write target: {a3['free_write_target']}")
    print(f"  above DRAM: {a3['write_above_dram']}")
    print()

    # === Analysis 4: What the final command needs ===
    print("=== Final command requirements ===")
    FINAL_BLK_SZ = 0x15BF8
    final_request = alloc_request(FINAL_BLK_SZ)
    final_block = allocator_block(final_request)
    print(f"  FINAL_BLK_SZ={hex(FINAL_BLK_SZ)}")
    print(f"  request={hex(final_request)}, block={hex(final_block)}")
    print(f"  post-leak heap remaining: {hex(post_leak_size)}")
    print(f"  fits without forged node: {final_block <= post_leak_size}")
    print(f"  forged node size: {hex(FORGED_SIZE)}")
    print(f"  fits with forged node: {final_block <= FORGED_SIZE}")
    print()

    # === Key comparisons ===
    print("=== Key comparisons ===")
    print(f"  Initial position aliasing fields: {len(a1['aliasing'])}")
    print(f"  Post-leak position aliasing fields: {len(a2['aliasing'])}")
    print(f"  Initial predicts data abort: {a1['predicted_data_abort']}")
    print(f"  Post-leak predicts data abort: {a2['predicted_data_abort']}")
    print()

    # === Verdict ===
    if a1["predicted_data_abort"] and not a2["predicted_data_abort"]:
        verdict = (
            "CRITICAL DISCREPANCY: The existing verifier predicts a data abort at the "
            "INITIAL heap position, but the wrap actually executes at the POST-LEAK "
            "position where the aliasing pattern is DIFFERENT. The post-leak analysis "
            "does NOT predict an above-DRAM write. This means either: (a) the hardware "
            "data abort has a different root cause than modeled, (b) the hardware heap "
            "layout differs from the emulator fixture, or (c) the free() path behavior "
            "differs from the static model. The emulator's failure to reproduce the "
            "hardware data abort is consistent with this discrepancy."
        )
        print("VERDICT: " + verdict)
    elif a1["predicted_data_abort"] and a2["predicted_data_abort"]:
        verdict = (
            "Both positions predict a data abort, but via different aliasing patterns. "
            "The initial position corrupts trailing_next (→ HEAP_MAGIC write), while "
            "the post-leak position corrupts a different field."
        )
        print("VERDICT: " + verdict)
    else:
        verdict = (
            "Unexpected: initial position does not predict data abort. "
            "Analysis model may be incorrect."
        )
        print("VERDICT: " + verdict)

    results["verdict"] = verdict
    results["bounded_conclusion"] = (
        "The existing static analysis models the wrap at the wrong heap position. "
        "At the actual post-leak position (0x41E51560), the metadata aliasing pattern "
        "is different from what verify_lidar_sparse_allocator_metadata_retarget.py "
        "predicts. This discrepancy may explain why the emulator does not reproduce "
        "the hardware data abort. Further hardware observation (UART) is needed to "
        "establish the actual root cause before building a reload-free iteration."
    )

    OUT.write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nReport: {OUT}")
    print(f"SHA256: {hashlib.sha256(OUT.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    main()
