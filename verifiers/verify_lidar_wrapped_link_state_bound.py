#!/usr/bin/env python3
"""Bound wrapped-allocation free-list link states across all alignment residues.

Host-only. This pins the exact LK allocator/free bytes and exhausts the 16-step
alignment residue cycle created by verified 0x8c sparse leaks followed by a
wrapped 0x0c allocation. It performs no device operation.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any

BASE = 0x41E00000
MASK = 0xFFFFFFFF
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
ROOT = Path(__file__).resolve().parent
OUT = ROOT / "generated" / "lidar-wrapped-link-state-bound.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
EVIDENCE = {
    ROOT / "verify_lidar_sparse_postalloc_leak_shaping.py":
        "398fa01100763410fd786973214513530df004df3f31e43f9dc274730faf2c95",
    ROOT / "generated" / "lidar-sparse-postalloc-leak-shaping.json":
        "0818da8d0fde550fb149d7bbada607d2a7bef039e7764213023707f2b99169de",
    ROOT / "verify_lidar_sparse_leak_metadata_composition.py":
        "7be5824cf59f95f3f0f5936fba9c88247c6583dec52010891aa4c5e759a94ecb",
    ROOT / "generated" / "lidar-sparse-leak-metadata-composition.json":
        "9b6cf32022389638a9704c83e9d4844a4febc455e7d9918e981f82bf961645f6",
    ROOT / "verify_lidar_fixed_sentinel_execution_bound.py":
        "257f29f86a73421b22854382f36708d3c7e9d62be8d7ac819dd1eb4f4b3829b4",
    ROOT / "generated" / "lidar-fixed-sentinel-execution-bound.json":
        "09c7cdaf6dde40c91a872b6b3f28b812b8d4d7f41d959d32a2483b0585d9e321",
    ROOT / "generated" / "lidar-forged-node-stack-metadata-targets.json":
        "8a44fe75a7a95ac99492fb2786a0995ff2e3e4473335f6c9f377e794f1c4d1b8",
}

FIRST_FIT_START = 0x41E50FE8
LOWER_HOLE_END = 0x41E5F1E0
ORDINARY_LEAK_BLOCK = 0x8C
WRAPPED_BLOCK = 0x0C
HEAP_MAGIC = 0x48454150
FREE_SENTINEL = 0x41E3C7A8
EXPECTED_ORDINARY = {1, 2, 3, 4, 7, 8, 9, 12, 13, 14, 15}
EXPECTED_INVALID = {
    0: (0x48454154, "insertion_successor_prev"),
    5: (0x48454150, "successor_unlink_prev_next"),
    6: (0x00000010, "insertion_successor_prev"),
    11: (0x0000000C, "successor_unlink_prev_next"),
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def require(blob: bytes, start: int, end: int, expected_hex: str, label: str) -> None:
    actual = cut(blob, start, end)
    expected = bytes.fromhex(expected_hex)
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def align_up(value: int, alignment: int = 0x40) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def overlap_fields(trailing: int, returned: int) -> dict[str, str]:
    fields = {
        trailing: "trailing_next",
        trailing + 4: "trailing_prev",
        trailing + 8: "trailing_size",
    }
    writes = {
        returned - 0xC: "heap_magic",
        returned - 0x8: "backing_block",
        returned - 0x4: "backing_size",
    }
    return {fields[address]: value for address, value in writes.items() if address in fields}


def simulate_residue(count: int) -> dict[str, Any]:
    backing = FIRST_FIT_START + count * ORDINARY_LEAK_BLOCK
    trailing = backing + WRAPPED_BLOCK
    returned = align_up(trailing)
    allowed = {
        FREE_SENTINEL,
        FREE_SENTINEL + 4,
        backing,
        backing + 4,
        backing + 8,
        trailing,
        trailing + 4,
        trailing + 8,
    }
    memory = {
        FREE_SENTINEL: trailing,
        FREE_SENTINEL + 4: trailing,
        trailing: FREE_SENTINEL,
        trailing + 4: FREE_SENTINEL,
        trailing + 8: LOWER_HOLE_END - trailing,
    }
    writes: list[dict[str, Any]] = []
    first_invalid: dict[str, Any] | None = None

    def read(address: int, stage: str) -> int:
        assert address in memory, f"residue {count}: invalid read {address:#x} at {stage}"
        return memory[address]

    def write(address: int, value: int, stage: str) -> bool:
        nonlocal first_invalid
        value &= MASK
        writes.append({"address": hex(address), "value": hex(value), "stage": stage})
        if address not in allowed:
            if first_invalid is None:
                first_invalid = {"address": address, "value": value, "stage": stage}
            return False
        memory[address] = value
        return True

    # Exact aligned-return metadata stores. These may alias the trailing node.
    memory[returned - 0xC] = HEAP_MAGIC
    memory[returned - 0x8] = backing
    memory[returned - 0x4] = WRAPPED_BLOCK

    # The free wrapper recovers these two metadata words before initializing the
    # backing block. They remain exact in every residue, including overlap cases.
    recovered_backing = read(returned - 0x8, "free_wrapper_backing")
    recovered_size = read(returned - 0x4, "free_wrapper_size")
    assert recovered_backing == backing
    assert recovered_size == WRAPPED_BLOCK
    memory[backing] = 0
    memory[backing + 4] = 0
    memory[backing + 8] = recovered_size

    completed = True

    # Address-ordered insertion before the sole higher-address trailing node.
    successor_next = read(trailing, "insertion_successor_next")
    completed &= write(backing, successor_next, "insertion_backing_next")
    completed &= write(backing + 4, trailing, "insertion_backing_prev")
    if completed:
        completed &= write(successor_next + 4, backing, "insertion_successor_prev")
    if completed:
        completed &= write(trailing, backing, "insertion_trailing_next")

    # Exact predecessor coalescing predicate. No expected residue coalesces here.
    if completed:
        predecessor = read(backing, "predecessor_candidate")
        if predecessor not in (0, FREE_SENTINEL):
            predecessor_size = read(predecessor + 8, "predecessor_size")
            if ((predecessor + predecessor_size) & MASK) == backing:
                raise AssertionError(f"residue {count}: unexpected predecessor coalesce")

    # The 0x0c backing block is adjacent to the trailing node in every residue.
    if completed:
        assert ((backing + read(backing + 8, "successor_adjacency")) & MASK) == trailing
        trailing_size = read(trailing + 8, "successor_size")
        completed &= write(
            backing + 8,
            (read(backing + 8, "backing_size") + trailing_size) & MASK,
            "successor_size_merge",
        )
    if completed:
        next_link = read(trailing, "successor_next")
        prev_link = read(trailing + 4, "successor_prev")
        completed &= write(prev_link, next_link, "successor_unlink_prev_next")
    if completed:
        completed &= write(next_link + 4, prev_link, "successor_unlink_next_prev")
    if completed:
        completed &= write(trailing, 0, "successor_clear_next")
        completed &= write(trailing + 4, 0, "successor_clear_prev")

    overlap = overlap_fields(trailing, returned)
    if first_invalid is not None:
        classification = "fixed-invalid-derived-write"
    elif overlap == {"trailing_size": "heap_magic"}:
        classification = "valid-forged-size-only"
    else:
        classification = "valid-ordinary"

    post_state: dict[str, Any] | None = None
    if completed:
        post_state = {
            "free_node": hex(backing),
            "next": hex(read(backing, "post_next")),
            "prev": hex(read(backing + 4, "post_prev")),
            "size": hex(read(backing + 8, "post_size")),
            "sentinel_next": hex(read(FREE_SENTINEL, "post_sentinel_next")),
            "sentinel_prev": hex(read(FREE_SENTINEL + 4, "post_sentinel_prev")),
        }
        assert memory[backing] == FREE_SENTINEL
        assert memory[backing + 4] == FREE_SENTINEL
        assert memory[FREE_SENTINEL] == backing
        assert memory[FREE_SENTINEL + 4] == backing
        if count == 10:
            assert memory[backing + 8] == HEAP_MAGIC + WRAPPED_BLOCK == 0x4845415C
        else:
            assert memory[backing + 8] == LOWER_HOLE_END - backing

    return {
        "leak_count": count,
        "backing": hex(backing),
        "trailing": hex(trailing),
        "aligned_return": hex(returned),
        "return_minus_trailing": hex(returned - trailing),
        "overlap_fields": overlap,
        "classification": classification,
        "first_invalid_write": None if first_invalid is None else {
            "address": hex(int(first_invalid["address"])),
            "value": hex(int(first_invalid["value"])),
            "stage": first_invalid["stage"],
        },
        "post_free_state": post_state,
        "write_trace": writes,
    }


def main() -> None:
    lk = LK.read_bytes()
    assert hashlib.sha256(lk).hexdigest() == LK_SHA256
    for path, expected in EVIDENCE.items():
        assert sha256(path) == expected, f"stale evidence: {path}"

    require(
        lk,
        0x41E1E9EC,
        0x41E1EA76,
        "ee680835ae4243d0b168a1423ed373683068ab4214bf98464ff00008186004f10c003268814253604ff00003736033601bd93019091bfff7c1ffb460b8f1000f09d0d8f8003080e80801d8f800406060c8f8000009e0a84658f8082980e82400d8f808506860c8f80800b16806f10c0527b107f1ff3c7f4265443d400c4a45f8086c45f8041c45f80c2c",
        "allocator first-fit split and return metadata",
    )
    require(
        lk,
        0x41E1EAA8,
        0x41E1EAD0,
        "38b50546c0b10d4b7b441b681a681c460132012a1a6001d1faf780eb15e90300fff76efffff726ff",
        "free metadata recovery and insertion calls",
    )
    require(
        lk,
        0x41E1E91C,
        0x41E1E94E,
        "204a10b57a44d36802f10804a3420ad0984206d21a6880e80c0019684860186007e05b68f2e7916880e80a00916848609060",
        "address-ordered free-list insertion",
    )
    require(
        lk,
        0x41E1E94E,
        0x41E1E99C,
        "154c02687c440834a2420fd072b191685418a0420ad184682144916041680a600468616000214160016010467bb182688418a3420bd199680a44826093e8060011601c68626000225a601a6010bd",
        "predecessor and successor coalescing",
    )
    require(lk, 0x41E1EA9C, 0x41E1EAA0, "50414548", "allocator magic literal")

    delta = struct.unpack_from("<i", lk, 0x41E1E9A0 - BASE)[0]
    free_list_base = (0x41E1E924 + delta) & MASK
    assert delta == 0x1DE7C
    assert free_list_base + 8 == FREE_SENTINEL

    rows = [simulate_residue(count) for count in range(16)]
    ordinary = {int(row["leak_count"]) for row in rows if row["classification"] == "valid-ordinary"}
    forged = [int(row["leak_count"]) for row in rows if row["classification"] == "valid-forged-size-only"]
    invalid = {
        int(row["leak_count"]): (
            int(str(row["first_invalid_write"]["address"]), 16),
            str(row["first_invalid_write"]["stage"]),
        )
        for row in rows
        if row["classification"] == "fixed-invalid-derived-write"
    }
    assert ordinary == EXPECTED_ORDINARY
    assert forged == [10]
    assert invalid == EXPECTED_INVALID
    assert len(ordinary) + len(forged) + len(invalid) == 16

    # Bounded grammar proof for documented ordinary operations from a sole free
    # node: splitting that node leaves one suffix; retaining/leaking the prefix
    # leaves that one suffix; immediately freeing the adjacent prefix coalesces
    # it back into one node. RCP-17 separately pins the >=0x2c minimum gap that
    # prevents a finite FILL from rewriting its own trailing-node links.
    grammar = {
        "initial_free_nodes": 1,
        "split_sole_node_free_nodes": 1,
        "retain_or_leak_allocated_prefix_free_nodes": 1,
        "free_adjacent_prefix_after_split_free_nodes": 1,
        "reason": (
            "A first-fit split of the sole node creates one trailing suffix; retaining or leaking the "
            "allocated prefix does not add a free node; freeing that adjacent prefix inserts it before "
            "the suffix and successor-coalesces back to one node."
        ),
        "finite_fill_can_rewrite_own_trailing_links": False,
        "finite_fill_minimum_gap_bytes": "0x2c",
    }

    report = {
        "classification": "host-only shipped-byte exhaustive wrapped-residue and free-list-state bound",
        "lk_sha256": LK_SHA256,
        "evidence_sha256": {str(path.relative_to(ROOT)): digest for path, digest in EVIDENCE.items()},
        "constants": {
            "first_fit_start": hex(FIRST_FIT_START),
            "lower_hole_end": hex(LOWER_HOLE_END),
            "ordinary_leak_block": hex(ORDINARY_LEAK_BLOCK),
            "wrapped_block": hex(WRAPPED_BLOCK),
            "heap_magic": hex(HEAP_MAGIC),
            "free_list_sentinel": hex(FREE_SENTINEL),
        },
        "residue_cycle": rows,
        "cycle_summary": {
            "residue_count": len(rows),
            "ordinary_valid_residues": sorted(ordinary),
            "forged_valid_residues": forged,
            "fixed_invalid_residues": {
                str(count): {"first_invalid_target": hex(target), "stage": stage}
                for count, (target, stage) in sorted(invalid.items())
            },
        },
        "documented_ordinary_operation_grammar": grammar,
        "verdict": {
            "complete_wrapped_residue_cycle_verified": True,
            "alternative_valid_link_state_found": False,
            "selected_saved_lr_target_found": False,
            "documented_ordinary_grammar_preserves_single_free_node": True,
            "control_transfer_mechanism_found": True,
            "control_transfer_to_stage2_proved": False,
            "physical_execution_proved": False,
            "small_fill_failure_explained": False,
            "device_probe_justified": False,
        },
        "bounded_conclusion": (
            "Across the complete 16-residue cycle produced by verified 0x8c leaks and a wrapped 0x0c "
            "allocation, eleven residues are ordinary one-node states, residue 10 is the sole valid "
            "metadata overlap and forges only the node size to 0x4845415c, and residues 0, 5, 6, and "
            "11 fail first at fixed derived-write targets 0x48454154, 0x48454150, 0x10, and 0x0c. "
            "No residue produces an alternative valid link topology or an attacker-selected saved-LR "
            "word. The documented ordinary split/retain-or-leak/free grammar preserves a single free "
            "node, while a finite FILL cannot reach its own trailing links. This bounds this route only; "
            "it does not exclude a computed or asynchronous mutator outside that grammar, explain the "
            "lower small-write rejection, prove stage-2 transfer, prove physical execution, or justify "
            "a device operation."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_WRAPPED_LINK_STATE_BOUND_PASS report={OUT}")


if __name__ == "__main__":
    main()
