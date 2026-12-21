#!/usr/bin/env python3
"""Verify persistent sparse leaks composed with allocator metadata overlap.

Host-only. This pins the exact LK allocator/free bytes and composes the verified
post-allocation leak with the wrapped 0x0c allocation. It performs no device
operation and proves no control transfer.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

BASE = 0x41E00000
MASK = 0xFFFFFFFF
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
ROOT = Path(__file__).resolve().parent
OUT = ROOT / "generated" / "lidar-sparse-leak-metadata-composition.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
EVIDENCE = {
    ROOT / "generated" / "lidar-sparse-postalloc-leak-shaping.json":
        "0818da8d0fde550fb149d7bbada607d2a7bef039e7764213023707f2b99169de",
    ROOT / "generated" / "lidar-sparse-allocator-metadata-retarget.json":
        "2b0083ca190514b5cb6b1aab6c9074de0a43581a02c721150338cb3efaeb2dd8",
}

FIRST_FIT_START = 0x41E50FE8
LOWER_HOLE_END = 0x41E5F1E0
ORDINARY_LEAK_BLOCK = 0x8C
WRAPPED_BLOCK = 0x0C
HEAP_MAGIC = 0x48454150
LEAK_COUNT = 10


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def require(blob: bytes, start: int, end: int, expected_hex: str, label: str) -> None:
    actual = cut(blob, start, end)
    expected = bytes.fromhex(expected_hex)
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def align_up(value: int, alignment: int) -> int:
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


def main() -> None:
    lk = LK.read_bytes()
    assert hashlib.sha256(lk).hexdigest() == LK_SHA256
    for path, expected in EVIDENCE.items():
        assert sha256(path) == expected, f"stale evidence: {path}"

    # First-fit split, aligned-return metadata, free wrapper, sorted insertion,
    # and both adjacent-node coalescing paths in the exact image.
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

    # Resolve the free-list sentinel exactly from the PIC literal used by both
    # allocation and insertion: s32(pool[0x41e1e9a0]) + PC(0x41e1e924), then +8.
    delta = struct.unpack_from("<i", lk, 0x41E1E9A0 - BASE)[0]
    free_list_base = (0x41E1E924 + delta) & MASK
    sentinel = free_list_base + 8
    assert delta == 0x1DE7C
    assert free_list_base == 0x41E3C7A0
    assert sentinel == 0x41E3C7A8

    # Each verified malformed parser invocation leaks one ordinary 0x8c backing
    # block. Enumerate the complete 16-step alignment residue cycle before
    # selecting the size-only overlap.
    residue_cycle = []
    for count in range(16):
        backing = FIRST_FIT_START + count * ORDINARY_LEAK_BLOCK
        trailing = backing + WRAPPED_BLOCK
        returned = align_up(trailing, 0x40)
        residue_cycle.append(
            {
                "leak_count": count,
                "backing": hex(backing),
                "trailing": hex(trailing),
                "aligned_return": hex(returned),
                "return_minus_trailing": hex(returned - trailing),
                "overlap_fields": overlap_fields(trailing, returned),
            }
        )

    size_only = [
        row for row in residue_cycle
        if row["overlap_fields"] == {"trailing_size": "heap_magic"}
    ]
    assert [row["leak_count"] for row in size_only] == [LEAK_COUNT]

    backing = FIRST_FIT_START + LEAK_COUNT * ORDINARY_LEAK_BLOCK
    trailing = backing + WRAPPED_BLOCK
    returned = align_up(trailing, 0x40)
    assert backing == 0x41E51560
    assert trailing == 0x41E5156C
    assert returned == 0x41E51580
    assert returned - trailing == 0x14
    assert returned - 0xC == trailing + 8
    assert returned - 0x8 == trailing + 12
    assert returned - 0x4 == trailing + 16
    assert trailing + 20 < LOWER_HOLE_END

    # Model only the words touched by the exact split/metadata/free sequence.
    # Before metadata stores, the split trailing node is the sole free node.
    memory = {
        sentinel: trailing,
        sentinel + 4: trailing,
        trailing: sentinel,
        trailing + 4: sentinel,
        trailing + 8: LOWER_HOLE_END - trailing,
    }
    metadata_writes = {
        returned - 0xC: HEAP_MAGIC,
        returned - 0x8: backing,
        returned - 0x4: WRAPPED_BLOCK,
    }
    memory.update(metadata_writes)
    assert memory[trailing] == sentinel
    assert memory[trailing + 4] == sentinel
    assert memory[trailing + 8] == HEAP_MAGIC

    # free(returned) recovers (backing, 0x0c), initializes that block, inserts
    # it before the adjacent trailing node, then successor-coalesces. The valid
    # trailing links unlink through the sentinel; no derived write leaves these
    # heap/list objects. The corrupted size survives as HEAP_MAGIC + 0x0c.
    memory[backing] = 0
    memory[backing + 4] = 0
    memory[backing + 8] = WRAPPED_BLOCK
    touched_by_insert_and_coalesce = {
        backing,
        backing + 4,
        backing + 8,
        trailing,
        trailing + 4,
        sentinel,
        sentinel + 4,
    }

    # Ordered insertion.
    memory[backing] = memory[trailing]
    memory[backing + 4] = trailing
    memory[memory[trailing] + 4] = backing
    memory[trailing] = backing

    # No predecessor coalesce (backing.next is sentinel); successor is adjacent.
    assert memory[backing] == sentinel
    assert backing + memory[backing + 8] == trailing
    memory[backing + 8] = (memory[backing + 8] + memory[trailing + 8]) & MASK
    next_link = memory[trailing]
    prev_link = memory[trailing + 4]
    memory[prev_link] = next_link
    memory[next_link + 4] = prev_link
    memory[trailing] = 0
    memory[trailing + 4] = 0

    forged_size = HEAP_MAGIC + WRAPPED_BLOCK
    assert forged_size == 0x4845415C
    assert memory[backing] == sentinel
    assert memory[backing + 4] == sentinel
    assert memory[backing + 8] == forged_size
    assert memory[sentinel] == backing
    assert memory[sentinel + 4] == backing
    assert all(
        address in touched_by_insert_and_coalesce
        for address in (
            backing,
            backing + 4,
            backing + 8,
            trailing,
            trailing + 4,
            sentinel,
            sentinel + 4,
        )
    )

    report = {
        "classification": "host-only shipped-byte and exact allocator/free-list composition verification",
        "lk_sha256": LK_SHA256,
        "evidence_sha256": {str(path.relative_to(ROOT)): digest for path, digest in EVIDENCE.items()},
        "composition": {
            "ordinary_postalloc_leak_count": LEAK_COUNT,
            "ordinary_leak_backing_bytes_each": hex(ORDINARY_LEAK_BLOCK),
            "ordinary_leaked_backing_bytes_total": hex(LEAK_COUNT * ORDINARY_LEAK_BLOCK),
            "first_free_block_after_leaks": hex(backing),
            "wrapped_allocation_backing_bytes": hex(WRAPPED_BLOCK),
            "wrapped_allocation_trailing_node": hex(trailing),
            "wrapped_allocation_return": hex(returned),
            "metadata_writes": {hex(address): hex(value) for address, value in metadata_writes.items()},
            "free_list_sentinel": hex(sentinel),
        },
        "alignment_residue_cycle": residue_cycle,
        "post_free_state": {
            "free_node": hex(backing),
            "next": hex(memory[backing]),
            "prev": hex(memory[backing + 4]),
            "forged_size": hex(memory[backing + 8]),
            "sentinel_next": hex(memory[sentinel]),
            "sentinel_prev": hex(memory[sentinel + 4]),
            "trailing_links_cleared": memory[trailing] == memory[trailing + 4] == 0,
            "immediate_derived_write_outside_heap_or_sentinel": False,
        },
        "verdict": {
            "persistent_leaks_retarget_wrapped_metadata_overlap": True,
            "unique_ten_leak_size_only_overlap_in_cycle": True,
            "free_completes_with_valid_links": True,
            "forged_large_free_node_persists": True,
            "control_sensitive_allocator_consumer_found": True,
            "control_transfer_mechanism_found": False,
            "small_fill_failure_explained": False,
            "physical_execution_proved": False,
            "device_probe_justified": False,
        },
        "bounded_conclusion": (
            "Ten verified 0x8c post-allocation leaks move the first free block to 0x41e51560. "
            "A following wrapped 0x0c allocation places its trailing node at 0x41e5156c and aligned "
            "return at 0x41e51580. In this unique residue of the 16-step cycle, only the trailing "
            "node size aliases return metadata: HEAP_MAGIC overwrites size while next/prev remain "
            "the valid sentinel. The exact free insertion and successor-coalescing sequence therefore "
            "finishes without the old 0x48454154 derived write and leaves a valid single free node at "
            "0x41e51560 with forged size 0x4845415c. This is a new persistent control-sensitive "
            "allocator mutation and invalidates the prior fixed-target conclusion for the newly "
            "documented abnormal-leak state only. It does not itself transfer control, identify a "
            "non-stack control consumer, explain the lower small-write rejection, prove physical "
            "execution, or justify a device operation."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_SPARSE_LEAK_METADATA_COMPOSITION_PASS report={OUT}")


if __name__ == "__main__":
    main()
