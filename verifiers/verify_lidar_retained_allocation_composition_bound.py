#!/usr/bin/env python3
"""Bound retained-allocation compositions of the RCP-16 forged heap node.

Host-only exact allocator/list model. This checks whether repeatable storage
reinitialization or additional persistent sparse leaks can replace the saved-LR
split-header link or produce a new execution landing. It performs no device I/O.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OUT = ROOT / "generated" / "lidar-retained-allocation-composition-bound.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
BASE = 0x41E00000
SENTINEL = 0x41E3C7A8
ORIGINAL_NODE = 0x41E51560
FORGED_SIZE = 0x4845415C
SAVED_LR_HEADER = 0x41E671AC
HEAP_MAGIC = 0x48454150


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE:end - BASE]


def require(blob: bytes, start: int, end: int, expected: str, label: str) -> None:
    actual = cut(blob, start, end).hex()
    assert actual == expected, f"{label}: {actual} != {expected}"


def extent(request: int, alignment: int = 0) -> int:
    # Exact non-wrapping allocator arithmetic at 0x41e1e9b8..0x41e1e9d0.
    value = max(request + 0x0C, 0x0C)
    value = (value + 3) & ~3
    if alignment:
        value += max(alignment, 0x10)
    return value


def malloc_extent(request: int) -> int:
    # Public malloc sets r1=0 before entering the allocation core.
    return extent(request, 0)


def sparse_extent(aligned_request: int) -> int:
    # Sparse passes memalign alignment 0x40.
    return extent(aligned_request, 0x40)


def retained_transition(node: int, size: int, allocation: int) -> tuple[int, int, dict]:
    """Apply one prefix allocation/retained leak to a sole free node.

    The split removes the old node and inserts its adjacent suffix. Because the
    old node's prev is the sentinel, the allocator's r8==0 branch links the
    suffix directly to the sentinel. No second free node is created.
    """
    assert node + allocation < SAVED_LR_HEADER
    assert size > allocation + 0x0C
    suffix = node + allocation
    before = {
        "node": node,
        "size": size,
        "node_next": SENTINEL,
        "node_prev": SENTINEL,
    }
    after = {
        "node": suffix,
        "size": size - allocation,
        "node_next": SENTINEL,
        "node_prev": SENTINEL,
        "sentinel_next": suffix,
        "sentinel_prev": suffix,
        "retained_prefix": node,
        "retained_extent": allocation,
    }
    return suffix, size - allocation, {"before": before, "after": after}


def final_split_and_free(node: int, size: int, aligned_request: int) -> dict:
    allocation = sparse_extent(aligned_request)
    header = node + allocation
    assert header == SAVED_LR_HEADER
    assert size > allocation + 0x0C
    # prev==sentinel selects the allocator's r8==0 split-link branch. Both
    # words at the header (including saved LR) therefore receive SENTINEL.
    pre_free = {
        SENTINEL: header,
        SENTINEL + 4: header,
        header: SENTINEL,
        header + 4: SENTINEL,
        header + 8: size - allocation,
    }
    post = dict(pre_free)
    post[node] = SENTINEL
    post[node + 4] = header
    post[node + 8] = allocation
    post[SENTINEL + 4] = node
    post[header] = node
    # free(backing) successor-coalesces with the adjacent final header.
    post[node + 8] += post[header + 8]
    successor_next = post[header]
    successor_prev = post[header + 4]
    post[successor_prev] = successor_next
    post[successor_next + 4] = successor_prev
    post[header] = 0
    post[header + 4] = 0
    assert post[SENTINEL] == node
    assert post[SENTINEL + 4] == node
    assert post[node] == SENTINEL
    assert post[node + 4] == SENTINEL
    assert post[node + 8] == size
    return {
        "split_header": header,
        "allocation_extent": allocation,
        "saved_lr_value": pre_free[header],
        "control_transfer_pc": SENTINEL,
        "sentinel_next_at_transfer": post[SENTINEL],
        "sentinel_prev_at_transfer": post[SENTINEL + 4],
        "coalesced_node": node,
        "coalesced_size": post[node + 8],
        "dynamic_word_arm_condition": post[SENTINEL] >> 28,
        "dynamic_word_condition_name": "MI",
        "dynamic_word_executes_with_N0": False,
    }


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256

    # Pin every shipped-byte rule used by the model: malloc/memalign arguments,
    # sole-node split link selection, split stores, insertion and coalescing.
    require(blob, 0x41E1F1C4, 0x41E1F1D4,
            "0021fff7f1bb034608461946fff7ecbb", "malloc and memalign thunks")
    require(blob, 0x41E1E1F2, 0x41E1E204,
            "e16840203f3121f03f0100f0e5ff834688b1", "sparse memalign request")
    require(blob, 0x41E1E9B8, 0x41E1E9D2,
            "0c300b288cbf04460c24033424f0030419b10f2998bf10273c44",
            "allocator extent arithmetic")
    require(blob, 0x41E1E9EC, 0x41E1EA76,
            "ee680835ae4243d0b168a1423ed373683068ab4214bf98464ff00008186004f10c003268814253604ff00003736033601bd93019091bfff7c1ffb460b8f1000f09d0d8f8003080e80801d8f800406060c8f8000009e0a84658f8082980e82400d8f808506860c8f80800b16806f10c0527b107f1ff3c7f4265443d400c4a45f8086c45f8041c45f80c2c",
            "first-fit split, sole-node link branch, and return metadata")
    require(blob, 0x41E1E91C, 0x41E1E99C,
            "204a10b57a44d36802f10804a3420ad0984206d21a6880e80c0019684860186007e05b68f2e7916880e80a00916848609060154c02687c440834a2420fd072b191685418a0420ad184682144916041680a600468616000214160016010467bb182688418a3420bd199680a44826093e8060011601c68626000225a601a6010bd",
            "ordered free insertion and coalescing")
    require(blob, 0x41E1EAA8, 0x41E1EAE4,
            "38b50546c0b10d4b7b441b681a681c460132012a1a6001d1faf780eb15e90300fff76efffff726ff2068411e216019b9bde8384003f0bcba38bd00bf",
            "free wrapper and corrupted-LR return")
    require(blob, 0x41E1E3B6, 0x41E1E3C2,
            "584611b0bde8f04f00f024bf", "sparse saved-LR restore and free tail")
    filesystem_init_sha256 = hashlib.sha256(cut(blob, 0x41E183D8, 0x41E184F6)).hexdigest()
    assert filesystem_init_sha256 == "858deca9f09c485a563c76abc90ecb2f6bf83e3d4f5b0eaed42ce5d49c8ce3b7"

    assert malloc_extent(0x50) == 0x5C
    assert malloc_extent(0x200) == 0x20C
    assert malloc_extent(0x4000) == 0x400C
    assert sparse_extent(0x40) == 0x8C

    # Concrete composition found during review: one retained 0x50 malloc and
    # three ordinary 0x8c leaks move the node by exactly 0x200. It is not a
    # claim that this exact sequence is reachable through one particular GPT;
    # it demonstrates the general retained-composition invariant.
    node, size = ORIGINAL_NODE, FORGED_SIZE
    transitions = []
    for label, allocation in [
        ("retained_malloc_0x50", malloc_extent(0x50)),
        ("persistent_sparse_leak_1", sparse_extent(0x40)),
        ("persistent_sparse_leak_2", sparse_extent(0x40)),
        ("persistent_sparse_leak_3", sparse_extent(0x40)),
    ]:
        node, size, transition = retained_transition(node, size, allocation)
        transition["operation"] = label
        transitions.append(transition)
    assert node == ORIGINAL_NODE + 0x200 == 0x41E51760
    final_request = SAVED_LR_HEADER - node - 0x4C
    assert final_request == 0x15A00 and final_request % 0x40 == 0
    final = final_split_and_free(node, size, final_request)
    assert final["saved_lr_value"] == SENTINEL
    assert final["control_transfer_pc"] == SENTINEL
    assert final["sentinel_next_at_transfer"] == node
    assert final["dynamic_word_arm_condition"] == 4

    # Exhaust a bounded family of realistic retained-allocation counts. For
    # every composition that can still place the final header on saved LR, the
    # same sole-node transition and final free rules apply. Counts are model
    # inputs, not observed device command counts.
    compositions = []
    for work_buffers in range(5):
        for header_buffers in range(10):
            for name_objects in range(80):
                for leaks in range(40):
                    retained = (
                        work_buffers * malloc_extent(0x4000)
                        + header_buffers * malloc_extent(0x200)
                        + name_objects * malloc_extent(0x50)
                        + leaks * sparse_extent(0x40)
                    )
                    candidate = ORIGINAL_NODE + retained
                    request = SAVED_LR_HEADER - candidate - 0x4C
                    if request < 0 or request % 0x40:
                        continue
                    result = final_split_and_free(candidate, FORGED_SIZE - retained, request)
                    assert result["saved_lr_value"] == SENTINEL
                    assert result["control_transfer_pc"] == SENTINEL
                    assert result["dynamic_word_arm_condition"] == 4
                    compositions.append({
                        "work_buffers_0x4000": work_buffers,
                        "header_buffers_0x200": header_buffers,
                        "name_objects_0x50": name_objects,
                        "ordinary_leaks_0x8c": leaks,
                        "retained_bytes": retained,
                        "node": candidate,
                        "final_sparse_aligned_request": request,
                        "saved_lr_value": result["saved_lr_value"],
                        "control_transfer_pc": result["control_transfer_pc"],
                        "dynamic_word": result["sentinel_next_at_transfer"],
                    })
    assert len(compositions) == 10000

    report = {
        "classification": "host-only shipped-byte plus exact sole-free-node composition bound",
        "lk_sha256": LK_SHA256,
        "input_state": {
            "original_forged_node": ORIGINAL_NODE,
            "forged_size": FORGED_SIZE,
            "sentinel": SENTINEL,
            "saved_lr_header": SAVED_LR_HEADER,
        },
        "allocator_extents": {
            "malloc_0x50": malloc_extent(0x50),
            "malloc_0x200": malloc_extent(0x200),
            "malloc_0x4000": malloc_extent(0x4000),
            "ordinary_sparse_leak": sparse_extent(0x40),
        },
        "concrete_composition": {
            "operations": [row["operation"] for row in transitions],
            "retained_bytes": node - ORIGINAL_NODE,
            "final_node": node,
            "final_sparse_blk_sz": final_request,
            "transitions": transitions,
            "final_split_and_free": {k: hex(v) if isinstance(v, int) else v for k, v in final.items()},
        },
        "bounded_composition_sweep": {
            "count": len(compositions),
            "count_is_model_enumeration_not_device_observation": True,
            "all_saved_lr_values_equal_sentinel": True,
            "all_control_transfer_pcs_equal_sentinel": True,
            "all_dynamic_words_have_ARM_MI_condition": True,
            "examples": compositions[:8],
        },
        "verdict": {
            "retained_allocations_can_move_forged_node": True,
            "retained_allocations_create_second_free_node": False,
            "saved_lr_link_can_be_replaced_by_retained_composition": False,
            "new_execution_landing_found": False,
            "attacker_selected_control_target": False,
            "control_transfer_to_stage2_proved": False,
            "physical_execution_proved": False,
            "device_probe_justified": False,
            "bounded_conclusion": (
                "Retained prefix allocations and persistent sparse leaks move the sole forged "
                "free node and change the final split size, but every split suffix remains linked "
                "directly to the sentinel. The saved-LR header therefore still receives "
                "0x41e3c7a8; final free still transfers PC there. The dynamic sentinel words "
                "remain 0x41e..... addresses whose ARM condition is MI, skipped under the "
                "established N=0 flags. No new execution landing follows from this composition."
            ),
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_RETAINED_ALLOCATION_COMPOSITION_BOUND_PASS report={OUT}")
    print(json.dumps(report["verdict"], sort_keys=True))


if __name__ == "__main__":
    main()
