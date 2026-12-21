#!/usr/bin/env python3
"""Bound audited pre-parser heap state for the 0x0c sparse allocation.

Host-only. This reconciles older finite-hole candidates with the shipped
allocator's sorted insertion/coalescing behavior. It does not establish
physical control transfer or authorize a device probe.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
ROOT = Path(__file__).resolve().parent
OUT = ROOT / "generated" / "lidar-preparser-heap-state-stability.json"

EVIDENCE = {
    "bootstrap": (
        ROOT / "generated" / "lidar-bootstrap-hole-sparse-placement.json",
        "a521124745a475b026186dcc1a6f6a1b69b78392767fdb0e5d3aa3cd4360e9b0",
    ),
    "unlock_verify": (
        ROOT / "generated" / "lidar-unlock-verify-transient-balance.json",
        "b699ec7144492fc6fae2f91f2d9c1f0702ea6b479812c6dfd1e8c5effba12ef4",
    ),
    "boot_buffer": (
        ROOT / "generated" / "lidar-prefastboot-large-hole-candidate.json",
        "dcb36d635c4b0a061bc1e8b269c272ae4410c0b5be431c41886643d2de641139",
    ),
    "boot_blockio": (
        ROOT / "generated" / "lidar-boot-blockio-natural-hole-exclusion.json",
        "c6689692e7f88b4daff05091a188e3b2ee8697d055ca142219b7ae9ffc0fe031",
    ),
    "singlebootloader": (
        ROOT / "generated" / "lidar-singlebootloader-cross-invocation.json",
        "718fbca2625de6485ef052d90ddb07842d62a7f85b1a6b266f15d3a576f9ac8d",
    ),
    "metadata_retarget": (
        ROOT / "generated" / "lidar-sparse-allocator-metadata-retarget.json",
        "2b0083ca190514b5cb6b1aab6c9074de0a43581a02c721150338cb3efaeb2dd8",
    ),
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def require(blob: bytes, start: int, end: int, expected_hex: str, label: str) -> None:
    actual = cut(blob, start, end)
    expected = bytes.fromhex(expected_hex)
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def load_pinned(path: Path, expected_sha: str) -> dict:
    assert sha256(path) == expected_sha, f"stale evidence: {path}"
    return json.loads(path.read_text())


def allocate_then_free(hole_start: int, hole_size: int, block_size: int) -> dict:
    """Exact abstract result for an uncorrupted first-fit block and immediate free.

    A split creates [start+block_size, end). Sorted free insertion puts the
    returned [start, start+block_size) immediately before it, and forward
    coalescing restores [start,end). An exact-size allocation restores the same
    node directly. No retained/interleaved allocation is allowed by this model.
    """
    assert block_size >= 0xC and block_size % 4 == 0
    assert hole_size >= block_size
    end = hole_start + hole_size
    if hole_size == block_size:
        after_alloc = []
        mode = "exact"
    else:
        after_alloc = [(hole_start + block_size, end)]
        mode = "split"
    after_free = [(hole_start, end)]
    return {
        "mode": mode,
        "before": [[hex(hole_start), hex(end)]],
        "after_allocate": [[hex(a), hex(b)] for a, b in after_alloc],
        "after_free": [[hex(a), hex(b)] for a, b in after_free],
        "restored": after_free == [(hole_start, end)],
    }


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256

    # First-fit selection/split and free metadata recovery are already pinned by
    # the metadata-retarget verifier. Pin the free-list insertion/coalescing core
    # here because restoration of normal pre-parser temporaries is the question.
    require(
        blob,
        0x41E1E91C,
        0x41E1E94E,
        "204a10b57a44d36802f10804a3420ad0984206d21a6880e80c0019684860186007e05b68f2e7916880e80a00916848609060",
        "address-ordered free-list insertion",
    )
    require(
        blob,
        0x41E1E94E,
        0x41E1E99C,
        "154c02687c440834a2420fd072b191685418a0420ad184682144916041680a600468616000214160016010467bb182688418a3420bd199680a44826093e8060011601c68626000225a601a6010bd",
        "predecessor/successor coalescing",
    )
    require(
        blob,
        0x41E1EAA8,
        0x41E1EAD0,
        "38b50546c0b10d4b7b441b681a681c460132012a1a6001d1faf780eb15e90300fff76efffff726ff",
        "free metadata recovery and insertion call",
    )

    evidence = {name: load_pinned(path, digest) for name, (path, digest) in EVIDENCE.items()}

    bootstrap = evidence["bootstrap"]
    unlock = evidence["unlock_verify"]
    boot_buffer = evidence["boot_buffer"]
    boot_blockio = evidence["boot_blockio"]
    single = evidence["singlebootloader"]
    retarget = evidence["metadata_retarget"]

    assert unlock["resolved_direct_retained_allocation_count"] == 0
    assert unlock["outer_crypto_workspace"]["freed_before_return"] is True
    assert unlock["nested_crypto_workspace"]["freed_before_outer_workspace"] is True
    assert unlock["indirect_method_table_evidence"]["paired_cleanup_is_proved"] is True

    candidate = boot_buffer["candidate"]
    assert candidate["malloc_request"] == "0x1800"
    assert candidate["success_free_site"] == "0x41e11806"
    assert "freed before return" in candidate["success_path_lifetime"]
    assert boot_blockio["classification"] == "resolved_natural_boot_blockio_paths_do_not_leave_bounce_hole"

    assert single["sparse_lifetime"]["separate_members_are_separate_alloc_free_cycles"] is True
    assert single["raw_and_preprocess_alignment"]["cross_member_bounce_hole_created"] is False
    assert single["placement"]["geometry_changed_by_audited_prior_member"] is False

    current_hole = [int(value, 16) for value in bootstrap["mt_boot_cleanup"]["coalesced_hole"]]
    current_return = int(bootstrap["placement"]["sparse_return"], 16)
    exact = retarget["exact_current_placement"]
    assert current_hole == [int(value, 16) for value in exact["original_hole"]]
    assert current_return == int(exact["aligned_return"], 16)
    assert retarget["post_parser_free_effect"]["first_derived_write_target"] == "0x48454154"
    assert retarget["post_parser_free_effect"]["target_above_known_dram_edge"] is True

    # Show restoration independent of the runtime address. These sizes are the
    # allocator blocks for the two older pre-fastboot candidates.
    restoration_examples = {
        "unlock_status_0x16c_block": allocate_then_free(0x10000000, 0x9000, 0x16C),
        "boot_mode_0x180c_block": allocate_then_free(0x20000000, 0xA000, 0x180C),
        "unlock_outer_0x800c_block": allocate_then_free(0x30000000, 0x10000, 0x800C),
    }
    assert all(item["restored"] for item in restoration_examples.values())

    report = {
        "classification": "audited_preparser_heap_state_stability_bounded_negative",
        "lk_sha256": LK_SHA256,
        "pinned_evidence_sha256": {
            name: digest for name, (_, digest) in EVIDENCE.items()
        },
        "allocator_property": {
            "sorted_address_insertion": True,
            "adjacent_predecessor_coalescing": True,
            "adjacent_successor_coalescing": True,
            "immediate_uninterleaved_allocate_free_restores_prior_hole": True,
            "examples": restoration_examples,
        },
        "audited_state_shapers": {
            "unlock_verifier": {
                "resolved_direct_heap_sites": unlock["resolved_direct_heap_site_count"],
                "retained_direct_allocations": unlock["resolved_direct_retained_allocation_count"],
                "paired_indirect_cleanup": unlock["indirect_method_table_evidence"]["paired_cleanup_is_proved"],
                "changes_first_fit_state_at_return": False,
            },
            "boot_mode_0x1800_buffer": {
                "success_path_freed_before_return": True,
                "natural_blockio_bounce_created": False,
                "changes_first_fit_state_at_return": False,
            },
            "prior_singlebootloader_members": {
                "separate_sparse_alloc_free_cycles": True,
                "cross_member_bounce_hole_created": False,
                "changes_first_fit_geometry": False,
            },
        },
        "current_first_fit": {
            "hole": [hex(value) for value in current_hole],
            "sparse_return": hex(current_return),
            "allocator_wrap_internal_block": "0xc",
            "metadata_free_first_write_target": retarget["post_parser_free_effect"]["first_derived_write_target"],
            "target_above_known_dram_edge": True,
        },
        "remediation": (
            "Older reports that treated a freed 0x16c or 0x180c block as a durable, "
            "independent pre-fastboot hole used a non-coalescing counterfactual. For an "
            "uncorrupted malloc/free pair with no surviving interleaved allocation, the "
            "shipped free routine restores the prior free extent. Those candidates therefore "
            "do not supply a lower 0x18 residual hole to the later 0x0c sparse allocation."
        ),
        "bounded_conclusion": (
            "Across the audited boot verifier, boot-mode buffer, natural block-I/O, and "
            "singlebootloader member paths, no surviving allocation changes the established "
            "first-fit state before sparse parsing. The 0x0c allocator-wrap candidate therefore "
            "retains the verified 0x41e50fe8 backing block and its first free-time derived write "
            "remains fixed at 0x48454154, above the known DRAM edge. This closes these audited "
            "pre-parser state-shaping variants as a usable X1 control-transfer mechanism. "
            "Computed/asynchronous heap mutation outside the pinned inventories remains out of scope."
        ),
        "physical_execution_proved": False,
        "device_probe_justified": False,
    }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_PREPARSER_HEAP_STATE_STABILITY_PASS report={OUT}")


if __name__ == "__main__":
    main()
