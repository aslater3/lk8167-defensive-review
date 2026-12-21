#!/usr/bin/env python3
"""Correct the live call-frame map and allocator write sites.

Host-only shipped-byte verification. The actual chain is fastboot thread ->
outer dispatcher 0x41e1e568 -> sparse processor 0x41e1e100 -> allocator
0x41e1e9ac. RCP-18 omitted the outer dispatcher frame. Split initialization and
aligned-return metadata are separate write groups and are modeled independently.
No selected executable target, physical execution, or device operation is claimed.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OUT = ROOT / "generated/lidar-corrected-live-frame-map.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
BASE = 0x41E00000
STACK_LO = 0x41E5F1EC
STACK_HI = 0x41E671EC
FORGED_START = 0x41E51560
FORGED_SIZE = 0x4845415C
FREE_SENTINEL = 0x41E3C7A8
HEAP_MAGIC = 0x48454150
ALIGN = 0x40


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE:end - BASE]


def require(blob: bytes, start: int, end: int, expected: str, label: str) -> None:
    actual = cut(blob, start, end).hex()
    assert actual == expected, f"{label}: {actual} != {expected}"


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256

    require(blob, 0x41E19AE8, 0x41E19B10,
            "026b0021436b70b5054613442c2223f00704a4f12c06304605f018ec0248784444f80c0cee6270bd",
            "thread initial context setup")
    require(blob, 0x41E18EFC, 0x41E18F20,
            "2c304de20ec0a0e1f07fc3e8003080e51ff07ff5f07fd1e80ce0a0e12cd081e21eff2fe1",
            "context restore")
    require(blob, 0x41E19AB8, 0x41E19ADE,
            "094a08b57a4412681368581e106008b9fff774eb0549794409680b689a6bd86b904700f049fb",
            "thread trampoline")
    require(blob, 0x41E1CDC6, 0x41E1CDCE, "2de98048784489b0", "fastboot frame allocation")
    require(blob, 0x41E1E568, 0x41E1E570, "2de9f04f85b00446", "outer dispatcher frame allocation")
    require(blob, 0x41E1E660, 0x41E1E664, "fff74efd", "outer-to-sparse call")
    require(blob, 0x41E1E670, 0x41E1E676, "05b0bde8f08f", "outer saved-PC restore")
    require(blob, 0x41E1E100, 0x41E1E108, "2de9f04f91b00646", "sparse frame allocation")
    require(blob, 0x41E1E3B6, 0x41E1E3C2,
            "584611b0bde8f04f00f024bf", "sparse saved-LR restore and free tail")
    require(blob, 0x41E1E9AC, 0x41E1E9B0, "2de9f843", "allocator frame allocation")
    require(blob, 0x41E1EA90, 0x41E1EA9A,
            "0020bde8f8832846bde8", "allocator saved-PC restore")

    # Exact split path: new_header = old_node + extent; helper stores remaining
    # size at new_header+8. Sole-node link initialization writes next/prev at the
    # new header. Return metadata is based on aligned returned pointer, not header.
    require(blob, 0x41E1E9EC, 0x41E1E9F4, "ee680835ae4243d0", "first-fit node and size load")
    require(blob, 0x41E1EA1E, 0x41E1EA26,
            "3019091bfff7c1ff", "split header address and split-size helper call")
    require(blob, 0x41E1E9A8, 0x41E1E9AC, "81607047", "split size store")
    require(blob, 0x41E1EA42, 0x41E1EA56,
            "a84658f8082980e82400d8f808506860c8f80800",
            "sole-node split link stores")
    require(blob, 0x41E1EA56, 0x41E1EA5C, "b16806f10c05", "aligned return pointer setup")
    require(blob, 0x41E1EA68, 0x41E1EA78,
            "0c4a45f8086c45f8041c45f80c2c02e0",
            "aligned return metadata stores")

    top = STACK_HI & ~7
    trampoline_sp = top - 8
    fastboot_sp = trampoline_sp - 0x30
    outer_sp = fastboot_sp - 0x38
    sparse_sp = outer_sp - 0x68
    allocator_sp = sparse_sp - 0x20
    slots = {
        "fastboot_saved_lr": fastboot_sp + 0x2C,
        "outer_saved_pc": outer_sp + 0x34,
        "sparse_saved_lr": sparse_sp + 0x64,
        "allocator_saved_pc": allocator_sp + 0x1C,
    }
    assert (top, trampoline_sp, fastboot_sp, outer_sp, sparse_sp, allocator_sp) == (
        0x41E671E8, 0x41E671E0, 0x41E671B0, 0x41E67178, 0x41E67110, 0x41E670F0,
    )
    assert slots == {
        "fastboot_saved_lr": 0x41E671DC,
        "outer_saved_pc": 0x41E671AC,
        "sparse_saved_lr": 0x41E67174,
        "allocator_saved_pc": 0x41E6710C,
    }

    # Enumerate actual aligned requests, not an assumed header lattice. For each
    # request q: extent=round4(q+0xc)+0x40; new_header=S+extent; returned pointer
    # R=align_up(S+0xc,0x40). This preserves the distinct write addresses.
    intersections: dict[str, list[dict[str, object]]] = {name: [] for name in slots}
    direct_code_values: list[dict[str, object]] = []
    write_groups: list[dict[str, object]] = []
    for request in range(0, 0x20000, 0x40):  # only aligned requests are reachable via sparse memalign
        extent = ((request + 0xC + 3) & ~3) + ALIGN
        header = FORGED_START + extent
        returned = align_up(FORGED_START + 0xC, ALIGN)
        remaining = FORGED_SIZE - extent
        if remaining <= 0xC:
            continue
        writes = [
            (header, "split_next", FREE_SENTINEL),
            (header + 4, "split_prev", FREE_SENTINEL),
            (header + 8, "split_size", remaining),
            (returned - 0xC, "return_magic", HEAP_MAGIC),
            (returned - 0x8, "return_backing", FORGED_START),
            (returned - 0x4, "return_size", extent),
        ]
        write_groups.append({
            "request": request,
            "extent": extent,
            "header": header,
            "returned": returned,
            "remaining": remaining,
            "writes": writes,
        })
        for address, kind, value in writes:
            for slot_name, slot in slots.items():
                if address == slot:
                    intersections[slot_name].append({
                        "request": request,
                        "header": header,
                        "returned": returned,
                        "word": kind,
                        "address": address,
                        "value": value,
                    })
            if value & 1 and (0x44FFF000 <= (value & ~1) < 0x45000000 or
                              0x41E00000 <= (value & ~1) < 0x41E4706C):
                direct_code_values.append({
                    "request": request, "word": kind, "address": address, "value": value,
                })

    # Report actual findings without forcing outcomes. With corrected saved-slot
    # offsets and only 0x40-aligned requests, two control-slot intersections exist.
    fastboot_hits = intersections["fastboot_saved_lr"]
    outer_hits = intersections["outer_saved_pc"]
    allocator_hits = intersections["allocator_saved_pc"]
    sparse_hits = intersections["sparse_saved_lr"]
    assert fastboot_hits == [], fastboot_hits
    assert allocator_hits == [], allocator_hits
    assert len(outer_hits) == 1, outer_hits
    outer_hit = outer_hits[0]
    assert outer_hit["request"] == 0x15C00
    assert outer_hit["header"] == 0x41E671AC
    assert outer_hit["word"] == "split_next"
    assert outer_hit["address"] == 0x41E671AC
    assert outer_hit["value"] == FREE_SENTINEL
    assert len(sparse_hits) == 1, sparse_hits
    hit = sparse_hits[0]
    assert hit["request"] == 0x15BC0
    assert hit["header"] == 0x41E6716C
    assert hit["word"] == "split_size"
    assert hit["address"] == 0x41E67174
    assert hit["value"] == 0x4843E550
    assert hit["value"] & 1 == 0
    assert direct_code_values == []

    report = {
        "classification": "HOST-ONLY shipped-byte corrected call-frame and independent allocator write-site verification",
        "lk_sha256": LK_SHA256,
        "call_chain": [
            "fastboot thread 0x41e1cdb8",
            "outer dispatcher 0x41e1e568",
            "sparse processor 0x41e1e100 at call 0x41e1e660",
            "allocator 0x41e1e9ac",
        ],
        "frame_allocation": {
            "trampoline_sp": hex(trampoline_sp),
            "fastboot_sp": hex(fastboot_sp),
            "outer_sp": hex(outer_sp),
            "sparse_sp": hex(sparse_sp),
            "allocator_sp": hex(allocator_sp),
            "fastboot_total": "0x30",
            "outer_total": "0x38",
            "sparse_total": "0x68",
            "allocator_total": "0x20",
        },
        "control_slots": {name: hex(value) for name, value in slots.items()},
        "write_model": {
            "split": "header=S+extent; next/prev at header/+4; remaining size at header+8",
            "return_metadata": "R=align_up(S+0xc,0x40); magic at R-0xc, backing at R-8, extent at R-4",
            "groups_are_independent": True,
            "request_range_enumerated": [0, "0x1ffc0"],
            "request_step": "0x40",
        },
        "header_intersections": {
            name: [
                {key: hex(value) if isinstance(value, int) else value for key, value in row.items()}
                for row in rows
            ]
            for name, rows in intersections.items()
        },
        "direct_code_valued_write_candidates": direct_code_values,
        "rcp18_correction": {
            "former_sparse_saved_lr": "0x41e671ac",
            "corrected_sparse_saved_lr": hex(slots["sparse_saved_lr"]),
            "former_address_actual_role": "outer_saved_pc",
            "outer_frame_omitted_bytes": "0x38",
            "former_frame_attribution_correct": False,
            "former_address_is_still_a_control_slot": True,
        },
        "verdict": {
            "outer_dispatcher_frame_required": True,
            "former_rcp18_saved_lr_frame_attribution_correct": False,
            "former_rcp18_address_actual_role": "outer_saved_pc",
            "fastboot_saved_lr_intersected": False,
            "outer_saved_pc_intersections": len(outer_hits),
            "outer_saved_pc_intersected": len(outer_hits) == 1,
            "corrected_sparse_saved_lr_intersections": len(sparse_hits),
            "allocator_saved_pc_intersected": False,
            "direct_code_valued_write_candidate_found": False,
            "attacker_selected_control_target": False,
            "control_transfer_to_stage2_proved": False,
            "physical_execution_proved": False,
            "device_probe_justified": False,
            "bounded_conclusion": (
                "The real call chain includes outer dispatcher 0x41e1e568, omitted by RCP-18. "
                "Correcting saved-slot offsets for local stack allocation gives fastboot_saved_lr "
                "0x41e671dc, outer_saved_pc 0x41e671ac, sparse_saved_lr 0x41e67174, and "
                "allocator_saved_pc 0x41e6710c. Across the 0x40-aligned requests reachable through "
                "sparse memalign, exactly two audited control-slot intersections exist: request "
                "0x15c00 writes split_next sentinel 0x41e3c7a8 to outer_saved_pc, and request "
                "0x15bc0 writes derived split_size 0x4843e550 to sparse_saved_lr. RCP-18's "
                "0x41e671ac attribution to sparse saved LR is therefore superseded; that address "
                "is the outer dispatcher saved PC. The sparse-size value is even and above the "
                "known DRAM edge. The outer sentinel write still requires consumption-path and "
                "CPSR-flag validation at the outer pop {..., pc}; no attacker-selected target, "
                "physical execution, or device operation is established."
            ),
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"LIDAR_CORRECTED_LIVE_FRAME_MAP_PASS report={OUT}")
    print(json.dumps(report["verdict"], sort_keys=True))


if __name__ == "__main__":
    main()