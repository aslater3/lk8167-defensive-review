#!/usr/bin/env python3
"""Map RCP-17 allocator headers onto exact live fastboot call frames."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OUT = ROOT / "generated" / "lidar-forged-node-live-frame-intersection.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
BASE = 0x41E00000

STACK_LO = 0x41E5F1EC
STACK_HI = 0x41E671EC
FORGED_START = 0x41E51560
FORGED_SIZE = 0x4845415C
FREE_SENTINEL = 0x41E3C7A8
ALIGN = 0x40


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def require(blob: bytes, start: int, end: int, expected: str, label: str) -> None:
    actual = cut(blob, start, end).hex()
    assert actual == expected, f"{label}: {actual} != {expected}"


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256

    # Thread setup: top=align_down(stack_base+size,8), initial context=top-0x2c.
    # The restored context enters the stock trampoline with SP=top; its 8-byte
    # frame remains live for the lifetime of the non-returning fastboot entry.
    require(blob, 0x41E19AE8, 0x41E19B10,
            "026b0021436b70b5054613442c2223f00704a4f12c06304605f018ec0248784444f80c0cee6270bd",
            "thread initial context setup")
    require(blob, 0x41E18EFC, 0x41E18F20,
            "2c304de20ec0a0e1f07fc3e8003080e51ff07ff5f07fd1e80ce0a0e12cd081e21eff2fe1",
            "context restore")
    require(blob, 0x41E19AB8, 0x41E19ADE,
            "094a08b57a4412681368581e106008b9fff774eb0549794409680b689a6bd86b904700f049fb",
            "thread trampoline")

    # Fastboot command thread frame and its indirect handler call.
    require(blob, 0x41E1CDB8, 0x41E1CDD8,
            "524e534b534854497e44544c7b442de98048784489b079447c44049305900691",
            "fastboot entry prologue")
    require(blob, 0x41E1CE7C, 0x41E1CED2,
            "0698d9f80410d9f80820c8f80030079302f0aafa079b10b1d9f80090ede72868012803d102202860fdf704fedff89080d9f808202348f84441464244784401f08dfcd9f808000199029ad9f814304044096812689847",
            "fastboot command match and handler call")

    # Sparse frame, tail allocation thunk, allocator frame, split-header stores,
    # and allocator return through the saved PC at SP+0x1c.
    require(blob, 0x41E1E100, 0x41E1E106, "2de9f04f91b0", "sparse prologue")
    require(blob, 0x41E1E1F2, 0x41E1E204,
            "e16840203f3121f03f0100f0e5ff834688b1", "sparse allocation call")
    require(blob, 0x41E1E9AC, 0x41E1E9B0, "2de9f843", "allocator prologue")
    require(blob, 0x41E1EA68, 0x41E1EA78,
            "0c4a45f8086c45f8041c45f80c2c02e0", "allocator return metadata stores")
    require(blob, 0x41E1EA90, 0x41E1EA9A,
            "0020bde8f8832846bde8", "allocator epilogues")

    top = STACK_HI & ~7
    trampoline_sp = top - 8
    fastboot_sp = trampoline_sp - 0x30  # push 0xc + sub 0x24
    sparse_sp = fastboot_sp - 0x68      # push 0x24 + sub 0x44
    allocator_sp = sparse_sp - 0x20     # push eight words
    allocator_saved_pc = allocator_sp + 0x1C

    assert top == 0x41E671E8
    assert trampoline_sp == 0x41E671E0
    assert fastboot_sp == 0x41E671B0
    assert sparse_sp == 0x41E67148
    assert allocator_sp == 0x41E67128
    assert allocator_saved_pc == 0x41E67144

    targets = list(range(STACK_LO, STACK_HI - 0x0B, ALIGN))
    assert targets[0] == 0x41E5F1EC and targets[-1] == 0x41E671AC
    writes = {address + delta: (FREE_SENTINEL if delta < 8 else FORGED_SIZE - (address - FORGED_START))
              for address in targets for delta in (0, 4, 8)}

    # The final three headers intersect live stack data. Critically, the highest
    # one starts at sparse live-SP+0x64: the sparse function's saved LR. This
    # differs from C16's dormant finite paint because the allocator returns and
    # the parser can then take a normal zero-write DONT_CARE path to its epilogue.
    active_ranges = {
        "allocator": (allocator_sp, sparse_sp),
        "sparse": (sparse_sp, fastboot_sp),
        "fastboot": (fastboot_sp, trampoline_sp),
        "trampoline": (trampoline_sp, top),
    }
    intersections = {}
    for name, (lo, hi) in active_ranges.items():
        intersections[name] = [hex(a) for a in sorted(writes) if lo <= a < hi]

    assert intersections["allocator"] == ["0x41e6712c", "0x41e67130", "0x41e67134"]
    assert intersections["sparse"] == ["0x41e6716c", "0x41e67170", "0x41e67174",
                                           "0x41e671ac"]
    assert intersections["fastboot"] == ["0x41e671b0", "0x41e671b4"]
    assert intersections["trampoline"] == []
    assert allocator_saved_pc == 0x41E67144
    assert 0x41E671AC == sparse_sp + 0x64

    # Header 0x41e671ac overwrites sparse saved LR, fastboot local SP+0, and
    # fastboot local SP+4. The allocator's own intersecting words are below its
    # saved PC and are not restored by its pop. The saved LR overwrite is direct
    # control data consumed by the sparse epilogue.
    assert writes[0x41E671AC] == FREE_SENTINEL
    assert writes[0x41E671B0] == FREE_SENTINEL
    assert writes[0x41E671B4] == 0x4843E510
    require(blob, 0x41E1E3B6, 0x41E1E3C2,
            "584611b0bde8f04f00f024bf", "sparse saved-LR restore and free tail")
    require(blob, 0x41E1E22E, 0x41E1E244,
            "0e98294600f0d1fa76682e44079d0135079535463e46", "zero-write DONT_CARE path")
    require(blob, 0x41E1EAA8, 0x41E1EAE4,
            "38b50546c0b10d4b7b441b681a681c460132012a1a6001d1faf780eb15e90300fff76efffff726ff2068411e216019b9bde8384003f0bcba38bd00bf",
            "free return through caller LR")
    require(blob, 0x41E22058, 0x41E22060, "7847c04654dcffea", "free unlock veneer")

    report = {
        "evidence_class": "SHIPPED_LK_HASH_PLUS_EXACT_STACK_ARITHMETIC",
        "lk_sha256": LK_SHA256,
        "thread_stack": [hex(STACK_LO), hex(STACK_HI)],
        "exact_live_frames_at_allocator_split": {
            "restored_thread_top": hex(top),
            "trampoline": [hex(trampoline_sp), hex(top)],
            "fastboot": [hex(fastboot_sp), hex(trampoline_sp)],
            "sparse": [hex(sparse_sp), hex(fastboot_sp)],
            "allocator": [hex(allocator_sp), hex(sparse_sp)],
            "allocator_saved_pc": hex(allocator_saved_pc),
        },
        "reachable_header_intersections": intersections,
        "sparse_live_control_overwrite": {
            "header_0x41e671ac": {
                "words": [hex(writes[0x41E671AC]), hex(writes[0x41E671B0]), hex(writes[0x41E671B4])],
                "slots": ["sparse_saved_lr", "fastboot_local_sp_plus_0x00", "fastboot_local_sp_plus_0x04"],
                "sparse_saved_lr_value": hex(FREE_SENTINEL),
                "sparse_epilogue_restores_lr": "0x41e1e3ba",
                "common_free_tail": "0x41e1e3be -> 0x41e1f20a -> 0x41e1eaa8",
                "free_returns_through_corrupted_lr": True,
                "resulting_pc": hex(FREE_SENTINEL),
                "resulting_isa": "ARM (bit0 clear)",
                "resulting_target_is_allocator_sentinel_data": True,
                "direct_stage2_target": False,
            }
        },
        "verdict": {
            "allocator_saved_pc_hit": False,
            "sparse_frame_hit": True,
            "fastboot_frame_hit": True,
            "sparse_saved_lr_hit": True,
            "proved_consumed_control_slot": True,
            "control_transfer_mechanism_found": True,
            "control_transfer_target": hex(FREE_SENTINEL),
            "attacker_selected_control_target": False,
            "stage2_entry_controlled": False,
            "control_transfer_to_stage2_proved": False,
            "physical_execution_proved": False,
            "device_probe_justified": False,
            "bounded_conclusion": "The highest reachable split header starts exactly at sparse live-SP+0x64 and overwrites saved LR with the free-list sentinel 0x41e3c7a8. A valid zero-block DONT_CARE chunk reaches the common epilogue; free returns through that restored LR, transferring PC to the sentinel in ARM state. This is an exact control-transfer mechanism independent of C16 finite stack paint, but its target is fixed allocator data rather than stage-2, so executable payload transfer and physical execution remain unproved.",
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_FORGED_NODE_LIVE_FRAME_INTERSECTION_PASS")
    print(json.dumps(report["verdict"], sort_keys=True))


if __name__ == "__main__":
    main()
