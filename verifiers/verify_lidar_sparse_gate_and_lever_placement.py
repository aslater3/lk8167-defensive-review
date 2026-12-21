#!/usr/bin/env python3
"""Byte-pin the sparse write gate and finite-lever allocator geometry."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
GPT = ROOT / "generated/stage1-expdb-as-unlock-gpt-34sectors.bin"
PLACEMENT = ROOT / "generated/lidar-bootstrap-hole-sparse-placement.json"
REPORT = ROOT / "generated/lidar-sparse-gate-and-lever-placement.json"
BASE = 0x41E00000
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
GPT_SHA256 = "3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503"


def require(blob: bytes, address: int, expected: bytes, label: str) -> None:
    actual = blob[address - BASE : address - BASE + len(expected)]
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def align64(value: int) -> int:
    return (value + 0x3F) & ~0x3F


def memalign_block_for_blk_sz(blk_sz: int) -> int:
    request = align64(blk_sz) & 0xFFFFFFFF
    ordinary = max((request + 0xF) & 0xFFFFFFFF & ~3, 0xC)
    return (ordinary + 0x40) & 0xFFFFFFFF


def aligned_return(block_start: int) -> int:
    return align64(block_start + 0xC)


def gpt_entry(blob: bytes, wanted: str) -> dict[str, int | str]:
    assert len(blob) == 34 * 512 and blob[512:520] == b"EFI PART"
    entries_lba = struct.unpack_from("<Q", blob, 512 + 72)[0]
    count, size = struct.unpack_from("<II", blob, 512 + 80)
    entries = entries_lba * 512
    for index in range(count):
        entry = blob[entries + index * size : entries + (index + 1) * size]
        name = entry[56:128].decode("utf-16le").split("\0", 1)[0]
        if name == wanted:
            first, last = struct.unpack_from("<QQ", entry, 32)
            return {
                "index": index,
                "name": name,
                "first_lba": first,
                "last_lba": last,
                "blocks": last - first + 1,
                "bytes": (last - first + 1) * 512,
            }
    raise AssertionError(f"missing GPT entry {wanted}")


def main() -> None:
    lk = LK.read_bytes()
    gpt = GPT.read_bytes()
    placement = json.loads(PLACEMENT.read_text())
    assert hashlib.sha256(lk).hexdigest() == LK_SHA256
    assert hashlib.sha256(gpt).hexdigest() == GPT_SHA256

    # The callback result is sign-extended, required nonnegative, then required
    # to equal blk_sz exactly before the success branch.
    require(
        lk,
        0x41E1E34E,
        bytes.fromhex("f5f755fce2684ff00008414508bf904202d0"),
        "sparse write callback and exact-length gate",
    )
    require(
        lk,
        0x41E13BFC,
        bytes.fromhex("f7b504460a9d16461f4605f03df90095324601943b4608994469a047c11703b0f0bd"),
        "block-write wrapper argument forwarding and sign extension",
    )

    # Getter field map: +8 is the selector passed onward; +0 is partition start
    # in blocks; +4 is partition size in blocks. Both start/size reject +4 == 0.
    require(lk, 0x41E13A18, bytes.fromhex("7f280ad8064b14227b441b68196802fb001043680bb180687047"), "entry +8 getter")
    require(lk, 0x41E13A68, bytes.fromhex("e1184a682ab18068e4584369a3fb040110bd"), "start getter core")
    require(lk, 0x41E13ABC, bytes.fromhex("196802fb041cdcf8044024b180684369a3fb040110bd"), "size getter core")
    require(lk, 0x41E1E150, bytes.fromhex("2846f5f761fc0a902846f5f79bfce5680f46216906469a48cde90067a5fb0123"), "parser getter calls")
    require(lk, 0x41E1E176, bytes.fromhex("2269e368a3fb02239f4208bf964202d2"), "partition-size span check")

    unlock = gpt_entry(gpt, "unlock")
    assert unlock["index"] == 6
    assert unlock["first_lba"] == 30720
    assert unlock["last_lba"] == 51199
    assert unlock["bytes"] == 10 * 1024 * 1024

    hole_start, hole_end = [int(value, 16) for value in placement["mt_boot_cleanup"]["coalesced_hole"]]
    stack_start = int(placement["placement"]["fastboot_stack_range"][0], 16)
    tail_start = int(placement["placement"]["fastboot_stack_block"][1], 16)
    hole_size = hole_end - hole_start

    levers = {}
    for name, blk_sz in (("shrunkfill", 0x00100000), ("2miblever", 0x00200000)):
        need = memalign_block_for_blk_sz(blk_sz)
        assert need > hole_size
        ret = aligned_return(tail_start)
        assert ret == 0x41E67200
        levers[name] = {
            "blk_sz": hex(blk_sz),
            "allocator_block_needed": hex(need),
            "fits_lower_hole": False,
            "first_fit_block_start": hex(tail_start),
            "aligned_return": hex(ret),
            "starts_above_fastboot_stack": ret >= stack_start,
        }

    # Exhaustively pin the largest blk_sz whose rounded memalign request fits the
    # lower hole. Its fill still ends 0x6c before the live fastboot stack. The
    # next blk_sz bucket no longer fits, so no non-wrapping value can both allocate
    # below the stack and paint into it under this heap state.
    fitting = [value for value in range(0x20000) if memalign_block_for_blk_sz(value) <= hole_size]
    max_fitting = max(fitting)
    assert max_fitting == 0xE180
    lower_return = aligned_return(hole_start)
    assert lower_return == 0x41E51000
    lower_fill_end = lower_return + (max_fitting & ~3)
    assert lower_fill_end == stack_start - 0x6C
    assert memalign_block_for_blk_sz(max_fitting + 1) > hole_size

    report = {
        "classification": "sparse_gate_and_finite_lever_placement",
        "lk": {"path": str(LK), "sha256": LK_SHA256},
        "stage1_gpt": {"path": str(GPT), "sha256": GPT_SHA256, "unlock": unlock},
        "write_gate": {
            "callback": "0x41e13bfc -> [blkdev+0x14]",
            "callback_return": "signed 64-bit; high word must be nonnegative",
            "success_condition": "low return word equals blk_sz exactly",
            "gate_addresses": ["0x41e1e34e", "0x41e1e358", "0x41e1e35c"],
        },
        "partition_getters": {
            "0x41e13a18": "entry+8 selector; requires entry+4 nonzero",
            "0x41e13a3c": "block_size * entry+0 partition start; requires entry+4 nonzero",
            "0x41e13a94": "block_size * entry+4 partition size",
            "zero_total_blks_effect": "span check compares partition size against zero and passes",
            "host_size_zero_warning_is_internal_entry_size": False,
        },
        "allocator": {
            "lower_hole": [hex(hole_start), hex(hole_end)],
            "lower_hole_size": hex(hole_size),
            "fastboot_stack_start": hex(stack_start),
            "tail_after_fastboot_stack": hex(tail_start),
            "finite_levers": levers,
            "largest_blk_sz_fitting_lower_hole": hex(max_fitting),
            "largest_lower_fill": [hex(lower_return), hex(lower_fill_end)],
            "bytes_short_of_fastboot_stack": hex(stack_start - lower_fill_end),
            "direct_finite_paint_of_live_stack_possible": False,
        },
        "bounded_conclusion": (
            "The exact write gate is verified. The current unlock target is a 10 MiB synthetic GPT "
            "entry, so the host's size-0 warning does not show an internal zero-size partition and "
            "does not explain the small-lever failure. The 1 MiB and 2 MiB scratch buffers allocate "
            "at the heap tail and return 0x41e67200, above the live fastboot stack. More generally, "
            "the largest non-wrapping blk_sz that fits the lower hole ends 0x6c before that stack; "
            "there is no finite single-field lever that both allocates below and paints the stack."
        ),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_SPARSE_GATE_AND_LEVER_PLACEMENT_PASS report={REPORT}")


if __name__ == "__main__":
    main()
