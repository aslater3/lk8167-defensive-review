#!/usr/bin/env python3
"""Bound singlebootloader cross-member heap placement in the pinned LIDAR LK."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs

ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
PLACEMENT = ROOT / "generated/lidar-bootstrap-hole-sparse-placement.json"
OUT = ROOT / "generated/lidar-singlebootloader-cross-invocation.json"
BASE = 0x41E00000
EXPECTED_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
SPARSE_MAGIC = 0xED26FF3A


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def decode(blob: bytes, start: int) -> list[dict[str, str]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    return [
        {"address": hex(i.address), "bytes": i.bytes.hex(), "instruction": f"{i.mnemonic} {i.op_str}"}
        for i in md.disasm(blob, start)
    ]


def u32(blob: bytes, address: int) -> int:
    return struct.unpack_from("<I", blob, address - BASE)[0]


def block_size(request: int) -> int:
    return max((request + 0xF) & ~3, 0xC)


def memalign_block(block_size_field: int) -> int:
    request = ((block_size_field + 0x3F) & 0xFFFFFFFF) & ~0x3F
    ordinary = max(((request + 0xF) & 0xFFFFFFFF) & ~3, 0xC)
    return (ordinary + 0x40) & 0xFFFFFFFF


def aligned_return(block_start: int) -> int:
    return (block_start + 0xC + 0x3F) & ~0x3F


def main() -> None:
    lk = LK.read_bytes()
    placement = json.loads(PLACEMENT.read_text())
    assert hashlib.sha256(lk).hexdigest() == EXPECTED_SHA256

    # The outer flash handler can iterate at most five members. For the
    # singlebootloader name, it consumes a 0x200-byte member header, then dispatches
    # that member independently as raw or sparse. A child-reported size advances the
    # cursor and remaining count before the next member.
    outer = decode(cut(lk, 0x41E1E568, 0x41E1E674), 0x41E1E568)
    by_address = {int(i["address"], 16): i["instruction"] for i in outer}
    assert by_address[0x41E1E584] == "movs r7, #5"
    assert by_address[0x41E1E59A] == "bl #0x41e1f406"
    assert by_address[0x41E1E5B2] == "ldr r1, [sp]"
    assert by_address[0x41E1E5B6] == "bne #0x41e1e624"
    assert by_address[0x41E1E61C] == "add.w r5, r5, #0x200"
    assert by_address[0x41E1E620] == "sub.w r6, r6, #0x200"
    assert by_address[0x41E1E654] == "cmp r2, r3"
    assert by_address[0x41E1E65A] == "bl #0x41e1dea8"
    assert by_address[0x41E1E660] == "bl #0x41e1e100"
    assert by_address[0x41E1E664] == "ldr r0, [sp, #0xc]"
    assert by_address[0x41E1E666] == "subs r6, r6, r0"
    assert by_address[0x41E1E668] == "add r5, r0"
    assert by_address[0x41E1E66C] == "subs r7, #1"
    assert by_address[0x41E1E66E] == "bne #0x41e1e5b2"
    assert u32(lk, 0x41E1E678) == SPARSE_MAGIC

    # Every sparse child allocates once and tail-calls free from its common
    # epilogue. This makes separate sparse members distinct alloc/free cycles.
    sparse_alloc = decode(cut(lk, 0x41E1E1F2, 0x41E1E204), 0x41E1E1F2)
    sparse_free = decode(cut(lk, 0x41E1E3B6, 0x41E1E3C2), 0x41E1E3B6)
    assert sparse_alloc[4] == {
        "address": "0x41e1e1fc", "bytes": "00f0e5ff", "instruction": "bl #0x41e1f1ca"
    }
    assert sparse_free[-1] == {
        "address": "0x41e1e3be", "bytes": "00f024bf", "instruction": "b.w #0x41e1f20a"
    }

    # The raw storage path passes the member pointer directly to the byte writer.
    # The low two bits therefore come only from the member cursor. With a 0x200
    # outer header and ordinary successful child sizes rounded to 0x200 by the raw
    # handler, this path remains 4-byte aligned and bypasses the write-bounce helper.
    raw_call = decode(cut(lk, 0x41E1E044, 0x41E1E074), 0x41E1E044)
    raw_by_address = {int(i["address"], 16): i["instruction"] for i in raw_call}
    assert raw_by_address[0x41E1E05A] == "str.w sl, [sp]"
    assert raw_by_address[0x41E1E068] == "bl #0x41e13bfc"
    write_alignment = decode(cut(lk, 0x41E18A60, 0x41E18A70), 0x41E18A60)
    assert write_alignment[:3] == [
        {"address": "0x41e18a60", "bytes": "ab07", "instruction": "lsls r3, r5, #0x1e"},
        {"address": "0x41e18a62", "bytes": "8146", "instruction": "mov sb, r0"},
        {"address": "0x41e18a64", "bytes": "48d0", "instruction": "beq #0x41e18af8"},
    ]
    raw_rounded_size = decode(cut(lk, 0x41E1E018, 0x41E1E02C), 0x41E1E018)
    raw_round_by_address = {int(i["address"], 16): i["instruction"] for i in raw_rounded_size}
    assert raw_round_by_address[0x41E1E01E] == "addw r2, r8, #0x1ff"
    assert raw_round_by_address[0x41E1E022] == "bic r3, r2, #0x1fe"
    assert raw_round_by_address[0x41E1E028] == "bic ip, r3, #1"

    # The name-preprocessing helper has block-read paths derived from the member.
    # Some are provably aligned, while the r1=sb call can inherit an attacker-set
    # descriptor offset and become unaligned. The lower read callback may therefore
    # use the bounce helper, but both its error and success paths free that temporary
    # before returning to this helper; it is not a surviving cross-member hole.
    helper = decode(cut(lk, 0x41E1E47E, 0x41E1E524), 0x41E1E47E)
    helper_by_address = {int(i["address"], 16): i["instruction"] for i in helper}
    assert helper_by_address[0x41E1E488] == "add.w sl, r4, #0x4c00000"
    assert helper_by_address[0x41E1E4A0] == "blx #0x41e1f334"
    assert helper_by_address[0x41E1E4AE] == "bl #0x41e10e98"
    assert helper_by_address[0x41E1E4F0] == "bl #0x41e10e98"
    assert helper_by_address[0x41E1E4FC] == "mov r0, r8"
    assert helper_by_address[0x41E1E4FE] == "mov r1, sb"
    assert helper_by_address[0x41E1E500] == "ldr r3, [r4, #8]"
    assert helper_by_address[0x41E1E502] == "bl #0x41e10e98"
    # Pin the read-bounce cleanup cluster: whether the inherited r1=sb value is
    # aligned or not, a dynamic bounce allocation cannot survive the read call.
    read_alignment = decode(cut(lk, 0x41E18CC8, 0x41E18D5E), 0x41E18CC8)
    read_by_address = {int(i["address"], 16): i["instruction"] for i in read_alignment}
    assert read_by_address[0x41E18CCC] == "lsls r3, r3, #0x1e"
    assert read_by_address[0x41E18CCE] == "beq #0x41e18d5e"
    assert read_by_address[0x41E18CD6] == "bl #0x41e188b4"
    assert read_by_address[0x41E18D3C] == "bl #0x41e1f20a"
    assert read_by_address[0x41E18D58] == "bl #0x41e1f20a"

    base_buffer = 0x44FFF000
    assert base_buffer % 4 == 0
    member_offsets = [0x200 * index for index in range(1, 6)]
    assert all((base_buffer + offset) % 4 == 0 for offset in member_offsets)
    assert all(((base_buffer + offset) + 0x4C00000) % 4 == 0 for offset in member_offsets)
    rounded_child_sizes = [((size + 0x1FF) & ~0x1FF) for size in (1, 0x1FF, 0x200, 0x201, 0x1000)]
    assert all(size % 4 == 0 for size in rounded_child_sizes)

    lower_hole_start, lower_hole_end = [
        int(value, 16) for value in placement["mt_boot_cleanup"]["coalesced_hole"]
    ]
    stack_start = int(placement["placement"]["fastboot_stack_range"][0], 16)
    original_hole = lower_hole_end - lower_hole_start

    # If an earlier sparse member succeeds, its common free restores the original
    # free block. If it fails before the common epilogue, the outer handler does not
    # gain a successful placement transition. A raw member does not allocate in the
    # audited direct write path. Consequently a later sparse member sees the same
    # first-fit geometry: its maximum finite lower-hole fill is still short of the
    # live stack.
    fitting = [b for b in range(0x20000) if memalign_block(b) <= original_hole]
    max_fitting = max(fitting)
    sparse_return = aligned_return(lower_hole_start)
    fill_end = sparse_return + (max_fitting & ~3)
    assert max_fitting == 0xE180
    assert fill_end == stack_start - 0x6C

    report = {
        "classification": "singlebootloader_cross_member_placement_bounded_negative",
        "lk_sha256": EXPECTED_SHA256,
        "outer_dispatcher": {
            "entry": "0x41e1e568",
            "singlebootloader_compare": "0x41e1e59a",
            "maximum_members": 5,
            "per_member_outer_header": 0x200,
            "raw_call": "0x41e1e65a -> 0x41e1dea8",
            "sparse_call": "0x41e1e660 -> 0x41e1e100",
            "child_size_cursor_update": ["0x41e1e664", "0x41e1e666", "0x41e1e668"],
        },
        "sparse_lifetime": {
            "allocation": "0x41e1e1fc",
            "common_free_tail_call": "0x41e1e3be -> 0x41e1f20a",
            "separate_members_are_separate_alloc_free_cycles": True,
        },
        "raw_and_preprocess_alignment": {
            "configured_download_buffer": hex(base_buffer),
            "outer_member_offsets": [hex(x) for x in member_offsets],
            "raw_write_buffer": "member pointer in r10/sl, forwarded at 0x41e1e05a",
            "raw_write_length": "round_up(child_size, 0x200) at 0x41e1e01e-0x41e1e028",
            "write_bounce_alignment_gate": "0x41e18a60; aligned path 0x41e18af8",
            "preprocess_read_buffers": "member-derived; r1=sb may be unaligned",
            "read_bounce_cleanup": "0x41e18d3c error / 0x41e18d58 success",
            "cross_member_bounce_hole_created": False,
        },
        "placement": {
            "lower_hole": [hex(lower_hole_start), hex(lower_hole_end)],
            "lower_hole_size": hex(original_hole),
            "later_sparse_return": hex(sparse_return),
            "largest_finite_blk_sz_fitting_lower_hole": hex(max_fitting),
            "largest_fill_end": hex(fill_end),
            "bytes_short_of_live_fastboot_stack": hex(stack_start - fill_end),
            "geometry_changed_by_audited_prior_member": False,
        },
        "bounded_conclusion": (
            "singlebootloader can invoke up to five independent raw/sparse children, but the "
            "audited cross-member paths do not create a surviving lower-address allocation hole. "
            "A successful sparse child frees its scratch before the next member; the raw write "
            "uses an aligned member pointer and a 0x200-rounded length, while any dynamic "
            "read-bounce temporary in name preprocessing is freed on both success and error. "
            "Those paths leave no surviving bounce allocation between members, so a later sparse "
            "member retains the established lower-hole geometry, whose largest finite fill ends "
            "0x6c before the live fastboot stack. This closes this specific cross-invocation "
            "placement hypothesis without reopening any C1-C19 route. Computed/asynchronous "
            "allocations and abnormal child side effects are outside this verifier's scope."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_SINGLEBOOTLOADER_CROSS_INVOCATION_PASS report={OUT}")


if __name__ == "__main__":
    main()
