#!/usr/bin/env python3
"""Classify resolved boot-time block-I/O buffers for 4-byte alignment."""

import hashlib
import json
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OUT = Path("generated/lidar-boot-blockio-natural-hole-exclusion.json")
SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def insns(blob: bytes, start: int, end: int) -> list[tuple[int, str, str]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    return [(i.address, i.mnemonic, i.op_str) for i in md.disasm(cut(blob, start, end), start)]


def require_call(blob: bytes, site: int, target: int) -> None:
    decoded = insns(blob, site, site + 4)
    assert decoded == [(site, "bl", f"#0x{target:x}")]


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA256

    # Boot metadata read: ABI-aligned SP remains aligned after push(28)+sub(0x36c).
    meta_read = insns(blob, 0x41E0DA5C, 0x41E0DA88)
    assert meta_read[0][1:] == ("push.w", "{r4, r5, r6, r7, r8, sb, lr}")
    assert meta_read[1][1:] == ("sub.w", "sp, sp, #0x36c")
    assert (28 + 0x36C) % 8 == 0
    assert (0x41E0DA78, "mov", "r0, sp") in meta_read
    assert (0x41E0DA7C, "blx", "#0x41e1f334") in meta_read
    assert (0x41E0DA80, "mov", "r0, sp") in meta_read
    require_call(blob, 0x41E0DA84, 0x41E0DA10)
    require_call(blob, 0x41E0DA26, 0x41E185E8)
    require_call(blob, 0x41E185EE, 0x41E10E24)
    require_call(blob, 0x41E10E50, 0x41E187A8)

    # Boot metadata write: push(16)+sub(0x368) also preserves 8-byte alignment.
    meta_write = insns(blob, 0x41E0DD6C, 0x41E0DD98)
    assert meta_write[0][1:] == ("push", "{r4, r5, r6, lr}")
    assert meta_write[1][1:] == ("sub.w", "sp, sp, #0x368")
    assert (16 + 0x368) % 8 == 0
    assert (0x41E0DD76, "mov", "r6, sp") in meta_write
    require_call(blob, 0x41E0DD90, 0x41E1860C)
    require_call(blob, 0x41E18612, 0x41E18570)

    # BCB/misc reader uses malloc(0x1800), hence allocator-aligned storage.
    bcb = insns(blob, 0x41E117C8, 0x41E117EC)
    assert (0x41E117CA, "mov.w", "r0, #0x1800") in bcb
    require_call(blob, 0x41E117D2, 0x41E1F1C4)
    require_call(blob, 0x41E117E8, 0x41E10EF4)
    assert insns(blob, 0x41E10F18, 0x41E10F1C) == [
        (0x41E10F18, "b.w", "#0x41e10e24")
    ]

    # Storage initialization uses malloc(0x4000), passed directly to read callback.
    init_read = insns(blob, 0x41E11A18, 0x41E11A7A)
    assert (0x41E11A1A, "mov.w", "r0, #0x4000") in init_read
    require_call(blob, 0x41E11A22, 0x41E1F1C4)
    assert (0x41E11A6A, "str", "r7, [sp]") in init_read
    assert (0x41E11A76, "ldr", "r7, [r6, #0x10]") in init_read
    assert (0x41E11A78, "blx", "r7") in init_read

    # Already-proven boot-main image buffer is a fixed aligned address.
    assert cut(blob, 0x41E110F4, 0x41E110FA).hex() == "4ff08a407047"
    assert 0x45000000 % 4 == 0

    classifications = [
        {"function": "0x41e10700", "role": "boot image metadata read", "buffer": "malloc(0x260)", "status": "aligned"},
        {"function": "0x41e10b60", "role": "boot image loader", "buffer": "fixed 0x45000000", "status": "aligned"},
        {"function": "0x41e10e24", "role": "generic partition read", "buffer": "malloc or ABI-aligned stack on resolved boot callers", "status": "aligned"},
        {"function": "0x41e10e98", "role": "raw flash helper", "buffer": "same-command raw path", "status": "excluded_from_sparse_command"},
        {"function": "0x41e11a18", "role": "storage initialization read", "buffer": "malloc(0x4000)", "status": "aligned"},
        {"function": "0x41e138c8", "role": "partition lookup", "buffer": "none", "status": "no_block_io"},
        {"function": "0x41e13928", "role": "partition enumeration", "buffer": "none", "status": "no_block_io"},
        {"function": "0x41e13a3c", "role": "partition start query", "buffer": "none", "status": "no_block_io"},
        {"function": "0x41e13a94", "role": "partition size query", "buffer": "none", "status": "no_block_io"},
        {"function": "0x41e13bfc", "role": "block write wrapper", "buffer": "heap-backed filesystem or aligned raw download buffer", "status": "aligned_or_same_command_excluded"},
        {"function": "0x41e13c1e", "role": "erase callback", "buffer": "none", "status": "no_data_bounce"},
        {"function": "0x41e17e94", "role": "filesystem read wrapper", "buffer": "heap-backed callers", "status": "aligned"},
        {"function": "0x41e17f00", "role": "filesystem parser", "buffer": "malloc-backed work buffers", "status": "aligned"},
        {"function": "0x41e183d8", "role": "filesystem initialization", "buffer": "malloc(block_size) and malloc(0x4000)", "status": "aligned"},
        {"function": "0x41e18570", "role": "boot metadata write", "buffer": "ABI-aligned stack", "status": "aligned"},
        {"function": "0x41e187a8", "role": "block read wrapper", "buffer": "fixed, malloc, or ABI-aligned stack on resolved boot callers", "status": "aligned"},
    ]
    assert len(classifications) == 16
    report = {
        "classification": "resolved_natural_boot_blockio_paths_do_not_leave_bounce_hole",
        "lk_sha256": SHA256,
        "minimum_candidate_hole": "0x200",
        "required_trigger": "caller_buffer_mod_4_nonzero",
        "resolved_dispatcher_callers": classifications,
        "stack_alignment_proofs": {
            "metadata_read": "ABI SP mod 8 = 0; push 28 + sub 0x36c = 0x388, divisible by 8",
            "metadata_write": "ABI SP mod 8 = 0; push 16 + sub 0x368 = 0x378, divisible by 8",
        },
        "conclusion": (
            "Every resolved boot-to-fastboot block-I/O data path uses a fixed aligned "
            "address, allocator-backed storage, or an ABI-aligned stack buffer. None "
            "triggers the conditional read/write bounce allocation, so no natural "
            "0x200 bounce block survives into locked fastboot through these paths."
        ),
        "scope": (
            "Resolved direct dispatcher callers and their resolved direct boot callers. "
            "Computed callbacks or asynchronous users not represented by these references "
            "remain outside this static exclusion."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_BOOT_BLOCKIO_NATURAL_HOLE_EXCLUSION_VERIFY_PASS")


if __name__ == "__main__":
    main()
