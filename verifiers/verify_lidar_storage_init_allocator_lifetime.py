#!/usr/bin/env python3
"""Byte-pin the LIDAR storage-initialization allocator lifetime.

Host-only bounded classifier for the remaining partition/filesystem allocator
family. It proves these allocations are boot-time retained state (or explicit
reinitialization state), not an undocumented steady-fastboot heap mutator.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OUT = Path(__file__).with_name("generated") / "lidar-storage-init-allocator-lifetime.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"

PARTITION_INIT = (0x41E13B68, 0x41E13BE6)
FS_INIT = (0x41E183D8, 0x41E184F6)
FS_PARSER = (0x41E17F00, 0x41E18360)
FLASH_GUARDS = (0x41E1DF16, 0x41E1DF46)
FLASH_REINIT = (0x41E1E084, 0x41E1E092)
EXPECTED_HASHES = {
    "partition_init": "df61976c87661f0f0481b7b306def179950f9a54a218cc15b148dafb2fa54d92",
    "filesystem_init": "858deca9f09c485a563c76abc90ecb2f6bf83e3d4f5b0eaed42ce5d49c8ce3b7",
    "filesystem_parser": "a7f1e066e669bf5e3b9cb9423986a72cee3482ef242eb4767a5ff49ba7b9633f",
    "flash_partition_guards": "958da9207e2032894407e1c5142c4c0a06dcd29a8f415f6bcbbe243f4f52e550",
    "flash_filesystem_reinit": "0bbb79c9697d113c2d948243b7fa2090046d451624ddb67a4445200ea642128e",
}
ALLOC_ENTRIES = {0x41E1F1C4: "malloc", 0x41E1F1D4: "calloc"}
FREE_ENTRY = 0x41E1F20A


def cut(blob: bytes, span: tuple[int, int]) -> bytes:
    start, end = span
    return blob[start - BASE : end - BASE]


def decoded(blob: bytes, span: tuple[int, int]):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    start, _ = span
    return list(md.disasm(cut(blob, span), start))


def direct_sites(blob: bytes, targets: set[int]) -> list[dict[str, object]]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    rows: list[dict[str, object]] = []
    for off in range(0, len(blob) - 3, 2):
        insns = list(md.disasm(blob[off : off + 4], BASE + off, count=1))
        if not insns:
            continue
        insn = insns[0]
        if insn.size != 4 or insn.mnemonic not in ("bl", "blx", "b.w"):
            continue
        if len(insn.operands) != 1 or insn.operands[0].type != ARM_OP_IMM:
            continue
        target = insn.operands[0].imm & ~1
        if target in targets:
            rows.append({
                "site": hex(insn.address),
                "bytes": bytes(insn.bytes).hex(),
                "instruction": f"{insn.mnemonic} {insn.op_str}",
                "target": hex(target),
            })
    return rows


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_LK_SHA256

    spans = {
        "partition_init": PARTITION_INIT,
        "filesystem_init": FS_INIT,
        "filesystem_parser": FS_PARSER,
        "flash_partition_guards": FLASH_GUARDS,
        "flash_filesystem_reinit": FLASH_REINIT,
    }
    hashes = {name: hashlib.sha256(cut(blob, span)).hexdigest() for name, span in spans.items()}
    assert hashes == EXPECTED_HASHES

    partition = decoded(blob, PARTITION_INIT)
    fs_init = decoded(blob, FS_INIT)
    fs_parser = decoded(blob, FS_PARSER)
    guards = decoded(blob, FLASH_GUARDS)
    reinit = decoded(blob, FLASH_REINIT)

    # Partition initialization allocates 129 x 0x14 bytes, publishes that table,
    # initializes the filesystem, then allocates and publishes a 0x50-byte name.
    partition_allocs = [i for i in partition if i.mnemonic == "bl" and i.operands[0].imm in ALLOC_ENTRIES]
    assert [(i.address, i.operands[0].imm) for i in partition_allocs] == [
        (0x41E13B78, 0x41E1F1D4),
        (0x41E13BB4, 0x41E1F1C4),
    ]
    assert (0x41E13B74, "movs", "r0, #0x81") in [(i.address, i.mnemonic, i.op_str) for i in partition]
    assert (0x41E13B76, "movs", "r1, #0x14") in [(i.address, i.mnemonic, i.op_str) for i in partition]
    assert (0x41E13B92, "str", "r0, [r4]") in [(i.address, i.mnemonic, i.op_str) for i in partition]
    assert (0x41E13B9A, "bl", "#0x41e183d8") in [(i.address, i.mnemonic, i.op_str) for i in partition]
    assert (0x41E13BB2, "movs", "r0, #0x50") in [(i.address, i.mnemonic, i.op_str) for i in partition]
    assert (0x41E13BB8, "str", "r0, [r6, #0x10]") in [(i.address, i.mnemonic, i.op_str) for i in partition]

    # Filesystem init allocates a retained block-sized buffer plus 0x4000 work
    # storage. The alternate allocation pair is only the same-function retry.
    fs_allocs = [i for i in fs_init if i.mnemonic == "bl" and i.operands[0].imm == 0x41E1F1C4]
    assert [i.address for i in fs_allocs] == [0x41E18402, 0x41E1841E, 0x41E18476, 0x41E18492]
    assert (0x41E18400, "ldr", "r0, [r1, #0x14]") in [(i.address, i.mnemonic, i.op_str) for i in fs_init]
    assert (0x41E1841A, "mov.w", "r0, #0x4000") in [(i.address, i.mnemonic, i.op_str) for i in fs_init]
    assert (0x41E18472, "mov.w", "r0, #0x4000") in [(i.address, i.mnemonic, i.op_str) for i in fs_init]
    assert (0x41E18490, "ldr", "r0, [r3, #0x14]") in [(i.address, i.mnemonic, i.op_str) for i in fs_init]

    # The parser owns its separate 0x50 metadata allocations and contains no
    # direct free. More importantly, the complete classified family has no free.
    parser_allocs = [i.address for i in fs_parser if i.mnemonic == "bl" and i.operands[0].imm == 0x41E1F1C4]
    assert parser_allocs == [0x41E18080, 0x41E181CA]
    family = direct_sites(blob, set(ALLOC_ENTRIES) | {FREE_ENTRY})
    family_sites = {row["site"]: row for row in family}
    expected_sites = {
        "0x41e13b78", "0x41e13bb4", "0x41e18080", "0x41e181ca",
        "0x41e18402", "0x41e1841e", "0x41e18476", "0x41e18492",
    }
    assert expected_sites.issubset(family_sites)
    for site in expected_sites:
        assert family_sites[site]["target"] != hex(FREE_ENTRY)
    assert all(i.operands[0].imm != FREE_ENTRY for i in partition + fs_init + fs_parser if i.mnemonic in ("bl", "blx", "b.w") and i.operands and i.operands[0].type == ARM_OP_IMM)

    # Exactly two direct callers reach filesystem init. One is partition init;
    # the other is flash dispatch after three exact partition-name comparisons.
    init_callers = direct_sites(blob, {0x41E183D8})
    assert [(row["site"], row["target"]) for row in init_callers] == [
        ("0x41e13b9a", "0x41e183d8"),
        ("0x41e1e08c", "0x41e183d8"),
    ]
    guard_calls = [(i.address, i.mnemonic, i.op_str) for i in guards]
    assert [row for row in guard_calls if row[1] == "bl" and row[2] == "#0x41e1f406"] == [
        (0x41E1DF1C, "bl", "#0x41e1f406"),
        (0x41E1DF2C, "bl", "#0x41e1f406"),
        (0x41E1DF3C, "bl", "#0x41e1f406"),
    ]
    assert (0x41E1DF22, "beq.w", "#0x41e1e084") in guard_calls
    assert (0x41E1DF32, "beq.w", "#0x41e1e084") in guard_calls
    assert (0x41E1DF42, "beq.w", "#0x41e1e084") in guard_calls
    assert (0x41E1E08C, "bl", "#0x41e183d8") in [(i.address, i.mnemonic, i.op_str) for i in reinit]

    report = {
        "classification": "host-only exact-byte storage-initialization allocator lifetime bound",
        "lk_sha256": EXPECTED_LK_SHA256,
        "body_sha256": hashes,
        "allocator_sites": {
            "partition_init": ["0x41e13b78", "0x41e13bb4"],
            "filesystem_parser": ["0x41e18080", "0x41e181ca"],
            "filesystem_init": ["0x41e18402", "0x41e1841e", "0x41e18476", "0x41e18492"],
        },
        "filesystem_init_direct_callers": init_callers,
        "lifetime": {
            "partition_table": "calloc(0x81, 0x14), published globally, no family free",
            "partition_name": "malloc(0x50), published from partition state, no family free",
            "filesystem_state": "block-size and 0x4000 buffers retained by filesystem state; alternate sites are same-function retry paths",
            "filesystem_parser": "two malloc-backed metadata objects retained by parsed filesystem state",
            "flash_reinitialization": "only the three exact partition-name guard branches call filesystem init again",
        },
        "bounded_conclusion": (
            "The eight remaining storage-family allocator sites form partition/filesystem initialization state. "
            "Partition initialization publishes the table and name allocations; filesystem initialization and "
            "parsing retain their block-sized, 0x4000, and metadata buffers; no direct free exists in the family. "
            "Filesystem initialization has exactly two direct callers: partition initialization and the flash "
            "dispatcher branch guarded by three exact partition-name comparisons. Therefore this family is not "
            "an undocumented repeated allocator mutator during steady flash:unlock; only the already-visible "
            "special-partition flash reinitialization path can invoke it again."
        ),
        "steady_flash_unlock_allocator_mutator": False,
        "attacker_selected_control_target": False,
        "control_transfer_to_stage2_proved": False,
        "physical_execution_proved": False,
        "device_probe_justified": False,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_STORAGE_INIT_ALLOCATOR_LIFETIME_PASS")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
