#!/usr/bin/env python3
"""Pin and bound the unlock-verifier transient 0x8000 allocation."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OUT = Path(__file__).with_name("generated") / "lidar-postfastboot-unlock-verify-hole.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
MALLOC = 0x41E1F1C4
CALLOC = 0x41E1F1D4
FREE = 0x41E1F20A


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def block_size(request: int) -> int:
    return max((request + 0xF) & ~3, 0xC)


def call(blob: bytes, site: int, target: int) -> dict[str, str]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    raw = cut(blob, site, site + 4)
    decoded = list(md.disasm(raw, site, count=1))
    assert len(decoded) == 1
    insn = decoded[0]
    assert insn.mnemonic in {"bl", "blx", "b.w"} and insn.size == 4
    assert len(insn.operands) == 1 and insn.operands[0].type == ARM_OP_IMM
    assert (insn.operands[0].imm & ~1) == target
    return {"site": hex(site), "target": hex(target), "bytes": raw.hex()}


def pic_string(blob: bytes, pool: int, add_site: int) -> tuple[int, str]:
    delta = struct.unpack_from("<i", blob, pool - BASE)[0]
    address = (delta + add_site + 4) & 0xFFFFFFFF
    start = address - BASE
    end = blob.index(0, start)
    return address, blob[start:end].decode("ascii")


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_LK_SHA256

    # The raw handler recognizes the exact special partition name "unlock" and
    # calls its verifier before any raw storage write. A nonzero result goes to
    # the failure response rather than the write path.
    unlock_address, unlock_name = pic_string(blob, 0x41E1E0A0, 0x41E1DEE8)
    assert (unlock_address, unlock_name) == (0x41E27C44, "unlock")
    unlock_compare = call(blob, 0x41E1DEEA, 0x41E1F406)
    unlock_verify = call(blob, 0x41E1DEF4, 0x41E01AE0)
    assert cut(blob, 0x41E1DEF8, 0x41E1DF00).hex() == "10b16a48784446e0"

    # The command classifier sends non-sparse data to the raw handler and sparse
    # magic to a mutually exclusive handler. This transient can therefore be
    # prepared by an earlier failed raw command, not by the sparse command itself.
    raw_branch = call(blob, 0x41E1E65A, 0x41E1DEA8)
    sparse_branch = call(blob, 0x41E1E660, 0x41E1E100)

    # The same verifier runs in the fastboot-mode boot path before USB setup,
    # registration, and fastboot-thread creation, then once more after
    # fastboot_init returns. Invocation alone does not prove a surviving hole:
    # the workspace is freed before the verifier returns and the allocator
    # coalesces address-adjacent free blocks.
    boot_preverify = call(blob, 0x41E1C754, 0x41E0196C)
    fastboot_usb_setup = call(blob, 0x41E1C7A4, 0x41E12F88)
    fastboot_init = call(blob, 0x41E1C7B8, 0x41E1D018)
    boot_postverify = call(blob, 0x41E1C7E8, 0x41E0196C)
    assert 0x41E1C754 < 0x41E1C7A4 < 0x41E1C7B8 < 0x41E1C7E8

    # Unlock verification allocates a 0x24-byte context, then its crypto parser
    # allocates a zeroed 0x8000-byte workspace, and both are freed on return.
    assert cut(blob, 0x41E01A02, 0x41E01A08).hex() == "24201df0defb"
    outer_malloc = call(blob, 0x41E01A04, MALLOC)
    inner_call = call(blob, 0x41E01A36, 0x41E0BD70)
    outer_free = call(blob, 0x41E01AA8, FREE)

    assert cut(blob, 0x41E0BDEA, 0x41E0BDF2).hex() == "4ff4004101201d91"
    inner_calloc = call(blob, 0x41E0BDF2, CALLOC)
    inner_free = call(blob, 0x41E0BF34, FREE)

    outer_request = 0x24
    inner_count = 1
    inner_size = 0x8000
    outer_block = block_size(outer_request)
    inner_block = block_size(inner_count * inner_size)
    assert outer_block == 0x30
    assert inner_block == 0x800C
    assert inner_block >= 0x4C

    # fastboot_init creates the active command thread before it can process the
    # preparatory raw command. Thus this large transient is post-stack and cannot
    # by itself place sparse scratch below the active fastboot stack.
    assert cut(blob, 0x41E1D22C, 0x41E1D232).hex() == "4ff400414348"
    fastboot_thread_create = call(blob, 0x41E1D23E, 0x41E1A0C0)

    report = {
        "classification": "unlock_verify_large_transient_not_a_proved_surviving_hole",
        "lk": {"path": str(LK), "sha256": EXPECTED_LK_SHA256},
        "raw_unlock_gate": {
            "name": unlock_name,
            "name_address": hex(unlock_address),
            "compare_call": unlock_compare,
            "verify_call": unlock_verify,
            "failed_verify_bypasses_raw_write": True,
        },
        "dispatcher": {
            "raw_branch": raw_branch,
            "sparse_branch": sparse_branch,
            "branches_are_mutually_exclusive": True,
        },
        "boot_order": {
            "pre_fastboot_verify": boot_preverify,
            "usb_setup": fastboot_usb_setup,
            "fastboot_init": fastboot_init,
            "post_fastboot_verify": boot_postverify,
            "pre_fastboot_invocation_exists": True,
        },
        "transient_allocations": [
            {
                "label": "unlock_verify_context",
                "request": outer_request,
                "allocator_block": outer_block,
                "malloc_call": outer_malloc,
                "callee_call": inner_call,
                "free_call": outer_free,
            },
            {
                "label": "crypto_workspace",
                "count": inner_count,
                "element_size": inner_size,
                "request": inner_count * inner_size,
                "allocator_block": inner_block,
                "calloc_call": inner_calloc,
                "free_call": inner_free,
            },
        ],
        "fastboot_thread_create": fastboot_thread_create,
        "minimum_sparse_allocator_block": 0x4C,
        "large_enough_for_later_sparse_scratch": True,
        "below_active_fastboot_stack": False,
        "survives_as_a_distinct_free_block": "not_proved",
        "bounded_conclusion": (
            "The verifier is reached both before fastboot initialization and by a failed "
            "non-sparse flash:unlock command before raw storage I/O. It allocates and frees "
            "a 0x8000-byte zeroed workspace (allocator block 0x800c). Static invocation and "
            "size do not make that transient a surviving free-list hole: the workspace is "
            "freed before verifier return and no intervening retained allocation is proved. "
            "The command-time instance is also above the already-active fastboot stack. "
            "This path is therefore not yet a lower sparse-placement primitive."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_POSTFASTBOOT_UNLOCK_VERIFY_HOLE_PASS report={OUT}")


if __name__ == "__main__":
    main()
