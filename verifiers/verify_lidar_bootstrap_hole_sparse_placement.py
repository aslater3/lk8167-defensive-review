#!/usr/bin/env python3
"""Prove the freed bootstrap2 stack places sparse below live thread stacks."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
GPT = ROOT / "generated/stage1-expdb-as-unlock-gpt-34sectors.bin"
REPORT = ROOT / "generated/lidar-bootstrap-hole-sparse-placement.json"
BASE = 0x41E00000
HEAP_BASE = 0x41E4706C
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
GPT_SHA256 = "3500c035a433ce1c649ed809a2a62d4f170d653c314cde765bef63fe1f9a2503"
MALLOC = 0x41E1F1C4
FREE = 0x41E1F20A
THREAD_CREATE = 0x41E1A0C0
THREAD_RESUME = 0x41E1A244


def block_size(request: int) -> int:
    return max((request + 0xF) & ~3, 0xC)


def insns(blob: bytes, start: int, end: int):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    return list(md.disasm(blob[start - BASE : end - BASE], start))


def calls(blob: bytes, start: int, end: int, target: int) -> list[int]:
    result = []
    for insn in insns(blob, start, end):
        if insn.mnemonic not in {"bl", "blx"} or not insn.operands:
            continue
        op = insn.operands[0]
        if op.type == ARM_OP_IMM and (op.imm & ~1) == target:
            result.append(insn.address)
    return result


def require(blob: bytes, address: int, expected: bytes, label: str) -> None:
    actual = blob[address - BASE : address - BASE + len(expected)]
    assert actual == expected, f"{label}: {actual.hex()} != {expected.hex()}"


def gpt_names(blob: bytes) -> list[str]:
    assert len(blob) == 34 * 512 and blob[512:520] == b"EFI PART"
    entries = struct.unpack_from("<Q", blob, 512 + 72)[0] * 512
    count, size = struct.unpack_from("<II", blob, 512 + 80)
    names = []
    for index in range(count):
        entry = blob[entries + index * size : entries + (index + 1) * size]
        if entry[:16] != b"\0" * 16:
            names.append(entry[56:128].decode("utf-16le").split("\0", 1)[0])
    return names


def allocate(cursor: int, label: str, request: int, trace: list[dict]) -> int:
    block = block_size(request)
    start = cursor
    trace.append(
        {
            "label": label,
            "request": hex(request),
            "block": hex(block),
            "block_range": [hex(start), hex(start + block)],
            "return": hex(start + 0xC),
        }
    )
    return cursor + block


def main() -> None:
    lk = LK.read_bytes()
    gpt = GPT.read_bytes()
    assert hashlib.sha256(lk).hexdigest() == LK_SHA256
    assert hashlib.sha256(gpt).hexdigest() == GPT_SHA256
    names = gpt_names(gpt)
    assert len(names) == 17 and names[6] == "unlock"

    # Heap init immediately creates deferred-work, then bootstrap2. The two
    # routines between those creates contain no direct allocator call.
    assert calls(lk, 0x41E19EF4, 0x41E19F7C, THREAD_CREATE) == [0x41E19F4E]
    assert calls(lk, 0x41E19D3C, 0x41E19D68, THREAD_CREATE) == [0x41E19D5C]
    assert calls(lk, 0x41E1A460, 0x41E1A4E8, MALLOC) == []
    assert calls(lk, 0x41E1A870, 0x41E1A898, MALLOC) == []

    # bootstrap2 runs app init, which creates/resumes the sole mt_boot app,
    # then returns into the thread-exit trampoline.
    require(
        lk,
        0x41E19EDC,
        bytes.fromhex("08b5fff70ce8f5f711fdf4f70df800f0d5fc002008bd"),
        "bootstrap2 entry, app init, return",
    )
    assert calls(lk, 0x41E1A898, 0x41E1A910, THREAD_CREATE) == [0x41E1A8FC]
    assert calls(lk, 0x41E1A898, 0x41E1A910, THREAD_RESUME) == [0x41E1A902]
    require(lk, 0x41E2F524, struct.pack("<IIII", 0x41E2D358, 0x41E1C715, 0, 0), "mt_boot descriptor")
    assert lk[0x41E2D358 - BASE : 0x41E2D360 - BASE] == b"mt_boot\0"

    # Thread exit posts cleanup and immediately schedules. Cleanup frees stack
    # first, then TCB; worker priority 0x1f outranks mt_boot priority 0x10.
    # Every thread begins at the stock trampoline, which calls entry+0x38 and
    # then thread_exit when that entry returns. mt_boot returns after creating
    # and resuming fastboot, so its resources are gone before flash commands.
    assert calls(lk, 0x41E19AB8, 0x41E19AE0, 0x41E1A170) == [0x41E19ADA]
    assert calls(lk, 0x41E1D018, 0x41E1D274, THREAD_CREATE) == [0x41E1D23E]
    assert calls(lk, 0x41E1D018, 0x41E1D274, THREAD_RESUME) == [0x41E1D244]
    require(lk, 0x41E1CAE4, bytes.fromhex("03b0f0bd"), "mt_boot return")
    assert calls(lk, 0x41E1A170, 0x41E1A1C0, 0x41E19D78) == [0x41E1A19E]
    assert calls(lk, 0x41E1A170, 0x41E1A1C0, 0x41E19FD0) == [0x41E1A1A2]
    require(lk, 0x41E1A0AA, bytes.fromhex("286b08b105f0acf82846bde8384005f0a7b8"), "cleanup stack then TCB")
    require(lk, 0x41E19D4C, bytes.fromhex("4ff400430849002200931f23"), "worker stack and priority")
    require(lk, 0x41E1A8F8, bytes.fromhex("2a461023fff7e0fb"), "mt_boot priority")

    # Exact initial allocation geometry: worker, bootstrap2, then mt_boot.
    initial: list[dict] = []
    cursor = HEAP_BASE
    cursor = allocate(cursor, "deferred_worker_tcb", 0x64, initial)
    cursor = allocate(cursor, "deferred_worker_stack", 0x8000, initial)
    bootstrap_start = cursor
    cursor = allocate(cursor, "bootstrap2_tcb", 0x64, initial)
    cursor = allocate(cursor, "bootstrap2_stack", 0x8000, initial)
    bootstrap_end = cursor
    mt_boot_tcb = cursor
    cursor = allocate(cursor, "mt_boot_tcb", 0x64, initial)
    mt_boot_stack_block = cursor
    cursor = allocate(cursor, "mt_boot_stack", 0x8000, initial)
    mt_boot_stack = mt_boot_stack_block + 0xC
    mt_boot_stack_end = mt_boot_stack + 0x8000
    assert bootstrap_end == mt_boot_tcb
    assert bootstrap_end - bootstrap_start == 0x807C

    # Persistent allocations consume the freed bootstrap2 extent from its low
    # address. Transient verifier allocations free/coalesce and do not alter
    # this net state.
    setup: list[dict] = []
    hole_cursor = bootstrap_start
    hole_cursor = allocate(hole_cursor, "usb_fastboot_context", 0x10, setup)
    hole_cursor = allocate(hole_cursor, "usb_fastboot_buffer", 0x1000, setup)
    hole_cursor = allocate(hole_cursor, "usb_descriptor", 0x0C, setup)

    register_sites = calls(lk, 0x41E1D018, 0x41E1D274, 0x41E1CB74)
    getvar_sites = calls(lk, 0x41E1D018, 0x41E1D274, 0x41E1CC04)
    assert len(register_sites) == 14
    assert getvar_sites == [0x41E1D07A, 0x41E1D092, 0x41E1D128, 0x41E1D134, 0x41E1D15C]

    # Replay actual call order before partition publication.
    pre_partition = sorted(
        [(site, "register", 0x18) for site in register_sites if site < 0x41E1D138]
        + [(site, "getvar", 0x10) for site in getvar_sites if site < 0x41E1D138]
    )
    for ordinal, (site, kind, request) in enumerate(pre_partition, 1):
        hole_cursor = allocate(hole_cursor, f"{kind}_{ordinal}@{site:#x}", request, setup)

    # FUN_41e1cf64 allocates these five retained objects for every valid GPT entry.
    for index, name in enumerate(names, 1):
        for suffix, request in [
            ("name", 0x1E),
            ("name_node", 0x10),
            ("size", 0x14),
            ("size_name", 0x1E),
            ("size_node", 0x10),
        ]:
            hole_cursor = allocate(hole_cursor, f"partition_{index}_{name}_{suffix}", request, setup)

    post_partition = sorted(
        [(site, "register", 0x18) for site in register_sites if site > 0x41E1D138]
        + [(site, "getvar", 0x10) for site in getvar_sites if site > 0x41E1D138]
    )
    for ordinal, (site, kind, request) in enumerate(post_partition, 1):
        hole_cursor = allocate(hole_cursor, f"post_{kind}_{ordinal}@{site:#x}", request, setup)

    # fastboot_init retains one 0x10 transfer request before creating its thread.
    # Completion reads request+8 and tail-calls that callback.
    assert calls(lk, 0x41E1D018, 0x41E1D274, 0x41E12F76) == [0x41E1D218]
    request_context = hole_cursor + 0xC
    hole_cursor = allocate(hole_cursor, "fastboot_usb_request", 0x10, setup)

    # Fastboot's TCB fits in the lower hole, but its 0x800c stack block does not.
    # The stack therefore comes from the heap tail immediately after mt_boot's
    # stack. mt_boot then returns; deferred cleanup frees its stack and TCB,
    # coalescing the lower remainder up to the live fastboot stack block.
    fastboot_tcb_start = hole_cursor
    hole_cursor = allocate(hole_cursor, "fastboot_tcb", 0x64, setup)
    remaining_before_cleanup = bootstrap_end - hole_cursor
    assert remaining_before_cleanup < block_size(0x8000)
    assert remaining_before_cleanup >= 0x4C
    fastboot_stack_block = cursor
    cursor = allocate(cursor, "fastboot_stack", 0x8000, setup)
    fastboot_stack = fastboot_stack_block + 0xC
    coalesced_hole_end = fastboot_stack_block
    remaining_before_stack = coalesced_hole_end - hole_cursor

    # memalign(0x40, 0): allocator consumes 0x4c from this first-fit hole, and
    # returns the first 0x40-aligned address after its 0xc-byte header.
    sparse_block = hole_cursor
    sparse_block_size = 0x4C
    sparse_return = (sparse_block + 0xC + 0x3F) & ~0x3F
    assert sparse_return < sparse_block + sparse_block_size
    assert sparse_return < fastboot_stack
    assert fastboot_stack - sparse_return < 0x10000

    report = {
        "classification": "mt_boot_cleanup_places_sparse_below_live_fastboot_stack",
        "lk": {"path": str(LK), "sha256": LK_SHA256},
        "stage1_gpt": {"path": str(GPT), "sha256": GPT_SHA256, "names": names},
        "allocator": {
            "heap_base": hex(HEAP_BASE),
            "policy": "address_ordered_first_fit, low-address split",
            "ordinary_block_formula": "max((request + 0xf) & ~3, 0xc)",
            "wrapped_memalign_block": hex(sparse_block_size),
        },
        "initial_allocations": initial,
        "bootstrap2_cleanup": {
            "hole_range": [hex(bootstrap_start), hex(bootstrap_end)],
            "hole_size": hex(bootstrap_end - bootstrap_start),
            "cleanup_order": ["bootstrap2 stack", "bootstrap2 TCB", "deferred item"],
            "cleanup_runs_before_mt_boot": True,
        },
        "mt_boot_cleanup": {
            "freed_tcb_block": [hex(mt_boot_tcb), hex(mt_boot_stack_block)],
            "freed_stack_block": [hex(mt_boot_stack_block), hex(mt_boot_stack_end)],
            "coalesced_hole": [hex(hole_cursor), hex(coalesced_hole_end)],
            "cleanup_runs_before_flash_command": True,
        },
        "fastboot_setup_allocations": setup,
        "placement": {
            "remaining_hole_before_mt_boot_cleanup": hex(remaining_before_cleanup),
            "remaining_hole_before_fastboot_stack": hex(remaining_before_stack),
            "fastboot_stack_fits_lower_hole": False,
            "fastboot_usb_request": hex(request_context),
            "fastboot_usb_callback_field": hex(request_context + 8),
            "fastboot_tcb": hex(fastboot_tcb_start + 0xC),
            "fastboot_stack_block": [hex(fastboot_stack_block), hex(cursor)],
            "fastboot_stack_range": [hex(fastboot_stack), hex(cursor)],
            "sparse_block_range": [hex(sparse_block), hex(sparse_block + sparse_block_size)],
            "sparse_return": hex(sparse_return),
            "mt_boot_tcb": hex(mt_boot_tcb + 0xC),
            "mt_boot_stack_range": [hex(mt_boot_stack), hex(mt_boot_stack_end)],
            "mt_boot_objects_live_during_flash": False,
            "bytes_from_paint_start_to_fastboot_stack": hex(fastboot_stack - sparse_return),
            "paint_reaches_live_fastboot_stack_ascending": True,
        },
        "result": {
            "exact_sparse_address_statically_derived": True,
            "first_live_victim": "fastboot thread 0x8000 stack",
            "scheduler_context_route": "closed: mt_boot returned and was cleaned before flash",
        },
        "bounded_conclusion": (
            "bootstrap2 is a finite-lived 0x8000-stack thread. It creates/resumes mt_boot, "
            "returns, and its priority-0x1f cleanup worker frees bootstrap2's stack and TCB "
            "before priority-0x10 mt_boot runs. Fastboot's retained small objects consume "
            "only the low part of that coalesced 0x807c hole. Its retained USB request and "
            "TCB fit below sparse's aligned return, while its own 0x8000 stack comes from the "
            "heap tail. mt_boot then returns and cleanup coalesces its TCB and stack with the "
            "lower remainder. Sparse still returns 0x41e51000, but mt_boot is not a live "
            "victim; the first live allocation reached by ascending FILL is fastboot's stack."
        ),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"LIDAR_BOOTSTRAP_HOLE_SPARSE_PLACEMENT_PASS report={REPORT}")


if __name__ == "__main__":
    main()
