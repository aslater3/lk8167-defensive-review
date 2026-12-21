#!/usr/bin/env python3
"""Classify the oem-flags temporary free in the live locked state."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone.arm import ARM_OP_IMM

BASE = 0x41E00000
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OBSERVATION = Path(__file__).with_name("device-runs") / "20261214T111221Z-locked-flags-read" / "observation.json"
OUT = Path(__file__).with_name("generated") / "lidar-locked-flags-free-classification.json"
EXPECTED_LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE : end - BASE]


def s32(blob: bytes, address: int) -> int:
    return struct.unpack_from("<i", blob, address - BASE)[0]


def pic(blob: bytes, pool: int, add_pc: int) -> int:
    return (s32(blob, pool) + add_pc) & 0xFFFFFFFF


def cstring(blob: bytes, address: int) -> str:
    start = address - BASE
    end = blob.index(0, start)
    return blob[start:end].decode("ascii")


def allocator_block_size(request: int) -> int:
    return (max(request + 0xC, 0xC) + 3) & ~3


def call(blob: bytes, site: int, target: int) -> dict[str, str]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    raw = cut(blob, site, site + 4)
    decoded = list(md.disasm(raw, site, count=1))
    assert len(decoded) == 1
    insn = decoded[0]
    assert insn.mnemonic in ("bl", "blx", "b.w") and insn.size == 4
    assert len(insn.operands) == 1 and insn.operands[0].type == ARM_OP_IMM
    assert (insn.operands[0].imm & ~1) == target
    return {"site": hex(site), "target": hex(target), "bytes": raw.hex()}


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == EXPECTED_LK_SHA256

    # Recovered function 0x41e1d714 is the `oem flags` parser. Pin its syntax and
    # locked-state diagnostic directly from PIC literals.
    syntax = {
        "short_fos": cstring(blob, pic(blob, 0x41E1DC4C, 0x41E1D796)),
        "long_fos": cstring(blob, pic(blob, 0x41E1DC50, 0x41E1D7B2)),
        "short_dev": cstring(blob, pic(blob, 0x41E1DC58, 0x41E1D7EA)),
        "short_usr": cstring(blob, pic(blob, 0x41E1DC64, 0x41E1D83E)),
        "print": cstring(blob, pic(blob, 0x41E1DC70, 0x41E1D8FC)),
        "help": cstring(blob, pic(blob, 0x41E1DC7C, 0x41E1D960)),
        "restriction": cstring(blob, pic(blob, 0x41E1DC98, 0x41E1DAA4)),
        "query_format": cstring(blob, pic(blob, 0x41E1DCB0, 0x41E1DB56)),
    }
    assert syntax == {
        "short_fos": "f:",
        "long_fos": "fos:",
        "short_dev": "d:",
        "short_usr": "u:",
        "print": "print",
        "help": "help",
        "restriction": "oem flags command is restricted on locked hw",
        "query_format": "%s is 0x%llx\n",
    }

    # The print path first asks the formatter for the required size with a NULL
    # destination, allocates exactly that request, formats, prints, then frees it.
    sequence = cut(blob, 0x41E1DB16, 0x41E1DB46)
    assert sequence.hex() == (
        "012c15d100221346fff719fc834601f04efb054649462a465b464046fff70ffc"
        "5d482946784400f04cfe284601f062fb"
    )
    formatter_size_call = call(blob, 0x41E1DB1E, 0x41E1D354)
    malloc_call = call(blob, 0x41E1DB24, 0x41E1F1C4)
    formatter_write_call = call(blob, 0x41E1DB32, 0x41E1D354)
    free_call = call(blob, 0x41E1DB42, 0x41E1F20A)

    table = pic(blob, 0x41E1D414, 0x41E1D380)
    assert table == 0x41E33740
    first_name_pointer = struct.unpack_from("<I", blob, table - BASE)[0]
    zero_name = cstring(blob, first_name_pointer)
    assert zero_name == "FOS_FLAGS_NONE"
    request = len(zero_name) + 1
    block = allocator_block_size(request)
    assert request == 0xF
    assert block == 0x1C
    assert block < 0x4C

    observation = json.loads(OBSERVATION.read_text())
    assert observation["target"] == {
        "serial": "<serial>",
        "product": "LIDAR",
        "unlock_status": False,
    }
    query_results = [
        op["result"] for op in observation["operations"]
        if op["classification"].startswith("read-only flag query")
    ]
    assert len(query_results) >= 5
    assert all("usr_flags is 0x0" in result and "OKAY" in result for result in query_results)

    report = {
        "lk_sha256": EXPECTED_LK_SHA256,
        "handler_entry": "0x41e1d714",
        "syntax": syntax,
        "temporary_sequence_bytes": sequence.hex(),
        "formatter_size_call": formatter_size_call,
        "malloc_call": malloc_call,
        "formatter_write_call": formatter_write_call,
        "free_call": free_call,
        "zero_value_name": zero_name,
        "zero_value_request": request,
        "zero_value_allocator_block": block,
        "wrapped_sparse_minimum_block": 0x4C,
        "physical_observation": str(OBSERVATION.relative_to(Path(__file__).parent)),
        "classification": "live_locked_but_too_small",
        "bounded_conclusion": (
            "The locked-reachable oem-flags print path allocates and frees a transient "
            "formatter buffer. Exact-unit reads consistently observed usr_flags=0. For "
            "the zero value, the formatter request is 0xf and the allocator block is "
            "0x1c, below wrapped sparse memalign's 0x4c minimum. This site cannot place "
            "the sparse scratch buffer in the observed locked state."
        ),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_LOCKED_FLAGS_FREE_CLASSIFICATION_VERIFY_PASS")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
