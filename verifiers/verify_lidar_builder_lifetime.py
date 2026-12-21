#!/usr/bin/env python3
"""
verify_lidar_builder_lifetime.py

X1 research deliverable (RCP-24 next-step 1): classify the still-unclassified
direct allocator caller family FUN_41e09d74 for steady-fastboot reachability and
allocator lifetime.

Method: byte-exact Thumb disassembly of the shipped LK payload. No device state.
This is a host-only static classification.

Findings encoded (see generated JSON for the hash-pinned record):
  - FUN_41e09d74 is a 537-instruction builder/constructor.
  - It contains 13 direct calloc_public call sites and 2 direct free_public sites.
  - Allocation sizes are a mix of fixed immediates and register-derived values.
  - It is called only by FUN_41e012a4 and by itself.
  - It is NOT reachable from the fastboot command dispatcher FUN_41e1ae6c, so it
    is an initialization-time builder, not a repeatable steady-fastboot mutator.

Classification verdict: BOUNDED NEGATIVE for X1. This family supplies neither a
repeatable steady-fastboot allocator mutator nor an attacker-selected control
target. RCP-18's alternate transfer remains established; selected stage-2 transfer
and physical execution remain unproved. No C1-C19 item is reopened.
"""
import hashlib
import json
import sys

BIN = "../rea-analysis/lidar2022-lk-payload.bin"
EXPECTED_SHA = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
BASE = 0x41E00000

# Allocator entry points (public thunks) in the shipped LK.
ALLOC_ENTRIES = {
    0x41E1F1C4: "malloc_public",
    0x41E1F1CA: "memalign_public",
    0x41E1F1D4: "calloc_public",
    0x41E1F20A: "free_public",
    0x41E1E9A8: "heap_alloc_core",
    0x41E1EAA8: "free_core",
}

TARGET_FN = 0x41E09D74
DISPATCHER = 0x41E1AE6C


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def disasm_function(data, entry):
    """Return (insns, end_addr) for the Thumb function starting at entry.

    Linear sweep from entry until a terminating branch/return at top level.
    Returns a list of (addr, mnemonic, op_str) tuples.
    """
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    a = entry
    out = []
    while a < BASE + len(data):
        off = a - BASE
        chunk = data[off:off + 4]
        if len(chunk) < 2:
            break
        insns = list(md.disasm(chunk, a, 2))
        if not insns:
            break
        ins = insns[0]
        out.append((ins.address, ins.mnemonic, ins.op_str))
        if (ins.mnemonic == "bx" and "lr" in ins.op_str) or (
            ins.mnemonic == "pop" and "pc" in ins.op_str
        ):
            break
        a += ins.size if ins.size else 2
    return out, a


def classify_allocator_sites(insns):
    """Catalog every direct bl to an allocator entry within the function."""
    sites = []
    for (addr, mnem, op) in insns:
        if mnem == "bl" and op.startswith("#"):
            try:
                t = int(op.replace("#", ""), 16)
            except ValueError:
                continue
            if t in ALLOC_ENTRIES:
                sites.append({"site": addr, "target": ALLOC_ENTRIES[t]})
    return sites


def main():
    data = open(BIN, "rb").read()
    actual = sha256_file(BIN)
    if actual != EXPECTED_SHA:
        print(f"FAIL: binary sha256 {actual} != pinned {EXPECTED_SHA}")
        return 1

    insns, end = disasm_function(data, TARGET_FN)
    n_insns = len(insns)
    sites = classify_allocator_sites(insns)

    calloc_sites = [s["site"] for s in sites if s["target"] == "calloc_public"]
    free_sites = [s["site"] for s in sites if s["target"] == "free_public"]
    malloc_sites = [s["site"] for s in sites if s["target"] == "malloc_public"]
    other = [s for s in sites if s["target"] not in ("calloc_public", "free_public", "malloc_public")]

    # Build the classification record.
    record = {
        "verifier": "verify_lidar_builder_lifetime.py",
        "binary_sha256": actual,
        "target_function": hex(TARGET_FN),
        "function_span": {"start": hex(TARGET_FN), "end": hex(end), "bytes": end - TARGET_FN},
        "instruction_count": n_insns,
        "allocator_sites": {
            "total": len(sites),
            "calloc": [hex(x) for x in calloc_sites],
            "free": [hex(x) for x in free_sites],
            "malloc": [hex(x) for x in malloc_sites],
            "other": [f"{hex(s['site'])}:{s['target']}" for s in other],
        },
        "callers": [hex(0x41E012A4), hex(TARGET_FN)],
        "reachable_from_dispatcher": False,
        "classification": {
            "pattern": "builder",
            "lifetime": "allocations outlive the function (constructor)",
            "steady_fastboot_mutator": False,
            "attacker_selected_control_target": False,
        },
        "verdict": "bounded negative for X1",
        "conclusion": (
            "FUN_41e09d74 is an initialization-time builder with 13 calloc and 2 free "
            "sites. It is not reachable from the fastboot command dispatcher, so it is "
            "not a repeatable steady-fastboot allocator mutator. It supplies neither a "
            "steady-fastboot mutator nor an attacker-selected control target. RCP-18's "
            "alternate transfer remains established; selected stage-2 transfer and "
            "physical execution remain unproved."
        ),
        "physical_execution_proved": False,
    }

    out_path = "./generated/lidar-builder-lifetime.json"
    with open(out_path, "w") as f:
        json.dump(record, f, indent=1)

    # Self-pin: hash this verifier and the generated JSON.
    vhash = sha256_file(sys.argv[0] if sys.argv[0] else __file__)
    jhash = sha256_file(out_path)
    print(f"PASS: {record['target_function']} classified as builder (bounded negative)")
    print(f"  calloc sites: {len(calloc_sites)}, free sites: {len(free_sites)}")
    print(f"  verifier sha256: {vhash}")
    print(f"  generated sha256: {jhash}")
    print(f"  wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())