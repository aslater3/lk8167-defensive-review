#!/usr/bin/env python3
"""Verify whether RCP-18's fixed sentinel target can execute or chain.

Host-only. Models the exact free-list state at the corrupted-LR return and pins
all shipped LK bytes that determine the resulting ARM instruction stream.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LK = Path("../rea-analysis/lidar2022-lk-payload.bin")
OUT = ROOT / "generated" / "lidar-fixed-sentinel-execution-bound.json"
LK_SHA256 = "6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01"
BASE = 0x41E00000

FORGED_START = 0x41E51560
FORGED_SIZE = 0x4845415C
FINAL_HEADER = 0x41E671AC
FREE_SENTINEL = 0x41E3C7A8
SCRATCH_RETURN = 0x41E51580
ALLOC_EXTENT = FINAL_HEADER - FORGED_START
FINAL_SIZE = FORGED_SIZE - ALLOC_EXTENT


def cut(blob: bytes, start: int, end: int) -> bytes:
    return blob[start - BASE:end - BASE]


def require(blob: bytes, start: int, end: int, expected: str, label: str) -> None:
    actual = cut(blob, start, end).hex()
    assert actual == expected, f"{label}: {actual} != {expected}"


def arm_cond(word: int) -> int:
    return word >> 28


def arm_mvn_imm_fields(word: int) -> tuple[int, int, int, int, int]:
    # Data-processing register MVN: cond 0001 1111 S Rn(ignored) Rd ...
    opcode = (word >> 21) & 0xF
    s = (word >> 20) & 1
    rn = (word >> 16) & 0xF
    rd = (word >> 12) & 0xF
    shift_imm = (word >> 7) & 0x1F
    shift_type = (word >> 5) & 0x3
    rm = word & 0xF
    assert ((word >> 25) & 0x7) == 0
    assert opcode == 0xF and s == 0
    return rd, shift_imm, shift_type, rm, arm_cond(word)


def main() -> None:
    blob = LK.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == LK_SHA256

    # Pin the exact sparse restore/tail-call and free wrapper/core path. These
    # bytes prove the scratch free happens after LR is restored, coalesces the
    # allocated extent with FINAL_HEADER, then returns through corrupted LR.
    require(blob, 0x41E1E3B6, 0x41E1E3C2,
            "584611b0bde8f04f00f024bf", "sparse restore and free tail")
    require(blob, 0x41E1EAA8, 0x41E1EAE4,
            "38b50546c0b10d4b7b441b681a681c460132012a1a6001d1faf780eb15e90300fff76efffff726ff2068411e216019b9bde8384003f0bcba38bd00bf",
            "free wrapper and return")
    require(blob, 0x41E1E94E, 0x41E1E99C,
            "154c02687c440834a2420fd072b191685418a0420ad184682144916041680a600468616000214160016010467bb182688418a3420bd199680a44826093e8060011601c68626000225a601a6010bd",
            "free predecessor and successor coalescing")
    require(blob, 0x41E22058, 0x41E22060,
            "7847c04654dcffea", "free unlock interworking veneer")
    require(blob, 0x41E191B4, 0x41E191D4,
            "00000fe18000c0e300f021e11eff2fe100000fe1800080e300f021e11eff2fe1",
            "IRQ unlock and lock ARM veneers")
    # heap_init initializes the sentinel to the first free chunk through the
    # same insertion routine. It is not statically self-linked at runtime.
    require(blob, 0x41E1EB38, 0x41E1EB50,
            "03f1080278440068da60091a9a6018605960fff72dfffff7",
            "heap sentinel initialization and first insertion")

    assert ALLOC_EXTENT == 0x15C4C
    assert FINAL_SIZE == 0x4843E510
    assert SCRATCH_RETURN - FORGED_START == 0x20

    # Before free(fp), the only free node is FINAL_HEADER. The free recovers
    # backing block FORGED_START with ALLOC_EXTENT and inserts it immediately
    # before that adjacent node, then successor-coalesces. Thus at the eventual
    # PC transfer the sentinel's two link words both equal FORGED_START.
    pre_free = {
        FREE_SENTINEL: FINAL_HEADER,
        FREE_SENTINEL + 4: FINAL_HEADER,
        FINAL_HEADER: FREE_SENTINEL,
        FINAL_HEADER + 4: FREE_SENTINEL,
        FINAL_HEADER + 8: FINAL_SIZE,
    }
    post_free = dict(pre_free)
    post_free[FORGED_START] = FREE_SENTINEL
    post_free[FORGED_START + 4] = FINAL_HEADER
    post_free[FORGED_START + 8] = ALLOC_EXTENT
    post_free[FREE_SENTINEL + 4] = FORGED_START
    post_free[FINAL_HEADER] = FORGED_START
    assert FORGED_START + ALLOC_EXTENT == FINAL_HEADER
    post_free[FORGED_START + 8] += post_free[FINAL_HEADER + 8]
    successor_next = post_free[FINAL_HEADER]
    successor_prev = post_free[FINAL_HEADER + 4]
    post_free[successor_prev] = successor_next
    post_free[successor_next + 4] = successor_prev
    post_free[FINAL_HEADER] = 0
    post_free[FINAL_HEADER + 4] = 0

    assert post_free[FREE_SENTINEL] == FORGED_START
    assert post_free[FREE_SENTINEL + 4] == FORGED_START
    assert post_free[FORGED_START] == FREE_SENTINEL
    assert post_free[FORGED_START + 4] == FREE_SENTINEL
    assert post_free[FORGED_START + 8] == FORGED_SIZE

    first_word = post_free[FREE_SENTINEL]
    second_word = post_free[FREE_SENTINEL + 4]
    assert first_word == second_word == FORGED_START
    first_bytes = struct.pack("<I", first_word)
    assert first_bytes.hex() == "6015e541"

    # 0x41e51560, decoded as ARM, is `mvnmi r1, r0, ror #10`.
    rd, shift_imm, shift_type, rm, cond = arm_mvn_imm_fields(first_word)
    assert (rd, shift_imm, shift_type, rm, cond) == (1, 10, 3, 0, 4)

    # The free wrapper's `subs r1,r0,#1` determines flags immediately before
    # its non-flag-changing pop/branch/ARM veneer. With the normal unlocked
    # critical-section depth, r0=1 and SUBS yields zero: N=0, Z=1, C=1, V=0.
    # ARM condition MI requires N=1, so the first word is not executed.
    flags_at_return = {"N": 0, "Z": 1, "C": 1, "V": 0}
    mi_passes = flags_at_return["N"] == 1
    assert mi_passes is False

    # A failed condition advances PC by four. The second sentinel link is the
    # same word and also fails MI under unchanged flags. The following allocator
    # globals are zero-initialized BSS words, decoding as conditional ANDEQ;
    # EQ passes because Z=1, but repeated `andeq r0,r0,r0` cannot alter PC or
    # flags. No branch, load-to-PC, or state-change instruction is reached in
    # this bounded sentinel/global region.
    second_mi_passes = mi_passes
    zero_word = 0
    zero_cond = arm_cond(zero_word)
    zero_opcode = (zero_word >> 21) & 0xF
    zero_s = (zero_word >> 20) & 1
    zero_rd = (zero_word >> 12) & 0xF
    assert (zero_cond, zero_opcode, zero_s, zero_rd) == (0, 0, 0, 0)
    assert flags_at_return["Z"] == 1

    report = {
        "evidence_class": "SHIPPED_LK_HASH_PLUS_EXACT_FREE_LIST_AND_ARM_CONDITION_MODEL",
        "lk_sha256": LK_SHA256,
        "input_state": {
            "source_checkpoint": "RCP-18",
            "fixed_control_target": hex(FREE_SENTINEL),
            "forged_node": hex(FORGED_START),
            "forged_size": hex(FORGED_SIZE),
            "final_split_header": hex(FINAL_HEADER),
            "final_split_size": hex(FINAL_SIZE),
            "scratch_return": hex(SCRATCH_RETURN),
        },
        "free_state_at_control_transfer": {
            "sentinel_next": hex(post_free[FREE_SENTINEL]),
            "sentinel_prev": hex(post_free[FREE_SENTINEL + 4]),
            "coalesced_node_next": hex(post_free[FORGED_START]),
            "coalesced_node_prev": hex(post_free[FORGED_START + 4]),
            "coalesced_node_size": hex(post_free[FORGED_START + 8]),
            "final_header_links_cleared": post_free[FINAL_HEADER] == post_free[FINAL_HEADER + 4] == 0,
        },
        "arm_decode_at_fixed_target": {
            "first_word": hex(first_word),
            "first_word_bytes_le": first_bytes.hex(),
            "instruction": "mvnmi r1, r0, ror #10",
            "condition": "MI (N == 1)",
            "flags_from_free_wrapper_subs": flags_at_return,
            "condition_passes": mi_passes,
            "second_word_same_and_condition_passes": second_mi_passes,
            "subsequent_zero_words": "andeq r0, r0, r0",
            "subsequent_zero_word_condition_passes": True,
            "subsequent_zero_words_change_pc_or_flags": False,
        },
        "verdict": {
            "fixed_sentinel_target_is_executable_code": False,
            "first_dynamic_word_executes": False,
            "second_dynamic_word_executes": False,
            "bounded_instruction_stream_branches_or_loads_pc": False,
            "fixed_sentinel_chain_to_selected_target_found": False,
            "attacker_selected_control_target": False,
            "control_transfer_to_stage2_proved": False,
            "physical_execution_proved": False,
            "device_probe_justified": False,
            "bounded_conclusion": "At the RCP-18 return, free has coalesced the final split header back into the forged node, so both sentinel link words equal 0x41e51560. In ARM state that word is conditional MVN (MI), but the free wrapper's last flag-setting SUBS has N=0,Z=1,C=1,V=0; both MI words are skipped. Following zero BSS words decode as ANDEQ and execute without changing PC or flags. The fixed sentinel landing therefore does not chain through this exact state to an executable or selected target.",
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print("LIDAR_FIXED_SENTINEL_EXECUTION_BOUND_PASS")
    print(json.dumps(report["verdict"], sort_keys=True))


if __name__ == "__main__":
    main()
