# Product oracle v4: scheduler queue repair

## Root cause isolated in the modeled successful v3 path

The broad FILL paints the selected `mt_boot` runqueue node. The tick path then
enqueues the interrupted fastboot thread and the stock scheduler selects the
painted tail. During unlink, stock instructions at `0x41e19ff4..0x41e1a00e`:

1. read the painted selected node's `next` as `0x44fff061`;
2. write that value into `fastboot_tcb+0x0c`;
3. write through `0x44fff061+4`, producing the known payload-byte clobber;
4. clear the selected node but leave the priority-16 head's `prev` pointing to it.

At Stage-2 entry the exact modeled topology is therefore:

- head `0x41e3b224`: `next=0x41e50f90`, `prev=0x41e5717c`;
- fastboot node `0x41e50f90`: `next=0x44fff061`, `prev=0x41e3b224`;
- selected node `0x41e5717c`: `next=prev=0`;
- bitmap bit 16 remains set.

V3 restored the current-thread pointer and returned to fastboot without repairing
this topology. A subsequent stock timer tick reaches scheduler instruction
`0x41e1a008`, dereferences address `0x4`, and faults in the exact-path model.
That is a concrete sufficient explanation for mutation-without-observation:
Stage-2 may write `LIDAT`, then the next tick wedges LK before fastboot can reply;
the watchdog later resets RAM to `LIDAR`.

This does not prove that physical v3 reached Stage-2. Missed scheduling followed
by the malformed FILL's eventual abort remains an alternative physical reset
path. It does identify a deterministic reboot cause in the previously claimed
successful v3 return path.

## V4 repair

`stage2_product_oracle_v4.S` validates the exact damaged topology before any
scheduler repair store. On a match it:

1. restores the interrupted fastboot TCB as current and running;
2. self-links the priority queue head;
3. clears both fastboot node links and the priority bitmap bit;
4. redirects the interrupted FILL to the stock parser error path;
5. writes only the retained product byte (`R` to `T` in positive);
6. switches directly back to the interrupted frame.

A mismatch enters a local IRQ-disabled loop instead of following attacker-painted
pointers or performing guessed writes.

## Evidence boundary

The verifier demonstrates the v3 next-tick fault and v4 queue repair, repeated
timer-tick survival, matched `LIDAR`/`LIDAT` discrimination, and stock product
publication in a conditional exact-path Unicorn model. USB IRQ delivery, live
scheduler eligibility, and physical Stage-2 entry remain unmeasured. No device
operation is authorized by these host results.
