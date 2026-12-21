.syntax unified
.cpu cortex-a7
.thumb

.equ SCHED_TRAMP,    0x41e22090
.equ MALLOC,         0x41e1f20c
.equ FASTBOOT_INFO,  0x41e1cdb4
.equ FASTBOOT_OKAY,  0x41e1cf9c
.equ FASTBOOT_FAIL,  0x41e1cdf0
.equ TRACE,          0x43810000
.equ TRACE_MAGIC,    0x3244544c
.equ FILL_LIMIT,     0x00010000
.equ FILL_WORD,      0x44494147
.equ IRQ_DISPATCH,   0x41e0fe50
.equ RESTORE_RESUME, 0x41e18f18

/* Replaces only the scheduler tail's final B.W. r0 and r1 already carry the
 * old saved-frame slot and new saved-frame pointer. r2/r3 are not restored by
 * arm_context_switch; r4-r12, SP and LR remain untouched. */
.align 2
.global diag_scheduler_hook
.thumb_func
diag_scheduler_hook:
    ldr     r2, =trace_armed
    ldr     r2, [r2]
    cbz     r2, 1f
    ldr     r2, =TRACE
    ldr     r3, [r2, #12]
    adds    r3, #1
    str     r3, [r2, #12]
    str     r0, [r2, #32]
    str     r1, [r2, #36]
    str     r5, [r2, #40]
    str     r6, [r2, #44]
    mov     r3, sp
    str     r3, [r2, #48]
    mov     r3, lr
    str     r3, [r2, #52]
    ldr     r3, [r1, #32]
    str     r3, [r2, #56]
    ldr     r3, [r1, #36]
    str     r3, [r2, #60]
    ldr     r3, [r1, #40]
    str     r3, [r2, #64]
    ldr     r3, [r2, #24]
    str     r3, [r2, #100]
1:
    ldr     r3, =SCHED_TRAMP + 1
    bx      r3

/* Tail-called from the ARM IRQ entry with r0 pointing at the saved exception
 * frame. r1-r3 are caller-saved and the original dispatcher receives r0
 * unchanged. */
.align 2
.global diag_irq_hook
.thumb_func
diag_irq_hook:
    ldr     r2, =trace_armed
    ldr     r2, [r2]
    cbz     r2, 1f
    ldr     r2, =TRACE
    ldr     r3, [r2, #8]
    adds    r3, #1
    str     r3, [r2, #8]
    str     r0, [r2, #68]
    ldr     r3, [r0, #28]
    str     r3, [r2, #72]
    ldr     r3, [r2, #24]
    str     r3, [r2, #96]
1:
    ldr     r3, =IRQ_DISPATCH + 1
    bx      r3

/* Replaces the locked-reachable stock `oem flags` handler. Bare/`t` returns
 * the trace, `z` clears+arms it, and `f<hex-bytes>` performs one bounded
 * allocator/FILL diagnostic. No registration or initialization allocation. */
.align 2
.global diag_command
.thumb_func
diag_command:
    push    {r4-r8, lr}
    mov     r4, r0
    cmp     r4, #0
    beq.w   trace_reply
skip_space:
    ldrb    r0, [r4]
    cmp     r0, #' '
    bne     dispatch
    adds    r4, #1
    b       skip_space
dispatch:
    cmp     r0, #0
    beq     trace_reply
    cmp     r0, #'t'
    beq     trace_reply
    cmp     r0, #'z'
    beq     reset_reply
    cmp     r0, #'f'
    beq     fill_command
    ldr     r0, =bad_command
    ldr     r3, =FASTBOOT_FAIL + 1
    blx     r3
    pop     {r4-r8, pc}

reset_reply:
    bl      reset_trace
    b       okay_reply

fill_command:
    ldr     r0, =fill_used
    ldr     r1, [r0]
    cmp     r1, #0
    bne.w   fill_already_used
    movs    r1, #1
    str     r1, [r0]
    adds    r4, #1
    movs    r5, #0
    movs    r6, #0
parse_skip:
    ldrb    r0, [r4]
    cmp     r0, #' '
    beq     parse_advance
    cmp     r0, #':'
    bne     parse_prefix
parse_advance:
    adds    r4, #1
    b       parse_skip
parse_prefix:
    cmp     r0, #'0'
    bne     parse_digit
    ldrb    r1, [r4, #1]
    orr     r1, r1, #0x20
    cmp     r1, #'x'
    bne     parse_digit
    adds    r4, #2
parse_digit:
    cmp     r6, #8
    beq     parse_done
    ldrb    r0, [r4]
    cmp     r0, #'0'
    blo     parse_done
    cmp     r0, #'9'
    bhi     parse_alpha
    subs    r0, #'0'
    b       parse_add
parse_alpha:
    orr     r0, r0, #0x20
    cmp     r0, #'a'
    blo     parse_done
    cmp     r0, #'f'
    bhi     parse_done
    subs    r0, #('a' - 10)
parse_add:
    lsls    r5, r5, #4
    orrs    r5, r0
    adds    r4, #1
    adds    r6, #1
    b       parse_digit
parse_done:
    ldr     r0, =FILL_LIMIT
    cmp     r5, r0
    it      hi
    movhi   r5, r0
    bic     r5, r5, #3
    bl      reset_trace
    ldr     r4, =TRACE
    str     r5, [r4, #20]
    movs    r0, #0
    str     r0, [r4, #28]
    mov     r0, r5
    ldr     r3, =MALLOC + 1
    blx     r3
    str     r0, [r4, #16]
    cbz     r0, alloc_failed
    mov     r6, r0
    adds    r7, r6, r5
    ldr     r8, =FILL_WORD
    str     r6, [r4, #24]
fill_loop:
    cmp     r6, r7
    beq     fill_done
    str     r8, [r6], #4
    str     r6, [r4, #24]
    b       fill_loop
fill_done:
    str     r6, [r4, #24]
    movs    r0, #1
    str     r0, [r4, #28]
    b       okay_reply
alloc_failed:
    movs    r0, #2
    str     r0, [r4, #28]
    ldr     r0, =alloc_error
    ldr     r3, =FASTBOOT_FAIL + 1
    blx     r3
    pop     {r4-r8, pc}
fill_already_used:
    ldr     r0, =used_error
    ldr     r3, =FASTBOOT_FAIL + 1
    blx     r3
    pop     {r4-r8, pc}

trace_reply:
    ldr     r0, =trace_armed
    ldr     r0, [r0]
    cbz     r0, trace_unarmed
    ldr     r4, =TRACE
    movs    r5, #28
    ldr     r6, =hex_buffer
trace_word:
    ldr     r7, [r4], #4
    mov     r0, r6
    movs    r2, #8
hex_digit:
    lsrs    r1, r7, #28
    lsls    r7, r7, #4
    cmp     r1, #9
    ite     ls
    addls   r1, #'0'
    addhi   r1, #('a' - 10)
    strb    r1, [r0], #1
    subs    r2, #1
    bne     hex_digit
    movs    r1, #0
    strb    r1, [r0]
    mov     r0, r6
    ldr     r3, =FASTBOOT_INFO + 1
    blx     r3
    subs    r5, #1
    bne     trace_word
okay_reply:
    ldr     r0, =empty
    ldr     r3, =FASTBOOT_OKAY + 1
    blx     r3
    pop     {r4-r8, pc}
trace_unarmed:
    ldr     r0, =unarmed_error
    ldr     r3, =FASTBOOT_FAIL + 1
    blx     r3
    pop     {r4-r8, pc}

.align 2
.thumb_func
reset_trace:
    push    {r4-r6, lr}
    ldr     r4, =trace_armed
    movs    r5, #0
    str     r5, [r4]
    ldr     r4, =TRACE
    movs    r6, #28
clear_trace:
    str     r5, [r4], #4
    subs    r6, #1
    bne     clear_trace
    ldr     r4, =TRACE
    ldr     r5, =TRACE_MAGIC
    str     r5, [r4]
    movs    r5, #2
    str     r5, [r4, #4]
    ldr     r4, =trace_armed
    movs    r5, #1
    str     r5, [r4]
    pop     {r4-r6, pc}

.align 2
trace_armed:
    .word 0
fill_used:
    .word 0
hex_buffer:
    .space 12
empty:
    .asciz ""
bad_command:
    .asciz "diag: use t, z, or f<hex-bytes>"
alloc_error:
    .asciz "diag allocation failed"
unarmed_error:
    .asciz "diag trace not armed"
used_error:
    .asciz "diag fill already used this boot"
.align 2

/* Replaces ARM `mov lr, ip` after the incoming context has been loaded. Only
 * r0/r2/r3 are scratch; r1, r4-r12 and the banked user state stay intact. */
.arm
.align 2
.global diag_restore_hook
diag_restore_hook:
    ldr     r0, =trace_armed
    ldr     r0, [r0]
    cmp     r0, #0
    beq     1f
    ldr     r0, =TRACE
    ldr     r2, [r0, #76]
    add     r2, r2, #1
    str     r2, [r0, #76]
    str     r1, [r0, #80]
    str     ip, [r0, #84]
    add     r2, r1, #44
    str     r2, [r0, #88]
    str     lr, [r0, #92]
    ldr     r2, [r0, #24]
    str     r2, [r0, #104]
1:
    mov     lr, ip
    ldr     r0, =RESTORE_RESUME
    bx      r0
