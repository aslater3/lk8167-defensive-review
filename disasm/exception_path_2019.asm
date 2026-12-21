; OCTAVE 2019 exception path (lk-20190622.img payload)
; trampoline table (ARM) + 4 Thumb handlers (call shared dispatcher)

; --- trampolines 0x41e23a50-0x41e23ab0 ---
0x41e23a50: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e23a54: 99 db ff ea  b #0x41e1a8c0
0x41e23a58: 04 f0 1f e5  ldr pc, [pc, #-4]
0x41e23a5c: f5 ac e1 41  strdmi sl, fp, [r1, #0xc5]!
0x41e23a60: 04 f0 1f e5  ldr pc, [pc, #-4]
0x41e23a64: b9 ac e1 41  strhmi sl, [r1, #0xc9]!
0x41e23a68: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e23a6c: 60 db ff ea  b #0x41e1a7f4
0x41e23a70: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e23a74: 41 db ff ea  b #0x41e1a780
0x41e23a78: 04 f0 1f e5  ldr pc, [pc, #-4]
0x41e23a7c: cd ac e1 41  mvnmi sl, sp, asr #25
0x41e23a80: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e23a84: 99 f4 ff ea  b #0x41e20cf0
0x41e23a88: 04 f0 1f e5  ldr pc, [pc, #-4]
0x41e23a8c: 51 b9 e1 41  mvnmi fp, r1, asr sb
0x41e23a90: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e23a94: 80 db ff ea  b #0x41e1a89c
0x41e23a98: 04 f0 1f e5  ldr pc, [pc, #-4]
0x41e23a9c: e1 ac e1 41  mvnmi sl, r1, ror #25
0x41e23aa0: 00 00 20 42  eormi r0, r0, #0
0x41e23aa4: 69 64 6d 65  strbvs r6, [sp, #-0x469]!
0x41e23aa8: 20 64 6f 6e  cdpvs p4, #6, c6, c15, c0, #1
0x41e23aac: 65 00 00 00  andeq r0, r0, r5, rrx
; --- Thumb handlers 0x41e1acb8-0x41e1ad60 ---
0x41e1acb8: 03 4a  ldr r2, [pc, #0xc]
0x41e1acba: 6f f0 03 01  mvn r1, #3
0x41e1acbe: 08 b5  push {r3, lr}
0x41e1acc0: 7a 44  add r2, pc
0x41e1acc2: ff f7 f7 fe  bl #0x41e1aab4
0x41e1acc6: 00 bf  nop 
0x41e1acc8: c0 73  strb r0, [r0, #0xf]
0x41e1acca: 01 00  movs r1, r0
0x41e1accc: 03 4a  ldr r2, [pc, #0xc]
0x41e1acce: 6f f0 03 01  mvn r1, #3
0x41e1acd2: 08 b5  push {r3, lr}
0x41e1acd4: 7a 44  add r2, pc
0x41e1acd6: ff f7 ed fe  bl #0x41e1aab4
0x41e1acda: 00 bf  nop 
0x41e1acdc: c8 73  strb r0, [r1, #0xf]
0x41e1acde: 01 00  movs r1, r0
0x41e1ace0: 03 4a  ldr r2, [pc, #0xc]
0x41e1ace2: 6f f0 07 01  mvn r1, #7
0x41e1ace6: 08 b5  push {r3, lr}
0x41e1ace8: 7a 44  add r2, pc
0x41e1acea: ff f7 e3 fe  bl #0x41e1aab4
0x41e1acee: 00 bf  nop 
0x41e1acf0: ce 73  strb r6, [r1, #0xf]
0x41e1acf2: 01 00  movs r1, r0
0x41e1acf4: 03 4a  ldr r2, [pc, #0xc]
0x41e1acf6: 6f f0 03 01  mvn r1, #3
0x41e1acfa: 08 b5  push {r3, lr}
0x41e1acfc: 7a 44  add r2, pc
0x41e1acfe: ff f7 d9 fe  bl #0x41e1aab4
0x41e1ad02: 00 bf  nop 
0x41e1ad04: cf 73  strb r7, [r1, #0xf]
0x41e1ad06: 01 00  movs r1, r0
0x41e1ad08: 00 f0 1c 03  and r3, r0, #0x1c
0x41e1ad0c: 19 1f  subs r1, r3, #4
0x41e1ad0e: 18 29  cmp r1, #0x18
0x41e1ad10: 03 d8  bhi #0x41e1ad1a
0x41e1ad12: 0f 4a  ldr r2, [pc, #0x3c]
0x41e1ad14: 7a 44  add r2, pc
0x41e1ad16: 52 5c  ldrb r2, [r2, r1]
0x41e1ad18: 00 e0  b #0x41e1ad1c
0x41e1ad1a: 00 22  movs r2, #0
0x41e1ad1c: 00 f0 c0 03  and r3, r0, #0xc0
0x41e1ad20: 4f f0 00 0c  mov.w ip, #0
0x41e1ad24: 80 2b  cmp r3, #0x80
0x41e1ad26: 06 d0  beq #0x41e1ad36
0x41e1ad28: c0 2b  cmp r3, #0xc0
0x41e1ad2a: 07 d0  beq #0x41e1ad3c
0x41e1ad2c: 40 2b  cmp r3, #0x40
0x41e1ad2e: 07 d1  bne #0x41e1ad40
0x41e1ad30: 42 f0 40 02  orr r2, r2, #0x40
0x41e1ad34: 04 e0  b #0x41e1ad40
0x41e1ad36: 42 f0 80 02  orr r2, r2, #0x80
0x41e1ad3a: 01 e0  b #0x41e1ad40
0x41e1ad3c: 42 f0 c0 02  orr r2, r2, #0xc0
0x41e1ad40: c1 01  lsls r1, r0, #7
0x41e1ad42: 42 f4 80 60  orr r0, r2, #0x400
0x41e1ad46: 48 bf  it mi
0x41e1ad48: 4c f4 80 0c  orrmi ip, ip, #0x400000
0x41e1ad4c: 61 46  mov r1, ip
0x41e1ad4e: 70 47  bx lr
0x41e1ad50: d0 73  strb r0, [r2, #0xf]
0x41e1ad52: 01 00  movs r1, r0
0x41e1ad54: 00 21  movs r1, #0
0x41e1ad56: 70 47  bx lr
0x41e1ad58: 38 b5  push {r3, r4, r5, lr}
0x41e1ad5a: 05 46  mov r5, r0
0x41e1ad5c: 14 4b  ldr r3, [pc, #0x50]
0x41e1ad5e: 7b 44  add r3, pc

; --- 2019 dispatcher 0x41e1aab4..0x41e1ac40 (tail = halt call) ---
0x41e1aab4: 70 4b  ldr r3, [pc, #0x1c0]
0x41e1aab6: 04 46  mov r4, r0
0x41e1aab8: 25 6c  ldr r5, [r4, #0x40]
0x41e1aaba: 00 b5  push {lr}
0x41e1aabc: 93 b0  sub sp, #0x4c
0x41e1aabe: 7b 44  add r3, pc
0x41e1aac0: 1b 68  ldr r3, [r3]
0x41e1aac2: 29 44  add r1, r5
0x41e1aac4: 04 f1 2c 05  add.w r5, r4, #0x2c
0x41e1aac8: 18 68  ldr r0, [r3]
0x41e1aaca: 21 64  str r1, [r4, #0x40]
0x41e1aacc: 01 30  adds r0, #1
0x41e1aace: 18 60  str r0, [r3]
0x41e1aad0: 10 46  mov r0, r2
0x41e1aad2: 05 f0 c5 fa  bl #0x41e20060
0x41e1aad6: a1 69  ldr r1, [r4, #0x18]
0x41e1aad8: 04 f1 0c 02  add.w r2, r4, #0xc
0x41e1aadc: 67 48  ldr r0, [pc, #0x19c]
0x41e1aade: 00 91  str r1, [sp]
0x41e1aae0: 78 44  add r0, pc
0x41e1aae2: 0e ca  ldm r2, {r1, r2, r3}
0x41e1aae4: 05 f0 bc fa  bl #0x41e20060
0x41e1aae8: a3 6a  ldr r3, [r4, #0x28]
0x41e1aaea: 04 f1 1c 0c  add.w ip, r4, #0x1c
0x41e1aaee: 64 48  ldr r0, [pc, #0x190]
0x41e1aaf0: 00 93  str r3, [sp]
0x41e1aaf2: 78 44  add r0, pc
0x41e1aaf4: 9c e8 0e 00  ldm.w ip, {r1, r2, r3}
0x41e1aaf8: 05 f0 b2 fa  bl #0x41e20060
0x41e1aafc: a0 6b  ldr r0, [r4, #0x38]
0x41e1aafe: 00 90  str r0, [sp]
0x41e1ab00: 60 48  ldr r0, [pc, #0x180]
0x41e1ab02: 95 e8 0e 00  ldm.w r5, {r1, r2, r3}
0x41e1ab06: 78 44  add r0, pc
0x41e1ab08: 05 f0 aa fa  bl #0x41e20060
0x41e1ab0c: 21 6c  ldr r1, [r4, #0x40]
0x41e1ab0e: 5e 48  ldr r0, [pc, #0x178]
0x41e1ab10: 00 91  str r1, [sp]
0x41e1ab12: 78 44  add r0, pc
0x41e1ab14: e1 6b  ldr r1, [r4, #0x3c]
0x41e1ab16: 62 68  ldr r2, [r4, #4]
0x41e1ab18: a3 68  ldr r3, [r4, #8]
0x41e1ab1a: 05 f0 a1 fa  bl #0x41e20060
0x41e1ab1e: 5b 48  ldr r0, [pc, #0x16c]
0x41e1ab20: 21 68  ldr r1, [r4]
0x41e1ab22: 78 44  add r0, pc
0x41e1ab24: 05 f0 9c fa  bl #0x41e20060
0x41e1ab28: 15 ee 10 2f  mrc p15, #0, r2, c5, c0, #0
0x41e1ab2c: 16 ee 10 3f  mrc p15, #0, r3, c6, c0, #0
0x41e1ab30: 57 48  ldr r0, [pc, #0x15c]
0x41e1ab32: 21 68  ldr r1, [r4]
0x41e1ab34: 57 4d  ldr r5, [pc, #0x15c]
0x41e1ab36: 78 44  add r0, pc
0x41e1ab38: 05 f0 92 fa  bl #0x41e20060
0x41e1ab3c: 06 a8  add r0, sp, #0x18
0x41e1ab3e: 7d 44  add r5, pc
0x41e1ab40: ff f7 0e ed  blx #0x41e1a560
0x41e1ab44: 22 68  ldr r2, [r4]
0x41e1ab46: 07 98  ldr r0, [sp, #0x1c]
0x41e1ab48: 02 f0 1f 03  and r3, r2, #0x1f
0x41e1ab4c: 52 4a  ldr r2, [pc, #0x148]
0x41e1ab4e: 11 2b  cmp r3, #0x11
0x41e1ab50: 00 90  str r0, [sp]
0x41e1ab52: 0c bf  ite eq
0x41e1ab54: 2a 21  moveq r1, #0x2a
0x41e1ab56: 20 21  movne r1, #0x20
0x41e1ab58: 28 46  mov r0, r5
0x41e1ab5a: 7a 44  add r2, pc
0x41e1ab5c: 06 9b  ldr r3, [sp, #0x18]
0x41e1ab5e: 05 f0 7f fa  bl #0x41e20060
0x41e1ab62: 21 68  ldr r1, [r4]
0x41e1ab64: 28 46  mov r0, r5
0x41e1ab66: 09 9b  ldr r3, [sp, #0x24]
0x41e1ab68: 01 f0 1f 02  and r2, r1, #0x1f
0x41e1ab6c: 12 2a  cmp r2, #0x12
0x41e1ab6e: 4b 4a  ldr r2, [pc, #0x12c]
0x41e1ab70: 0c bf  ite eq
0x41e1ab72: 2a 21  moveq r1, #0x2a
0x41e1ab74: 20 21  movne r1, #0x20
0x41e1ab76: 00 93  str r3, [sp]
0x41e1ab78: 7a 44  add r2, pc
0x41e1ab7a: 08 9b  ldr r3, [sp, #0x20]
0x41e1ab7c: 05 f0 70 fa  bl #0x41e20060
0x41e1ab80: 0b 9a  ldr r2, [sp, #0x2c]
0x41e1ab82: 20 68  ldr r0, [r4]
0x41e1ab84: 0a 9b  ldr r3, [sp, #0x28]
0x41e1ab86: 00 92  str r2, [sp]
0x41e1ab88: 45 4a  ldr r2, [pc, #0x114]
0x41e1ab8a: 00 f0 1f 01  and r1, r0, #0x1f
0x41e1ab8e: 13 29  cmp r1, #0x13
0x41e1ab90: 28 46  mov r0, r5
0x41e1ab92: 0c bf  ite eq
0x41e1ab94: 2a 21  moveq r1, #0x2a
0x41e1ab96: 20 21  movne r1, #0x20
0x41e1ab98: 7a 44  add r2, pc
0x41e1ab9a: 05 f0 61 fa  bl #0x41e20060
0x41e1ab9e: 23 68  ldr r3, [r4]
0x41e1aba0: 0d 99  ldr r1, [sp, #0x34]
0x41e1aba2: 40 4a  ldr r2, [pc, #0x100]
0x41e1aba4: 03 f0 1f 00  and r0, r3, #0x1f
0x41e1aba8: 0c 9b  ldr r3, [sp, #0x30]
0x41e1abaa: 17 28  cmp r0, #0x17
0x41e1abac: 00 91  str r1, [sp]
0x41e1abae: 28 46  mov r0, r5
0x41e1abb0: 0c bf  ite eq
0x41e1abb2: 2a 21  moveq r1, #0x2a
0x41e1abb4: 20 21  movne r1, #0x20
0x41e1abb6: 7a 44  add r2, pc
0x41e1abb8: 05 f0 52 fa  bl #0x41e20060
0x41e1abbc: 22 68  ldr r2, [r4]
0x41e1abbe: 0f 98  ldr r0, [sp, #0x3c]
0x41e1abc0: 02 f0 1f 03  and r3, r2, #0x1f
0x41e1abc4: 38 4a  ldr r2, [pc, #0xe0]
0x41e1abc6: 1b 2b  cmp r3, #0x1b
0x41e1abc8: 00 90  str r0, [sp]
0x41e1abca: 0c bf  ite eq
0x41e1abcc: 2a 21  moveq r1, #0x2a
0x41e1abce: 20 21  movne r1, #0x20
0x41e1abd0: 28 46  mov r0, r5
0x41e1abd2: 7a 44  add r2, pc
0x41e1abd4: 0e 9b  ldr r3, [sp, #0x38]
0x41e1abd6: 05 f0 43 fa  bl #0x41e20060
0x41e1abda: 21 68  ldr r1, [r4]
0x41e1abdc: 28 46  mov r0, r5
0x41e1abde: 11 9b  ldr r3, [sp, #0x44]
0x41e1abe0: 01 f0 1f 02  and r2, r1, #0x1f
0x41e1abe4: 1f 2a  cmp r2, #0x1f
0x41e1abe6: 31 4a  ldr r2, [pc, #0xc4]
0x41e1abe8: 00 93  str r3, [sp]
0x41e1abea: 0c bf  ite eq
0x41e1abec: 2a 21  moveq r1, #0x2a
0x41e1abee: 20 21  movne r1, #0x20
0x41e1abf0: 10 9b  ldr r3, [sp, #0x40]
0x41e1abf2: 7a 44  add r2, pc
0x41e1abf4: 05 f0 34 fa  bl #0x41e20060
0x41e1abf8: 25 68  ldr r5, [r4]
0x41e1abfa: 05 f0 1f 0c  and ip, r5, #0x1f
0x41e1abfe: ac f1 11 00  sub.w r0, ip, #0x11
0x41e1ac02: 0e 28  cmp r0, #0xe
0x41e1ac04: 13 d8  bhi #0x41e1ac2e
0x41e1ac06: df e8 00 f0  tbb [pc, r0]
0x41e1ac0a: 08 0a  lsrs r0, r1, #8
0x41e1ac0c: 0c 12  asrs r4, r1, #8
0x41e1ac0e: 12 12  asrs r2, r2, #8
0x41e1ac10: 12 12  asrs r2, r2, #8
0x41e1ac12: 12 12  asrs r2, r2, #8
0x41e1ac14: 0e 12  asrs r6, r1, #8
0x41e1ac16: 12 12  asrs r2, r2, #8
0x41e1ac18: 10 00  movs r0, r2
0x41e1ac1a: 06 9d  ldr r5, [sp, #0x18]
0x41e1ac1c: 08 e0  b #0x41e1ac30
0x41e1ac1e: 08 9d  ldr r5, [sp, #0x20]
0x41e1ac20: 06 e0  b #0x41e1ac30
0x41e1ac22: 0a 9d  ldr r5, [sp, #0x28]
0x41e1ac24: 04 e0  b #0x41e1ac30
0x41e1ac26: 0e 9d  ldr r5, [sp, #0x38]
0x41e1ac28: 02 e0  b #0x41e1ac30
0x41e1ac2a: 10 9d  ldr r5, [sp, #0x40]
0x41e1ac2c: 00 e0  b #0x41e1ac30
0x41e1ac2e: 00 25  movs r5, #0
0x41e1ac30: 20 6c  ldr r0, [r4, #0x40]
0x41e1ac32: 30 f8 02 4c  ldrh r4, [r0, #-0x2]
0x41e1ac36: 30 f8 08 1c  ldrh r1, [r0, #-0x8]
0x41e1ac3a: 30 f8 06 2c  ldrh r2, [r0, #-0x6]

; --- 2019 dispatcher continued 0x41e1ac3a..0x41e1acb8 ---
0x41e1ac3a: 30 f8 06 2c  ldrh r2, [r0, #-0x6]
0x41e1ac3e: 30 f8 04 3c  ldrh r3, [r0, #-0x4]
0x41e1ac42: 00 94  str r4, [sp]
0x41e1ac44: 04 88  ldrh r4, [r0]
0x41e1ac46: 01 94  str r4, [sp, #4]
0x41e1ac48: 44 88  ldrh r4, [r0, #2]
0x41e1ac4a: 02 94  str r4, [sp, #8]
0x41e1ac4c: 84 88  ldrh r4, [r0, #4]
0x41e1ac4e: 03 94  str r4, [sp, #0xc]
0x41e1ac50: c4 88  ldrh r4, [r0, #6]
0x41e1ac52: 04 94  str r4, [sp, #0x10]
0x41e1ac54: 00 89  ldrh r0, [r0, #8]
0x41e1ac56: 05 90  str r0, [sp, #0x14]
0x41e1ac58: 15 48  ldr r0, [pc, #0x54]
0x41e1ac5a: 78 44  add r0, pc
0x41e1ac5c: 05 f0 00 fa  bl #0x41e20060
0x41e1ac60: 45 b1  cbz r5, #0x41e1ac74
0x41e1ac62: 14 48  ldr r0, [pc, #0x50]
0x41e1ac64: 29 46  mov r1, r5
0x41e1ac66: 78 44  add r0, pc
0x41e1ac68: 05 f0 fa f9  bl #0x41e20060
0x41e1ac6c: 28 46  mov r0, r5
0x41e1ac6e: 80 21  movs r1, #0x80
0x41e1ac70: 05 f0 4e fa  bl #0x41e20110
0x41e1ac74: 05 f0 da f9  bl #0x41e2002c
0x41e1ac78: 2e cc  ldm r4!, {r1, r2, r3, r5}
0x41e1ac7a: 01 00  movs r1, r0
0x41e1ac7c: 3c 74  strb r4, [r7, #0x10]
0x41e1ac7e: 01 00  movs r1, r0
0x41e1ac80: 57 74  strb r7, [r2, #0x11]
0x41e1ac82: 01 00  movs r1, r0
0x41e1ac84: 70 74  strb r0, [r6, #0x11]
0x41e1ac86: 01 00  movs r1, r0
0x41e1ac88: 91 74  strb r1, [r2, #0x12]
0x41e1ac8a: 01 00  movs r1, r0
0x41e1ac8c: ae 74  strb r6, [r5, #0x12]
0x41e1ac8e: 01 00  movs r1, r0
0x41e1ac90: a7 74  strb r7, [r4, #0x12]
0x41e1ac92: 01 00  movs r1, r0
0x41e1ac94: c4 74  strb r4, [r0, #0x13]
0x41e1ac96: 01 00  movs r1, r0
0x41e1ac98: c4 74  strb r4, [r0, #0x13]
0x41e1ac9a: 01 00  movs r1, r0
0x41e1ac9c: aa 74  strb r2, [r5, #0x12]
0x41e1ac9e: 01 00  movs r1, r0
0x41e1aca0: 8e 74  strb r6, [r1, #0x12]
0x41e1aca2: 01 00  movs r1, r0
0x41e1aca4: 74 74  strb r4, [r6, #0x11]
0x41e1aca6: 01 00  movs r1, r0
0x41e1aca8: 54 00  lsls r4, r2, #1
0x41e1acaa: 01 00  movs r1, r0
0x41e1acac: 29 42  tst r1, r5
0x41e1acae: 01 00  movs r1, r0
0x41e1acb0: d4 73  strb r4, [r2, #0xf]
0x41e1acb2: 01 00  movs r1, r0
0x41e1acb4: fe 73  strb r6, [r7, #0xf]
0x41e1acb6: 01 00  movs r1, r0

; --- 2019 halt routine 0x41e2002c ---
0x41e2002c: 06 4a  ldr r2, [pc, #0x18]
0x41e2002e: 08 b5  push {r3, lr}
0x41e20030: 7a 44  add r2, pc
0x41e20032: 12 68  ldr r2, [r2]
0x41e20034: 13 68  ldr r3, [r2]
0x41e20036: 01 33  adds r3, #1
0x41e20038: 01 2b  cmp r3, #1
0x41e2003a: 13 60  str r3, [r2]
0x41e2003c: 01 d1  bne #0x41e20042
0x41e2003e: fa f7 e2 eb  blx #0x41e1a804
0x41e20042: f1 f7 65 fa  bl #0x41e11510
0x41e20046: 00 bf  nop 
0x41e20048: bc 76  strb r4, [r7, #0x1a]
0x41e2004a: 01 00  movs r1, r0
0x41e2004c: 10 b5  push {r4, lr}
0x41e2004e: 44 1e  subs r4, r0, #1
0x41e20050: 14 f8 01 0f  ldrb r0, [r4, #1]!
0x41e20054: 10 b1  cbz r0, #0x41e2005c
