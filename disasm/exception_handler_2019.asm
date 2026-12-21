; lk-20190622.img 0x41e1a7c0-0x41e1ac40
0x41e1a7c0: fb ff ff 3a  blo #0x41e1a7b4
0x41e1a7c4: 00 00 a0 e3  mov r0, #0
0x41e1a7c8: 9a 0f 07 ee  mcr p15, #0, r0, c7, c10, #4
0x41e1a7cc: 04 00 a0 e1  mov r0, r4
0x41e1a7d0: 05 10 a0 e1  mov r1, r5
0x41e1a7d4: 1e ff 2f e1  bx lr
0x41e1a7d8: 04 e0 2d e5  str lr, [sp, #-4]!
0x41e1a7dc: e7 ff ff eb  bl #0x41e1a780
0x41e1a7e0: 00 00 a0 e3  mov r0, #0
0x41e1a7e4: 15 0f 07 ee  mcr p15, #0, r0, c7, c5, #0
0x41e1a7e8: 04 f0 9d e4  pop {pc}
0x41e1a7ec: ff 03 00 00  strdeq r0, r1, [r0], -pc
0x41e1a7f0: ff 7f 00 00  strdeq r7, r8, [r0], -pc
0x41e1a7f4: 00 00 0f e1  mrs r0, apsr
0x41e1a7f8: 80 00 c0 e3  bic r0, r0, #0x80
0x41e1a7fc: 00 f0 21 e1  msr cpsr_c, r0
0x41e1a800: 1e ff 2f e1  bx lr
0x41e1a804: 00 00 0f e1  mrs r0, apsr
0x41e1a808: 80 00 80 e3  orr r0, r0, #0x80
0x41e1a80c: 00 f0 21 e1  msr cpsr_c, r0
0x41e1a810: 1e ff 2f e1  bx lr
0x41e1a814: 9f cf 90 e1  ldrex ip, [r0]
0x41e1a818: 01 20 8c e0  add r2, ip, r1
0x41e1a81c: 92 3f 80 e1  strex r3, r2, [r0]
0x41e1a820: 00 00 53 e3  cmp r3, #0
0x41e1a824: fa ff ff 1a  bne #0x41e1a814
0x41e1a828: 0c 00 a0 e1  mov r0, ip
0x41e1a82c: 1e ff 2f e1  bx lr
0x41e1a830: 9f cf 90 e1  ldrex ip, [r0]
0x41e1a834: 01 20 0c e0  and r2, ip, r1
0x41e1a838: 92 3f 80 e1  strex r3, r2, [r0]
0x41e1a83c: 00 00 53 e3  cmp r3, #0
0x41e1a840: fa ff ff 1a  bne #0x41e1a830
0x41e1a844: 0c 00 a0 e1  mov r0, ip
0x41e1a848: 1e ff 2f e1  bx lr
0x41e1a84c: 9f cf 90 e1  ldrex ip, [r0]
0x41e1a850: 01 20 8c e1  orr r2, ip, r1
0x41e1a854: 92 3f 80 e1  strex r3, r2, [r0]
0x41e1a858: 00 00 53 e3  cmp r3, #0
0x41e1a85c: fa ff ff 1a  bne #0x41e1a84c
0x41e1a860: 0c 00 a0 e1  mov r0, ip
0x41e1a864: 1e ff 2f e1  bx lr
0x41e1a868: 03 f0 20 e3  wfi 
0x41e1a86c: 1e ff 2f e1  bx lr
0x41e1a870: 10 0f 11 ee  mrc p15, #0, r0, c1, c0, #0
0x41e1a874: 1e ff 2f e1  bx lr
0x41e1a878: 10 0f 01 ee  mcr p15, #0, r0, c1, c0, #0
0x41e1a87c: 1e ff 2f e1  bx lr
0x41e1a880: 30 0f 11 ee  mrc p15, #0, r0, c1, c0, #1
0x41e1a884: 1e ff 2f e1  bx lr
0x41e1a888: 30 0f 01 ee  mcr p15, #0, r0, c1, c0, #1
0x41e1a88c: 1e ff 2f e1  bx lr
0x41e1a890: 00 10 a0 e3  mov r1, #0
0x41e1a894: 02 0f 41 ec  mcrr p15, #0, r0, r1, c2
0x41e1a898: 1e ff 2f e1  bx lr
0x41e1a89c: 10 0f 03 ee  mcr p15, #0, r0, c3, c0, #0
0x41e1a8a0: 1e ff 2f e1  bx lr
0x41e1a8a4: 00 00 a0 e3  mov r0, #0
0x41e1a8a8: 17 0f 08 ee  mcr p15, #0, r0, c8, c7, #0
0x41e1a8ac: 1e ff 2f e1  bx lr
0x41e1a8b0: 01 d0 a0 e1  mov sp, r1
0x41e1a8b4: 10 ff 2f e1  bx r0
0x41e1a8b8: 1e ff 2f e1  bx lr
0x41e1a8bc: 1e ff 2f e1  bx lr
0x41e1a8c0: 1e ff 2f e1  bx lr
0x41e1a8c4: 00 00 a0 e3  mov r0, #0
0x41e1a8c8: 1e ff 2f e1  bx lr
0x41e1a8cc: 01 40 a0 e1  mov r4, r1
0x41e1a8d0: 02 50 a0 e1  mov r5, r2
0x41e1a8d4: 00 f0 a0 e1  mov pc, r0
0x41e1a8d8: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e1a8dc: 0c d0 4d e2  sub sp, sp, #0xc
0x41e1a8e0: 0d 00 a0 e1  mov r0, sp
0x41e1a8e4: 00 10 4f e1  mrs r1, spsr
0x41e1a8e8: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e1a8ec: 61 24 00 ea  b #0x41e23a78
0x41e1a8f0: fe ff ff ea  b #0x41e1a8f0
0x41e1a8f4: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e1a8f8: 0c d0 4d e2  sub sp, sp, #0xc
0x41e1a8fc: 0d 00 a0 e1  mov r0, sp
0x41e1a900: 00 10 4f e1  mrs r1, spsr
0x41e1a904: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e1a908: 54 24 00 ea  b #0x41e23a60
0x41e1a90c: fe ff ff ea  b #0x41e1a90c
0x41e1a910: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e1a914: 0c d0 4d e2  sub sp, sp, #0xc
0x41e1a918: 0d 00 a0 e1  mov r0, sp
0x41e1a91c: 00 10 4f e1  mrs r1, spsr
0x41e1a920: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e1a924: 4b 24 00 ea  b #0x41e23a58
0x41e1a928: fe ff ff ea  b #0x41e1a928
0x41e1a92c: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e1a930: 0c d0 4d e2  sub sp, sp, #0xc
0x41e1a934: 0d 00 a0 e1  mov r0, sp
0x41e1a938: 00 10 4f e1  mrs r1, spsr
0x41e1a93c: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e1a940: 54 24 00 ea  b #0x41e23a98
0x41e1a944: fe ff ff ea  b #0x41e1a944
0x41e1a948: fe ff ff ea  b #0x41e1a948
0x41e1a94c: 70 00 8d e8  stm sp, {r4, r5, r6}
0x41e1a950: 0d 40 a0 e1  mov r4, sp
0x41e1a954: 04 50 4e e2  sub r5, lr, #4
0x41e1a958: 00 60 4f e1  mrs r6, spsr
0x41e1a95c: d3 f0 21 e3  msr cpsr_c, #0xd3
0x41e1a960: 20 00 2d e9  stmdb sp!, {r5}
0x41e1a964: 0f 50 2d e9  push {r0, r1, r2, r3, ip, lr}
0x41e1a968: 40 00 2d e9  stmdb sp!, {r6}
0x41e1a96c: 70 00 94 e8  ldm r4, {r4, r5, r6}
0x41e1a970: 44 10 9f e5  ldr r1, [pc, #0x44]
0x41e1a974: 00 00 91 e5  ldr r0, [r1]
0x41e1a978: 01 00 80 e2  add r0, r0, #1
0x41e1a97c: 00 00 81 e5  str r0, [r1]
0x41e1a980: 0d 00 a0 e1  mov r0, sp
0x41e1a984: 66 da ff fa  blx #0x41e11324
0x41e1a988: 00 00 50 e3  cmp r0, #0
0x41e1a98c: 3d 24 00 1b  blne #0x41e23a88
0x41e1a990: 24 10 9f e5  ldr r1, [pc, #0x24]
0x41e1a994: 00 00 91 e5  ldr r0, [r1]
0x41e1a998: 01 00 40 e2  sub r0, r0, #1
0x41e1a99c: 00 00 81 e5  str r0, [r1]
0x41e1a9a0: 01 00 bd e8  ldm sp!, {r0}
0x41e1a9a4: 00 f0 6f e1  msr spsr_fsxc, r0
0x41e1a9a8: 0f d0 fd e8  ldm sp!, {r0, r1, r2, r3, ip, lr, pc} ^
0x41e1a9ac: 04 e0 4e e2  sub lr, lr, #4
0x41e1a9b0: 0f 50 2d e9  push {r0, r1, r2, r3, ip, lr}
0x41e1a9b4: 66 da ff fa  blx #0x41e11354
0x41e1a9b8: 0f 90 fd e8  ldm sp!, {r0, r1, r2, r3, ip, pc} ^
0x41e1a9bc: 0c 6a e3 41  mvnmi r6, ip, lsl #20
0x41e1a9c0: 01 40 a0 e1  mov r4, r1
0x41e1a9c4: 02 50 a0 e1  mov r5, r2
0x41e1a9c8: 00 60 a0 e1  mov r6, r0
0x41e1a9cc: 01 01 a0 e3  mov r0, #0x40000000
0x41e1a9d0: c0 10 9f e5  ldr r1, [pc, #0xc0]
0x41e1a9d4: 00 00 81 e5  str r0, [r1]
0x41e1a9d8: 50 0f 1c ee  mrc p15, #0, r0, c12, c0, #2
0x41e1a9dc: 01 00 80 e3  orr r0, r0, #1
0x41e1a9e0: 50 0f 0c ee  mcr p15, #0, r0, c12, c0, #2
0x41e1a9e4: 4f f0 7f f5  dsb sy
0x41e1a9e8: 6f f0 7f f5  isb sy
0x41e1a9ec: 50 0f 1c ee  mrc p15, #0, r0, c12, c0, #2
0x41e1a9f0: 02 00 80 e3  orr r0, r0, #2
0x41e1a9f4: 50 0f 0c ee  mcr p15, #0, r0, c12, c0, #2
0x41e1a9f8: 4f f0 7f f5  dsb sy
0x41e1a9fc: 6f f0 7f f5  isb sy
0x41e1aa00: 04 00 a0 e1  mov r0, r4
0x41e1aa04: 05 10 a0 e1  mov r1, r5
0x41e1aa08: 00 20 a0 e1  mov r2, r0
0x41e1aa0c: 03 f0 20 e3  wfi 
0x41e1aa10: fd ff ff ea  b #0x41e1aa0c
0x41e1aa14: 03 40 a0 e1  mov r4, r3
0x41e1aa18: 02 30 a0 e1  mov r3, r2
0x41e1aa1c: 01 20 a0 e1  mov r2, r1
0x41e1aa20: 00 10 a0 e1  mov r1, r0
0x41e1aa24: 70 00 9f e5  ldr r0, [pc, #0x70]
0x41e1aa28: 70 00 60 e1  smc #0
0x41e1aa2c: fe ff ff ea  b #0x41e1aa2c
0x41e1aa30: 02 30 a0 e1  mov r3, r2
0x41e1aa34: 01 20 a0 e1  mov r2, r1
0x41e1aa38: 00 10 a0 e1  mov r1, r0
0x41e1aa3c: 5c 00 9f e5  ldr r0, [pc, #0x5c]
0x41e1aa40: 70 00 60 e1  smc #0
0x41e1aa44: 1e ff 2f e1  bx lr
0x41e1aa48: 03 40 a0 e1  mov r4, r3
0x41e1aa4c: 02 30 a0 e1  mov r3, r2
0x41e1aa50: 01 20 a0 e1  mov r2, r1
0x41e1aa54: 00 10 a0 e1  mov r1, r0
0x41e1aa58: 44 00 9f e5  ldr r0, [pc, #0x44]
0x41e1aa5c: 70 00 60 e1  smc #0
0x41e1aa60: 1e ff 2f e1  bx lr
0x41e1aa64: 3c 00 9f e5  ldr r0, [pc, #0x3c]
0x41e1aa68: 70 00 60 e1  smc #0
0x41e1aa6c: 1e ff 2f e1  bx lr
0x41e1aa70: 34 00 9f e5  ldr r0, [pc, #0x34]
0x41e1aa74: 70 00 60 e1  smc #0
0x41e1aa78: 1e ff 2f e1  bx lr
0x41e1aa7c: 01 20 a0 e1  mov r2, r1
0x41e1aa80: 00 10 a0 e1  mov r1, r0
0x41e1aa84: 24 00 9f e5  ldr r0, [pc, #0x24]
0x41e1aa88: 70 00 60 e1  smc #0
0x41e1aa8c: 1e ff 2f e1  bx lr
0x41e1aa90: 70 00 60 e1  smc #0
0x41e1aa94: 1e ff 2f e1  bx lr
0x41e1aa98: 38 00 20 10  eorne r0, r0, r8, lsr r0
0x41e1aa9c: 00 02 00 82  andhi r0, r0, #0, #4
0x41e1aaa0: 01 01 00 82  andhi r0, r0, #0x40000000
0x41e1aaa4: 02 01 00 82  andhi r0, r0, #0x80000000
0x41e1aaa8: 03 01 00 82  andhi r0, r0, #0xc0000000
0x41e1aaac: 04 01 00 82  andhi r0, r0, #4, #2
0x41e1aab0: 05 01 00 82  andhi r0, r0, #0x40000001
