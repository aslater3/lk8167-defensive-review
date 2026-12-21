; OCTAVE 2023 exception path (stubs + handlers)
; range 0x41e1a2d8-0x41e1a800

0x41e1a2d8: fb ff ff 3a  blo #0x41e1a2cc
0x41e1a2dc: 00 00 a0 e3  mov r0, #0
0x41e1a2e0: 9a 0f 07 ee  mcr p15, #0, r0, c7, c10, #4
0x41e1a2e4: 04 00 a0 e1  mov r0, r4
0x41e1a2e8: 05 10 a0 e1  mov r1, r5
0x41e1a2ec: 1e ff 2f e1  bx lr
0x41e1a2f0: 04 e0 2d e5  str lr, [sp, #-4]!
0x41e1a2f4: e7 ff ff eb  bl #0x41e1a298
0x41e1a2f8: 00 00 a0 e3  mov r0, #0
0x41e1a2fc: 15 0f 07 ee  mcr p15, #0, r0, c7, c5, #0
0x41e1a300: 04 f0 9d e4  pop {pc}
0x41e1a304: ff 03 00 00  strdeq r0, r1, [r0], -pc
0x41e1a308: ff 7f 00 00  strdeq r7, r8, [r0], -pc
0x41e1a30c: 00 00 0f e1  mrs r0, apsr
0x41e1a310: 80 00 c0 e3  bic r0, r0, #0x80
0x41e1a314: 00 f0 21 e1  msr cpsr_c, r0
0x41e1a318: 1e ff 2f e1  bx lr
0x41e1a31c: 00 00 0f e1  mrs r0, apsr
0x41e1a320: 80 00 80 e3  orr r0, r0, #0x80
0x41e1a324: 00 f0 21 e1  msr cpsr_c, r0
0x41e1a328: 1e ff 2f e1  bx lr
0x41e1a32c: 9f cf 90 e1  ldrex ip, [r0]
0x41e1a330: 01 20 8c e0  add r2, ip, r1
0x41e1a334: 92 3f 80 e1  strex r3, r2, [r0]
0x41e1a338: 00 00 53 e3  cmp r3, #0
0x41e1a33c: fa ff ff 1a  bne #0x41e1a32c
0x41e1a340: 0c 00 a0 e1  mov r0, ip
0x41e1a344: 1e ff 2f e1  bx lr
0x41e1a348: 9f cf 90 e1  ldrex ip, [r0]
0x41e1a34c: 01 20 0c e0  and r2, ip, r1
0x41e1a350: 92 3f 80 e1  strex r3, r2, [r0]
0x41e1a354: 00 00 53 e3  cmp r3, #0
0x41e1a358: fa ff ff 1a  bne #0x41e1a348
0x41e1a35c: 0c 00 a0 e1  mov r0, ip
0x41e1a360: 1e ff 2f e1  bx lr
0x41e1a364: 9f cf 90 e1  ldrex ip, [r0]
0x41e1a368: 01 20 8c e1  orr r2, ip, r1
0x41e1a36c: 92 3f 80 e1  strex r3, r2, [r0]
0x41e1a370: 00 00 53 e3  cmp r3, #0
0x41e1a374: fa ff ff 1a  bne #0x41e1a364
0x41e1a378: 0c 00 a0 e1  mov r0, ip
0x41e1a37c: 1e ff 2f e1  bx lr
0x41e1a380: 03 f0 20 e3  wfi 
0x41e1a384: 1e ff 2f e1  bx lr
0x41e1a388: 10 0f 11 ee  mrc p15, #0, r0, c1, c0, #0
0x41e1a38c: 1e ff 2f e1  bx lr
0x41e1a390: 10 0f 01 ee  mcr p15, #0, r0, c1, c0, #0
0x41e1a394: 1e ff 2f e1  bx lr
0x41e1a398: 30 0f 11 ee  mrc p15, #0, r0, c1, c0, #1
0x41e1a39c: 1e ff 2f e1  bx lr
0x41e1a3a0: 30 0f 01 ee  mcr p15, #0, r0, c1, c0, #1
0x41e1a3a4: 1e ff 2f e1  bx lr
0x41e1a3a8: 00 10 a0 e3  mov r1, #0
0x41e1a3ac: 02 0f 41 ec  mcrr p15, #0, r0, r1, c2
0x41e1a3b0: 1e ff 2f e1  bx lr
0x41e1a3b4: 10 0f 03 ee  mcr p15, #0, r0, c3, c0, #0
0x41e1a3b8: 1e ff 2f e1  bx lr
0x41e1a3bc: 00 00 a0 e3  mov r0, #0
0x41e1a3c0: 17 0f 08 ee  mcr p15, #0, r0, c8, c7, #0
0x41e1a3c4: 1e ff 2f e1  bx lr
0x41e1a3c8: 01 d0 a0 e1  mov sp, r1
0x41e1a3cc: 10 ff 2f e1  bx r0
0x41e1a3d0: 1e ff 2f e1  bx lr
0x41e1a3d4: 1e ff 2f e1  bx lr
0x41e1a3d8: 1e ff 2f e1  bx lr
0x41e1a3dc: 00 00 a0 e3  mov r0, #0
0x41e1a3e0: 1e ff 2f e1  bx lr
0x41e1a3e4: 01 40 a0 e1  mov r4, r1
0x41e1a3e8: 02 50 a0 e1  mov r5, r2
0x41e1a3ec: 00 f0 a0 e1  mov pc, r0
0x41e1a3f0: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e1a3f4: 0c d0 4d e2  sub sp, sp, #0xc
0x41e1a3f8: 0d 00 a0 e1  mov r0, sp
0x41e1a3fc: 00 10 4f e1  mrs r1, spsr
0x41e1a400: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e1a404: 5b 24 00 ea  b #0x41e23578
0x41e1a408: fe ff ff ea  b #0x41e1a408
0x41e1a40c: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e1a410: 0c d0 4d e2  sub sp, sp, #0xc
0x41e1a414: 0d 00 a0 e1  mov r0, sp
0x41e1a418: 00 10 4f e1  mrs r1, spsr
0x41e1a41c: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e1a420: 60 24 00 ea  b #0x41e235a8
0x41e1a424: fe ff ff ea  b #0x41e1a424
0x41e1a428: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e1a42c: 0c d0 4d e2  sub sp, sp, #0xc
0x41e1a430: 0d 00 a0 e1  mov r0, sp
0x41e1a434: 00 10 4f e1  mrs r1, spsr
0x41e1a438: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e1a43c: 5b 24 00 ea  b #0x41e235b0
0x41e1a440: fe ff ff ea  b #0x41e1a440
0x41e1a444: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e1a448: 0c d0 4d e2  sub sp, sp, #0xc
0x41e1a44c: 0d 00 a0 e1  mov r0, sp
0x41e1a450: 00 10 4f e1  mrs r1, spsr
0x41e1a454: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e1a458: 50 24 00 ea  b #0x41e235a0
0x41e1a45c: fe ff ff ea  b #0x41e1a45c
0x41e1a460: fe ff ff ea  b #0x41e1a460
0x41e1a464: 70 00 8d e8  stm sp, {r4, r5, r6}
0x41e1a468: 0d 40 a0 e1  mov r4, sp
0x41e1a46c: 04 50 4e e2  sub r5, lr, #4
0x41e1a470: 00 60 4f e1  mrs r6, spsr
0x41e1a474: d3 f0 21 e3  msr cpsr_c, #0xd3
0x41e1a478: 20 00 2d e9  stmdb sp!, {r5}
0x41e1a47c: 0f 50 2d e9  push {r0, r1, r2, r3, ip, lr}
0x41e1a480: 40 00 2d e9  stmdb sp!, {r6}
0x41e1a484: 70 00 94 e8  ldm r4, {r4, r5, r6}
0x41e1a488: 44 10 9f e5  ldr r1, [pc, #0x44]
0x41e1a48c: 00 00 91 e5  ldr r0, [r1]
0x41e1a490: 01 00 80 e2  add r0, r0, #1
0x41e1a494: 00 00 81 e5  str r0, [r1]
0x41e1a498: 0d 00 a0 e1  mov r0, sp
0x41e1a49c: cc da ff fa  blx #0x41e10fd4
0x41e1a4a0: 00 00 50 e3  cmp r0, #0
0x41e1a4a4: 45 24 00 1b  blne #0x41e235c0
0x41e1a4a8: 24 10 9f e5  ldr r1, [pc, #0x24]
0x41e1a4ac: 00 00 91 e5  ldr r0, [r1]
0x41e1a4b0: 01 00 40 e2  sub r0, r0, #1
0x41e1a4b4: 00 00 81 e5  str r0, [r1]
0x41e1a4b8: 01 00 bd e8  ldm sp!, {r0}
0x41e1a4bc: 00 f0 6f e1  msr spsr_fsxc, r0
0x41e1a4c0: 0f d0 fd e8  ldm sp!, {r0, r1, r2, r3, ip, lr, pc} ^
0x41e1a4c4: 04 e0 4e e2  sub lr, lr, #4
0x41e1a4c8: 0f 50 2d e9  push {r0, r1, r2, r3, ip, lr}
0x41e1a4cc: cc da ff fa  blx #0x41e11004
0x41e1a4d0: 0f 90 fd e8  ldm sp!, {r0, r1, r2, r3, ip, pc} ^
0x41e1a4d4: 44 8e e3 41  mvnmi r8, r4, asr #28
0x41e1a4d8: 01 40 a0 e1  mov r4, r1
0x41e1a4dc: 02 50 a0 e1  mov r5, r2
0x41e1a4e0: 00 60 a0 e1  mov r6, r0
0x41e1a4e4: 01 01 a0 e3  mov r0, #0x40000000
0x41e1a4e8: c0 10 9f e5  ldr r1, [pc, #0xc0]
0x41e1a4ec: 00 00 81 e5  str r0, [r1]
0x41e1a4f0: 50 0f 1c ee  mrc p15, #0, r0, c12, c0, #2
0x41e1a4f4: 01 00 80 e3  orr r0, r0, #1
0x41e1a4f8: 50 0f 0c ee  mcr p15, #0, r0, c12, c0, #2
0x41e1a4fc: 4f f0 7f f5  dsb sy
0x41e1a500: 6f f0 7f f5  isb sy
0x41e1a504: 50 0f 1c ee  mrc p15, #0, r0, c12, c0, #2
0x41e1a508: 02 00 80 e3  orr r0, r0, #2
0x41e1a50c: 50 0f 0c ee  mcr p15, #0, r0, c12, c0, #2
0x41e1a510: 4f f0 7f f5  dsb sy
0x41e1a514: 6f f0 7f f5  isb sy
0x41e1a518: 04 00 a0 e1  mov r0, r4
0x41e1a51c: 05 10 a0 e1  mov r1, r5
0x41e1a520: 00 20 a0 e1  mov r2, r0
0x41e1a524: 03 f0 20 e3  wfi 
0x41e1a528: fd ff ff ea  b #0x41e1a524
0x41e1a52c: 03 40 a0 e1  mov r4, r3
0x41e1a530: 02 30 a0 e1  mov r3, r2
0x41e1a534: 01 20 a0 e1  mov r2, r1
0x41e1a538: 00 10 a0 e1  mov r1, r0
0x41e1a53c: 70 00 9f e5  ldr r0, [pc, #0x70]
0x41e1a540: 70 00 60 e1  smc #0
0x41e1a544: fe ff ff ea  b #0x41e1a544
0x41e1a548: 02 30 a0 e1  mov r3, r2
0x41e1a54c: 01 20 a0 e1  mov r2, r1
0x41e1a550: 00 10 a0 e1  mov r1, r0
0x41e1a554: 5c 00 9f e5  ldr r0, [pc, #0x5c]
0x41e1a558: 70 00 60 e1  smc #0
0x41e1a55c: 1e ff 2f e1  bx lr
0x41e1a560: 03 40 a0 e1  mov r4, r3
0x41e1a564: 02 30 a0 e1  mov r3, r2
0x41e1a568: 01 20 a0 e1  mov r2, r1
0x41e1a56c: 00 10 a0 e1  mov r1, r0
0x41e1a570: 44 00 9f e5  ldr r0, [pc, #0x44]
0x41e1a574: 70 00 60 e1  smc #0
0x41e1a578: 1e ff 2f e1  bx lr
0x41e1a57c: 3c 00 9f e5  ldr r0, [pc, #0x3c]
0x41e1a580: 70 00 60 e1  smc #0
0x41e1a584: 1e ff 2f e1  bx lr
0x41e1a588: 34 00 9f e5  ldr r0, [pc, #0x34]
0x41e1a58c: 70 00 60 e1  smc #0
0x41e1a590: 1e ff 2f e1  bx lr
0x41e1a594: 01 20 a0 e1  mov r2, r1
0x41e1a598: 00 10 a0 e1  mov r1, r0
0x41e1a59c: 24 00 9f e5  ldr r0, [pc, #0x24]
0x41e1a5a0: 70 00 60 e1  smc #0
0x41e1a5a4: 1e ff 2f e1  bx lr
0x41e1a5a8: 70 00 60 e1  smc #0
0x41e1a5ac: 1e ff 2f e1  bx lr
0x41e1a5b0: 38 00 20 10  eorne r0, r0, r8, lsr r0
0x41e1a5b4: 00 02 00 82  andhi r0, r0, #0, #4
0x41e1a5b8: 01 01 00 82  andhi r0, r0, #0x40000000
0x41e1a5bc: 02 01 00 82  andhi r0, r0, #0x80000000
0x41e1a5c0: 03 01 00 82  andhi r0, r0, #0xc0000000
0x41e1a5c4: 04 01 00 82  andhi r0, r0, #4, #2
0x41e1a5c8: 05 01 00 82  andhi r0, r0, #0x40000001

; --- 2023 dispatcher tail 0x41e1a770-0x41e1a7d0 (halt call 0x41e1a78c) ---
0x41e1a770: 15 48  ldr r0, [pc, #0x54]
0x41e1a772: 78 44  add r0, pc
0x41e1a774: 05 f0 02 fa  bl #0x41e1fb7c
0x41e1a778: 45 b1  cbz r5, #0x41e1a78c
0x41e1a77a: 14 48  ldr r0, [pc, #0x50]
0x41e1a77c: 29 46  mov r1, r5
0x41e1a77e: 78 44  add r0, pc
0x41e1a780: 05 f0 fc f9  bl #0x41e1fb7c
0x41e1a784: 28 46  mov r0, r5
0x41e1a786: 80 21  movs r1, #0x80
0x41e1a788: 05 f0 50 fa  bl #0x41e1fc2c
0x41e1a78c: 05 f0 dc f9  bl #0x41e1fb48
0x41e1a790: ae f5 01 00  sub.w r0, lr, #0x810000
0x41e1a794: dc 73  strb r4, [r3, #0xf]
0x41e1a796: 01 00  movs r1, r0
0x41e1a798: f7 73  strb r7, [r6, #0xf]
0x41e1a79a: 01 00  movs r1, r0
0x41e1a79c: 10 74  strb r0, [r2, #0x10]
0x41e1a79e: 01 00  movs r1, r0
0x41e1a7a0: 31 74  strb r1, [r6, #0x10]
0x41e1a7a2: 01 00  movs r1, r0
0x41e1a7a4: 4e 74  strb r6, [r1, #0x11]
0x41e1a7a6: 01 00  movs r1, r0
0x41e1a7a8: 47 74  strb r7, [r0, #0x11]
0x41e1a7aa: 01 00  movs r1, r0
0x41e1a7ac: 64 74  strb r4, [r4, #0x11]
0x41e1a7ae: 01 00  movs r1, r0
0x41e1a7b0: 64 74  strb r4, [r4, #0x11]
0x41e1a7b2: 01 00  movs r1, r0
0x41e1a7b4: 4a 74  strb r2, [r1, #0x11]
0x41e1a7b6: 01 00  movs r1, r0

; --- 2023 halt routine 0x41e1fb48 (counter -> IRQ-off -> dead loop) ---
0x41e1fb48: 06 4a  ldr r2, [pc, #0x18]
0x41e1fb4a: 08 b5  push {r3, lr}
0x41e1fb4c: 7a 44  add r2, pc
0x41e1fb4e: 12 68  ldr r2, [r2]
0x41e1fb50: 13 68  ldr r3, [r2]
0x41e1fb52: 01 33  adds r3, #1
0x41e1fb54: 01 2b  cmp r3, #1
0x41e1fb56: 13 60  str r3, [r2]
0x41e1fb58: 01 d1  bne #0x41e1fb5e
0x41e1fb5a: fa f7 e0 eb  blx #0x41e1a31c
0x41e1fb5e: f1 f7 2f fb  bl #0x41e111c0
0x41e1fb62: 00 bf  nop 

; --- 2023 dead loop 0x41e111c0 ---
0x41e111c0: 08 b5  push {r3, lr}
0x41e111c2: 09 f0 ac e8  blx #0x41e1a31c
0x41e111c6: fe e7  b #0x41e111c6
