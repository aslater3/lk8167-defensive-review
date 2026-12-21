; LK exception-path evidence — LIDAR build (lk_a.bin payload)
; Covers: vector stubs, trampolines, 4 Thumb handlers, halt routine,
; dispatcher tail. Generated from images/lidar/lk_a.bin (sha256 in
; SHA256SUMS.images) at evidence commit. See AUDIT-REPORT.md Addendum 4.

; --- trampoline table (ldr pc,[pc,#-4] x4): 0x41e220a0 - 0x41e22100 ---
0x41e220a0: 04 f0 1f e5  ldr pc, [pc, #-4]
0x41e220a4: 79 96 e1 41  mvnmi sb, sb, ror r6
0x41e220a8: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e220ac: 23 dc ff ea  b #0x41e19140
0x41e220b0: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e220b4: b0 f4 ff ea  b #0x41e1f37c
0x41e220b8: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e220bc: 3c dc ff ea  b #0x41e191b4
0x41e220c0: 04 f0 1f e5  ldr pc, [pc, #-4]
0x41e220c4: 8d 96 e1 41  mvnmi sb, sp, lsl #13
0x41e220c8: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e220cc: 59 dc ff ea  b #0x41e19238
0x41e220d0: 04 f0 1f e5  ldr pc, [pc, #-4]
0x41e220d4: a1 96 e1 41  mvnmi sb, r1, lsr #13
0x41e220d8: 04 f0 1f e5  ldr pc, [pc, #-4]
0x41e220dc: b5 96 e1 41  strhmi sb, [r1, #0x65]!
0x41e220e0: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e220e4: 5c dc ff ea  b #0x41e1925c
0x41e220e8: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e220ec: 63 dc ff ea  b #0x41e19280
0x41e220f0: 78 47 c0 46  uxtab16mi r4, r0, r8, ror #8
0x41e220f4: 80 db ff ea  b #0x41e18efc
0x41e220f8: 04 f0 1f e5  ldr pc, [pc, #-4]

; --- Thumb handlers x4 (all call dispatcher 0x41e19474): 0x41e19678 - 0x41e19780 ---
0x41e19678: 03 4a  ldr r2, [pc, #0xc]
0x41e1967a: 6f f0 03 01  mvn r1, #3
0x41e1967e: 08 b5  push {r3, lr}
0x41e19680: 7a 44  add r2, pc
0x41e19682: ff f7 f7 fe  bl #0x41e19474
0x41e19686: 00 bf  nop 
0x41e19688: 0c 25  movs r5, #0xc
0x41e1968a: 01 00  movs r1, r0
0x41e1968c: 03 4a  ldr r2, [pc, #0xc]
0x41e1968e: 6f f0 03 01  mvn r1, #3
0x41e19692: 08 b5  push {r3, lr}
0x41e19694: 7a 44  add r2, pc
0x41e19696: ff f7 ed fe  bl #0x41e19474
0x41e1969a: 00 bf  nop 
0x41e1969c: 14 25  movs r5, #0x14
0x41e1969e: 01 00  movs r1, r0
0x41e196a0: 03 4a  ldr r2, [pc, #0xc]
0x41e196a2: 6f f0 07 01  mvn r1, #7
0x41e196a6: 08 b5  push {r3, lr}
0x41e196a8: 7a 44  add r2, pc
0x41e196aa: ff f7 e3 fe  bl #0x41e19474
0x41e196ae: 00 bf  nop 
0x41e196b0: 1a 25  movs r5, #0x1a
0x41e196b2: 01 00  movs r1, r0
0x41e196b4: 03 4a  ldr r2, [pc, #0xc]
0x41e196b6: 6f f0 03 01  mvn r1, #3
0x41e196ba: 08 b5  push {r3, lr}
0x41e196bc: 7a 44  add r2, pc
0x41e196be: ff f7 d9 fe  bl #0x41e19474
0x41e196c2: 00 bf  nop 
0x41e196c4: 1b 25  movs r5, #0x1b
0x41e196c6: 01 00  movs r1, r0
0x41e196c8: 00 f0 1c 03  and r3, r0, #0x1c
0x41e196cc: 19 1f  subs r1, r3, #4
0x41e196ce: 18 29  cmp r1, #0x18
0x41e196d0: 03 d8  bhi #0x41e196da
0x41e196d2: 0f 4a  ldr r2, [pc, #0x3c]
0x41e196d4: 7a 44  add r2, pc
0x41e196d6: 52 5c  ldrb r2, [r2, r1]
0x41e196d8: 00 e0  b #0x41e196dc
0x41e196da: 00 22  movs r2, #0
0x41e196dc: 00 f0 c0 03  and r3, r0, #0xc0
0x41e196e0: 4f f0 00 0c  mov.w ip, #0
0x41e196e4: 80 2b  cmp r3, #0x80
0x41e196e6: 06 d0  beq #0x41e196f6
0x41e196e8: c0 2b  cmp r3, #0xc0
0x41e196ea: 07 d0  beq #0x41e196fc
0x41e196ec: 40 2b  cmp r3, #0x40
0x41e196ee: 07 d1  bne #0x41e19700
0x41e196f0: 42 f0 40 02  orr r2, r2, #0x40
0x41e196f4: 04 e0  b #0x41e19700
0x41e196f6: 42 f0 80 02  orr r2, r2, #0x80
0x41e196fa: 01 e0  b #0x41e19700
0x41e196fc: 42 f0 c0 02  orr r2, r2, #0xc0
0x41e19700: c1 01  lsls r1, r0, #7
0x41e19702: 42 f4 80 60  orr r0, r2, #0x400
0x41e19706: 48 bf  it mi
0x41e19708: 4c f4 80 0c  orrmi ip, ip, #0x400000
0x41e1970c: 61 46  mov r1, ip
0x41e1970e: 70 47  bx lr
0x41e19710: 1c 25  movs r5, #0x1c
0x41e19712: 01 00  movs r1, r0
0x41e19714: 00 21  movs r1, #0
0x41e19716: 70 47  bx lr
0x41e19718: 38 b5  push {r3, r4, r5, lr}
0x41e1971a: 05 46  mov r5, r0
0x41e1971c: 14 4b  ldr r3, [pc, #0x50]
0x41e1971e: 7b 44  add r3, pc
0x41e19720: 1b 68  ldr r3, [r3]
0x41e19722: 1a 68  ldr r2, [r3]
0x41e19724: 62 b9  cbnz r2, #0x41e19740
0x41e19726: 58 68  ldr r0, [r3, #4]
0x41e19728: 07 28  cmp r0, #7
0x41e1972a: 04 dc  bgt #0x41e19736
0x41e1972c: 01 30  adds r0, #1
0x41e1972e: 58 60  str r0, [r3, #4]
0x41e19730: 03 eb 00 34  add.w r4, r3, r0, lsl #12
0x41e19734: 0b e0  b #0x41e1974e
0x41e19736: 0f 48  ldr r0, [pc, #0x3c]
0x41e19738: 78 44  add r0, pc
0x41e1973a: 05 f0 71 f8  bl #0x41e1e820
0x41e1973e: 13 e0  b #0x41e19768
0x41e19740: 4f f4 80 50  mov.w r0, #0x1000
0x41e19744: 01 46  mov r1, r0
0x41e19746: 05 f0 55 f9  bl #0x41e1e9f4
0x41e1974a: 04 46  mov r4, r0
0x41e1974c: 60 b1  cbz r0, #0x41e19768
0x41e1974e: 4f f4 80 52  mov.w r2, #0x1000
0x41e19752: 20 46  mov r0, r4
0x41e19754: 00 21  movs r1, #0
0x41e19756: 05 f0 12 ee  blx #0x41e1f37c
0x41e1975a: 20 46  mov r0, r4
0x41e1975c: ff f7 da ff  bl #0x41e19714
0x41e19760: c5 e9 00 01  strd r0, r1, [r5]
0x41e19764: 00 20  movs r0, #0
0x41e19766: 38 bd  pop {r3, r4, r5, pc}
0x41e19768: 6f f0 04 00  mvn r0, #4
0x41e1976c: 38 bd  pop {r3, r4, r5, pc}
0x41e1976e: 00 bf  nop 
0x41e19770: 4a a4  adr r4, #0x128
0x41e19772: 01 00  movs r1, r0
0x41e19774: d4 24  movs r4, #0xd4
0x41e19776: 01 00  movs r1, r0
0x41e19778: c0 e9 00 23  strd r2, r3, [r0]
0x41e1977c: 40 21  movs r1, #0x40

; --- dispatcher head (dprintf storm): 0x41e19474 - 0x41e19560 ---
0x41e19474: 70 4b  ldr r3, [pc, #0x1c0]
0x41e19476: 04 46  mov r4, r0
0x41e19478: 25 6c  ldr r5, [r4, #0x40]
0x41e1947a: 00 b5  push {lr}
0x41e1947c: 93 b0  sub sp, #0x4c
0x41e1947e: 7b 44  add r3, pc
0x41e19480: 1b 68  ldr r3, [r3]
0x41e19482: 29 44  add r1, r5
0x41e19484: 04 f1 2c 05  add.w r5, r4, #0x2c
0x41e19488: 18 68  ldr r0, [r3]
0x41e1948a: 21 64  str r1, [r4, #0x40]
0x41e1948c: 01 30  adds r0, #1
0x41e1948e: 18 60  str r0, [r3]
0x41e19490: 10 46  mov r0, r2
0x41e19492: 05 f0 c5 f9  bl #0x41e1e820
0x41e19496: a1 69  ldr r1, [r4, #0x18]
0x41e19498: 04 f1 0c 02  add.w r2, r4, #0xc
0x41e1949c: 67 48  ldr r0, [pc, #0x19c]
0x41e1949e: 00 91  str r1, [sp]
0x41e194a0: 78 44  add r0, pc
0x41e194a2: 0e ca  ldm r2, {r1, r2, r3}
0x41e194a4: 05 f0 bc f9  bl #0x41e1e820
0x41e194a8: a3 6a  ldr r3, [r4, #0x28]
0x41e194aa: 04 f1 1c 0c  add.w ip, r4, #0x1c
0x41e194ae: 64 48  ldr r0, [pc, #0x190]
0x41e194b0: 00 93  str r3, [sp]
0x41e194b2: 78 44  add r0, pc
0x41e194b4: 9c e8 0e 00  ldm.w ip, {r1, r2, r3}
0x41e194b8: 05 f0 b2 f9  bl #0x41e1e820
0x41e194bc: a0 6b  ldr r0, [r4, #0x38]
0x41e194be: 00 90  str r0, [sp]
0x41e194c0: 60 48  ldr r0, [pc, #0x180]
0x41e194c2: 95 e8 0e 00  ldm.w r5, {r1, r2, r3}
0x41e194c6: 78 44  add r0, pc
0x41e194c8: 05 f0 aa f9  bl #0x41e1e820
0x41e194cc: 21 6c  ldr r1, [r4, #0x40]
0x41e194ce: 5e 48  ldr r0, [pc, #0x178]
0x41e194d0: 00 91  str r1, [sp]
0x41e194d2: 78 44  add r0, pc
0x41e194d4: e1 6b  ldr r1, [r4, #0x3c]
0x41e194d6: 62 68  ldr r2, [r4, #4]
0x41e194d8: a3 68  ldr r3, [r4, #8]
0x41e194da: 05 f0 a1 f9  bl #0x41e1e820
0x41e194de: 5b 48  ldr r0, [pc, #0x16c]
0x41e194e0: 21 68  ldr r1, [r4]
0x41e194e2: 78 44  add r0, pc
0x41e194e4: 05 f0 9c f9  bl #0x41e1e820
0x41e194e8: 15 ee 10 2f  mrc p15, #0, r2, c5, c0, #0
0x41e194ec: 16 ee 10 3f  mrc p15, #0, r3, c6, c0, #0
0x41e194f0: 57 48  ldr r0, [pc, #0x15c]
0x41e194f2: 21 68  ldr r1, [r4]
0x41e194f4: 57 4d  ldr r5, [pc, #0x15c]
0x41e194f6: 78 44  add r0, pc
0x41e194f8: 05 f0 92 f9  bl #0x41e1e820
0x41e194fc: 06 a8  add r0, sp, #0x18
0x41e194fe: 7d 44  add r5, pc
0x41e19500: ff f7 0e ed  blx #0x41e18f20
0x41e19504: 22 68  ldr r2, [r4]
0x41e19506: 07 98  ldr r0, [sp, #0x1c]
0x41e19508: 02 f0 1f 03  and r3, r2, #0x1f
0x41e1950c: 52 4a  ldr r2, [pc, #0x148]
0x41e1950e: 11 2b  cmp r3, #0x11
0x41e19510: 00 90  str r0, [sp]
0x41e19512: 0c bf  ite eq
0x41e19514: 2a 21  moveq r1, #0x2a
0x41e19516: 20 21  movne r1, #0x20
0x41e19518: 28 46  mov r0, r5
0x41e1951a: 7a 44  add r2, pc
0x41e1951c: 06 9b  ldr r3, [sp, #0x18]
0x41e1951e: 05 f0 7f f9  bl #0x41e1e820
0x41e19522: 21 68  ldr r1, [r4]
0x41e19524: 28 46  mov r0, r5
0x41e19526: 09 9b  ldr r3, [sp, #0x24]
0x41e19528: 01 f0 1f 02  and r2, r1, #0x1f
0x41e1952c: 12 2a  cmp r2, #0x12
0x41e1952e: 4b 4a  ldr r2, [pc, #0x12c]
0x41e19530: 0c bf  ite eq
0x41e19532: 2a 21  moveq r1, #0x2a
0x41e19534: 20 21  movne r1, #0x20
0x41e19536: 00 93  str r3, [sp]
0x41e19538: 7a 44  add r2, pc
0x41e1953a: 08 9b  ldr r3, [sp, #0x20]
0x41e1953c: 05 f0 70 f9  bl #0x41e1e820
0x41e19540: 0b 9a  ldr r2, [sp, #0x2c]
0x41e19542: 20 68  ldr r0, [r4]
0x41e19544: 0a 9b  ldr r3, [sp, #0x28]
0x41e19546: 00 92  str r2, [sp]
0x41e19548: 45 4a  ldr r2, [pc, #0x114]
0x41e1954a: 00 f0 1f 01  and r1, r0, #0x1f
0x41e1954e: 13 29  cmp r1, #0x13
0x41e19550: 28 46  mov r0, r5
0x41e19552: 0c bf  ite eq
0x41e19554: 2a 21  moveq r1, #0x2a
0x41e19556: 20 21  movne r1, #0x20
0x41e19558: 7a 44  add r2, pc
0x41e1955a: 05 f0 61 f9  bl #0x41e1e820
0x41e1955e: 23 68  ldr r3, [r4]

; --- dispatcher tail (halt call at 0x41e19634): 0x41e19560 - 0x41e19678 ---
0x41e19560: 0d 99  ldr r1, [sp, #0x34]
0x41e19562: 40 4a  ldr r2, [pc, #0x100]
0x41e19564: 03 f0 1f 00  and r0, r3, #0x1f
0x41e19568: 0c 9b  ldr r3, [sp, #0x30]
0x41e1956a: 17 28  cmp r0, #0x17
0x41e1956c: 00 91  str r1, [sp]
0x41e1956e: 28 46  mov r0, r5
0x41e19570: 0c bf  ite eq
0x41e19572: 2a 21  moveq r1, #0x2a
0x41e19574: 20 21  movne r1, #0x20
0x41e19576: 7a 44  add r2, pc
0x41e19578: 05 f0 52 f9  bl #0x41e1e820
0x41e1957c: 22 68  ldr r2, [r4]
0x41e1957e: 0f 98  ldr r0, [sp, #0x3c]
0x41e19580: 02 f0 1f 03  and r3, r2, #0x1f
0x41e19584: 38 4a  ldr r2, [pc, #0xe0]
0x41e19586: 1b 2b  cmp r3, #0x1b
0x41e19588: 00 90  str r0, [sp]
0x41e1958a: 0c bf  ite eq
0x41e1958c: 2a 21  moveq r1, #0x2a
0x41e1958e: 20 21  movne r1, #0x20
0x41e19590: 28 46  mov r0, r5
0x41e19592: 7a 44  add r2, pc
0x41e19594: 0e 9b  ldr r3, [sp, #0x38]
0x41e19596: 05 f0 43 f9  bl #0x41e1e820
0x41e1959a: 21 68  ldr r1, [r4]
0x41e1959c: 28 46  mov r0, r5
0x41e1959e: 11 9b  ldr r3, [sp, #0x44]
0x41e195a0: 01 f0 1f 02  and r2, r1, #0x1f
0x41e195a4: 1f 2a  cmp r2, #0x1f
0x41e195a6: 31 4a  ldr r2, [pc, #0xc4]
0x41e195a8: 00 93  str r3, [sp]
0x41e195aa: 0c bf  ite eq
0x41e195ac: 2a 21  moveq r1, #0x2a
0x41e195ae: 20 21  movne r1, #0x20
0x41e195b0: 10 9b  ldr r3, [sp, #0x40]
0x41e195b2: 7a 44  add r2, pc
0x41e195b4: 05 f0 34 f9  bl #0x41e1e820
0x41e195b8: 25 68  ldr r5, [r4]
0x41e195ba: 05 f0 1f 0c  and ip, r5, #0x1f
0x41e195be: ac f1 11 00  sub.w r0, ip, #0x11
0x41e195c2: 0e 28  cmp r0, #0xe
0x41e195c4: 13 d8  bhi #0x41e195ee
0x41e195c6: df e8 00 f0  tbb [pc, r0]
0x41e195ca: 08 0a  lsrs r0, r1, #8
0x41e195cc: 0c 12  asrs r4, r1, #8
0x41e195ce: 12 12  asrs r2, r2, #8
0x41e195d0: 12 12  asrs r2, r2, #8
0x41e195d2: 12 12  asrs r2, r2, #8
0x41e195d4: 0e 12  asrs r6, r1, #8
0x41e195d6: 12 12  asrs r2, r2, #8
0x41e195d8: 10 00  movs r0, r2
0x41e195da: 06 9d  ldr r5, [sp, #0x18]
0x41e195dc: 08 e0  b #0x41e195f0
0x41e195de: 08 9d  ldr r5, [sp, #0x20]
0x41e195e0: 06 e0  b #0x41e195f0
0x41e195e2: 0a 9d  ldr r5, [sp, #0x28]
0x41e195e4: 04 e0  b #0x41e195f0
0x41e195e6: 0e 9d  ldr r5, [sp, #0x38]
0x41e195e8: 02 e0  b #0x41e195f0
0x41e195ea: 10 9d  ldr r5, [sp, #0x40]
0x41e195ec: 00 e0  b #0x41e195f0
0x41e195ee: 00 25  movs r5, #0
0x41e195f0: 20 6c  ldr r0, [r4, #0x40]
0x41e195f2: 30 f8 02 4c  ldrh r4, [r0, #-0x2]
0x41e195f6: 30 f8 08 1c  ldrh r1, [r0, #-0x8]
0x41e195fa: 30 f8 06 2c  ldrh r2, [r0, #-0x6]
0x41e195fe: 30 f8 04 3c  ldrh r3, [r0, #-0x4]
0x41e19602: 00 94  str r4, [sp]
0x41e19604: 04 88  ldrh r4, [r0]
0x41e19606: 01 94  str r4, [sp, #4]
0x41e19608: 44 88  ldrh r4, [r0, #2]
0x41e1960a: 02 94  str r4, [sp, #8]
0x41e1960c: 84 88  ldrh r4, [r0, #4]
0x41e1960e: 03 94  str r4, [sp, #0xc]
0x41e19610: c4 88  ldrh r4, [r0, #6]
0x41e19612: 04 94  str r4, [sp, #0x10]
0x41e19614: 00 89  ldrh r0, [r0, #8]
0x41e19616: 05 90  str r0, [sp, #0x14]
0x41e19618: 15 48  ldr r0, [pc, #0x54]
0x41e1961a: 78 44  add r0, pc
0x41e1961c: 05 f0 00 f9  bl #0x41e1e820
0x41e19620: 45 b1  cbz r5, #0x41e19634
0x41e19622: 14 48  ldr r0, [pc, #0x50]
0x41e19624: 29 46  mov r1, r5
0x41e19626: 78 44  add r0, pc
0x41e19628: 05 f0 fa f8  bl #0x41e1e820
0x41e1962c: 28 46  mov r0, r5
0x41e1962e: 80 21  movs r1, #0x80
0x41e19630: 05 f0 4e f9  bl #0x41e1e8d0
0x41e19634: 05 f0 da f8  bl #0x41e1e7ec
0x41e19638: d6 a5  adr r5, #0x358
0x41e1963a: 01 00  movs r1, r0
0x41e1963c: 88 25  movs r5, #0x88
0x41e1963e: 01 00  movs r1, r0
0x41e19640: a3 25  movs r5, #0xa3
0x41e19642: 01 00  movs r1, r0
0x41e19644: bc 25  movs r5, #0xbc
0x41e19646: 01 00  movs r1, r0
0x41e19648: dd 25  movs r5, #0xdd
0x41e1964a: 01 00  movs r1, r0
0x41e1964c: fa 25  movs r5, #0xfa
0x41e1964e: 01 00  movs r1, r0
0x41e19650: f3 25  movs r5, #0xf3
0x41e19652: 01 00  movs r1, r0
0x41e19654: 10 26  movs r6, #0x10
0x41e19656: 01 00  movs r1, r0
0x41e19658: 10 26  movs r6, #0x10
0x41e1965a: 01 00  movs r1, r0
0x41e1965c: f6 25  movs r5, #0xf6
0x41e1965e: 01 00  movs r1, r0
0x41e19660: da 25  movs r5, #0xda
0x41e19662: 01 00  movs r1, r0
0x41e19664: c0 25  movs r5, #0xc0
0x41e19666: 01 00  movs r1, r0
0x41e19668: 63 8c  ldrh r3, [r4, #0x22]
0x41e1966a: 00 00  movs r0, r0
0x41e1966c: 83 f3 00 00  usat r0, #0, r3
0x41e19670: 20 25  movs r5, #0x20
0x41e19672: 01 00  movs r1, r0
0x41e19674: 4a 25  movs r5, #0x4a
0x41e19676: 01 00  movs r1, r0

; --- halt routine (0x41e1003c = b . via blx): 0x41e1e7ec - 0x41e1e820 ---
0x41e1e7ec: 06 4a  ldr r2, [pc, #0x18]
0x41e1e7ee: 08 b5  push {r3, lr}
0x41e1e7f0: 7a 44  add r2, pc
0x41e1e7f2: 12 68  ldr r2, [r2]
0x41e1e7f4: 13 68  ldr r3, [r2]
0x41e1e7f6: 01 33  adds r3, #1
0x41e1e7f8: 01 2b  cmp r3, #1
0x41e1e7fa: 13 60  str r3, [r2]
0x41e1e7fc: 01 d1  bne #0x41e1e802
0x41e1e7fe: fa f7 e2 ec  blx #0x41e191c4
0x41e1e802: f1 f7 1b fc  bl #0x41e1003c
0x41e1e806: 00 bf  nop 
0x41e1e808: 64 52  strh r4, [r4, r1]
0x41e1e80a: 01 00  movs r1, r0
0x41e1e80c: 10 b5  push {r4, lr}
0x41e1e80e: 44 1e  subs r4, r0, #1
0x41e1e810: 14 f8 01 0f  ldrb r0, [r4, #1]!
0x41e1e814: 10 b1  cbz r0, #0x41e1e81c
0x41e1e816: f1 f7 05 fc  bl #0x41e10024
0x41e1e81a: f9 e7  b #0x41e1e810
0x41e1e81c: 10 bd  pop {r4, pc}
0x41e1e81e: 90 90  str r0, [sp, #0x240]


; --- LIDAR dead loop 0x41e1003c (halt routine; reached from 0x41e1e7ec) ---
0x41e1003c: 08 b5  push {r3, lr}
0x41e1003e: 09 f0 c2 e8  blx #0x41e191c4
0x41e10042: fe e7  b #0x41e10042
0x41e10044: 73 b5  push {r0, r1, r4, r5, r6, lr}
0x41e10046: 62 4c  ldr r4, [pc, #0x188]
