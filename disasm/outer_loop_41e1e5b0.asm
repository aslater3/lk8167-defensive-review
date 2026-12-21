0x41e1e5b0  push.w   {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1e5b4  sub      sp, #0x14
0x41e1e5b6  mov      r4, r0
0x41e1e5b8  mov      r5, r1
0x41e1e5ba  mov      r6, r2
0x41e1e5bc  str      r2, [sp, #0xc]
0x41e1e5be  cbnz     r2, #0x41e1e5ca
0x41e1e5c0  ldr      r0, [pc, #0x100]
0x41e1e5c2  add      r0, pc
0x41e1e5c4  bl       #0x41e1cf9c
0x41e1e5c8  b        #0x41e1e6b8
0x41e1e5ca  ldr      r1, [pc, #0xfc]
0x41e1e5cc  movs     r7, #5
0x41e1e5ce  ldr.w    r8, [pc, #0xfc]
0x41e1e5d2  ldr.w    sb, [pc, #0xfc]
0x41e1e5d6  add      r1, pc   ; 'singlebootloader'
0x41e1e5d8  ldr.w    sl, [pc, #0xf8]
0x41e1e5dc  ldr.w    fp, [pc, #0xf8]
0x41e1e5e0  add      r8, pc   ; 'lk'
0x41e1e5e2  bl       #0x41e1f44e
0x41e1e5e6  ldr      r3, [pc, #0xf4]
0x41e1e5e8  add      sb, pc
0x41e1e5ea  str      r0, [sp]
0x41e1e5ec  add      sl, pc
0x41e1e5ee  ldr      r0, [pc, #0xf0]
0x41e1e5f0  add      fp, pc
0x41e1e5f2  add      r3, pc   ; 'logo'
0x41e1e5f4  str      r3, [sp, #4]
0x41e1e5f6  add      r0, pc   ; 'preloader'
0x41e1e5f8  str      r0, [sp, #8]
0x41e1e5fa  ldr      r1, [sp]
0x41e1e5fc  cmp      r1, #0
0x41e1e5fe  bne      #0x41e1e66c
0x41e1e600  add.w    r4, r5, #8
0x41e1e604  mov      r1, r8
0x41e1e606  mov      r0, r4
0x41e1e608  movs     r2, #2
0x41e1e60a  bl       #0x41e1f4f0
0x41e1e60e  cbz      r0, #0x41e1e61e
0x41e1e610  ldr      r1, [pc, #0xd0]
0x41e1e612  mov      r0, r4
0x41e1e614  movs     r2, #2
0x41e1e616  add      r1, pc   ; 'LK'
0x41e1e618  bl       #0x41e1f4f0
0x41e1e61c  cbnz     r0, #0x41e1e626
0x41e1e61e  ldr      r4, [pc, #0xc8]
0x41e1e620  ldr      r2, [r5, #4]
0x41e1e622  add      r4, pc   ; 'lk'
0x41e1e624  str      r2, [sp, #0xc]
0x41e1e626  mov      r0, r4
0x41e1e628  ldr      r1, [sp, #4]
0x41e1e62a  movs     r2, #4
0x41e1e62c  bl       #0x41e1f4f0
0x41e1e630  cbz      r0, #0x41e1e640
0x41e1e632  ldr      r1, [pc, #0xb8]
0x41e1e634  mov      r0, r4
0x41e1e636  movs     r2, #4
0x41e1e638  add      r1, pc   ; 'LOGO'
0x41e1e63a  bl       #0x41e1f4f0
0x41e1e63e  cbnz     r0, #0x41e1e646
0x41e1e640  ldr      r4, [r5, #4]
0x41e1e642  str      r4, [sp, #0xc]
0x41e1e644  mov      r4, fp
0x41e1e646  mov      r0, r4
0x41e1e648  ldr      r1, [sp, #8]
0x41e1e64a  movs     r2, #9
0x41e1e64c  bl       #0x41e1f4f0
0x41e1e650  cbz      r0, #0x41e1e65e
0x41e1e652  mov      r0, r4
0x41e1e654  mov      r1, sl
0x41e1e656  movs     r2, #9
0x41e1e658  bl       #0x41e1f4f0
0x41e1e65c  cbnz     r0, #0x41e1e664
0x41e1e65e  ldr      r3, [r5, #4]
0x41e1e660  mov      r4, sb
0x41e1e662  str      r3, [sp, #0xc]
0x41e1e664  add.w    r5, r5, #0x200
0x41e1e668  sub.w    r6, r6, #0x200
0x41e1e66c  bl       #0x41e115b8
0x41e1e670  bl       #0x41e11620
0x41e1e674  ldr      r1, [pc, #0x78]
0x41e1e676  add      r2, sp, #0xc
0x41e1e678  add      r1, pc
0x41e1e67a  ldr      r1, [r1]
0x41e1e67c  str      r0, [r1]
0x41e1e67e  mov      r0, r4
0x41e1e680  mov      r1, r5
0x41e1e682  bl       #0x41e1e480
0x41e1e686  cmp      r0, #0
0x41e1e688  bge      #0x41e1e694
0x41e1e68a  ldr      r0, [pc, #0x68]
0x41e1e68c  add      r0, pc   ; 'virtual partition write fail'
0x41e1e68e  bl       #0x41e1cdf0
0x41e1e692  b        #0x41e1e6b8
0x41e1e694  ldr      r2, [r5]
0x41e1e696  mov      r0, r4
0x41e1e698  ldr      r3, [pc, #0x24]
0x41e1e69a  mov      r1, r5
0x41e1e69c  cmp      r2, r3
0x41e1e69e  ldr      r2, [sp, #0xc]
0x41e1e6a0  beq      #0x41e1e6a8
0x41e1e6a2  bl       #0x41e1def0
0x41e1e6a6  b        #0x41e1e6ac
0x41e1e6a8  bl       #0x41e1e148
0x41e1e6ac  ldr      r0, [sp, #0xc]
0x41e1e6ae  subs     r6, r6, r0
0x41e1e6b0  add      r5, r0
0x41e1e6b2  beq      #0x41e1e6b8
0x41e1e6b4  subs     r7, #1
0x41e1e6b6  bne      #0x41e1e5fa
0x41e1e6b8  add      sp, #0x14
0x41e1e6ba  pop.w    {r4, r5, r6, r7, r8, sb, sl, fp, pc}
0x41e1e6be  nop      