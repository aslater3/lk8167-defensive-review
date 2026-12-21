0x41e1e480  push.w   {r3, r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1e484  mov      r5, r0
0x41e1e486  ldr.w    r8, [pc, #0x118]
0x41e1e48a  mov      r4, r1
0x41e1e48c  mov      r6, r2
0x41e1e48e  ldr      r7, [r2]
0x41e1e490  add      r8, pc   ; 'zimage'
0x41e1e492  mov      r0, r8
0x41e1e494  bl       #0x41e1f4c8
0x41e1e498  mov      r1, r8
0x41e1e49a  mov      r2, r0
0x41e1e49c  mov      r0, r5
0x41e1e49e  bl       #0x41e1f42c
0x41e1e4a2  cbz      r0, #0x41e1e4c2
0x41e1e4a4  ldr.w    sb, [pc, #0xfc]
0x41e1e4a8  add      sb, pc   ; 'ramdisk'
0x41e1e4aa  mov      r0, sb
0x41e1e4ac  bl       #0x41e1f4c8
0x41e1e4b0  mov      r1, sb
0x41e1e4b2  mov      r2, r0
0x41e1e4b4  mov      r0, r5
0x41e1e4b6  bl       #0x41e1f42c
0x41e1e4ba  cmp      r0, #0
0x41e1e4bc  bne      #0x41e1e590
0x41e1e4be  mov      fp, r0
0x41e1e4c0  b        #0x41e1e4c6
0x41e1e4c2  mov.w    fp, #1
0x41e1e4c6  cmp.w    r7, #0x3400000
0x41e1e4ca  bhi      #0x41e1e596
0x41e1e4cc  ldr.w    r8, [pc, #0xd8]
0x41e1e4d0  add.w    sl, r4, #0x4c00000
0x41e1e4d4  mov      r1, r4
0x41e1e4d6  mov      r2, r7
0x41e1e4d8  mov      r0, sl
0x41e1e4da  blx      #0x41e1f270
0x41e1e4de  add      r8, pc   ; 'boot'
0x41e1e4e0  movs     r1, #0
0x41e1e4e2  mov.w    r2, #0x2000
0x41e1e4e6  mov      r0, r4
0x41e1e4e8  blx      #0x41e1f37c
0x41e1e4ec  mov      r0, r8
0x41e1e4ee  mov      r1, r4
0x41e1e4f0  movs     r2, #0
0x41e1e4f2  mov.w    r3, #0x260
0x41e1e4f6  bl       #0x41e10e98
0x41e1e4fa  cmp      r0, #0
0x41e1e4fc  blt      #0x41e1e59a
0x41e1e4fe  ldr      r2, [r4, #0x24]
0x41e1e500  cmp.w    fp, #1
0x41e1e504  add.w    sb, r4, r2
0x41e1e508  bne      #0x41e1e544
0x41e1e50a  mov      r1, sl
0x41e1e50c  mov      r2, r7
0x41e1e50e  mov      r0, sb
0x41e1e510  blx      #0x41e1f270
0x41e1e514  ldr      r0, [r4, #0x24]
0x41e1e516  ldr      r2, [r4, #8]
0x41e1e518  add.w    ip, r0, #-1
0x41e1e51c  rsb.w    lr, r0, #0
0x41e1e520  lsls     r3, r0, #1
0x41e1e522  add      ip, r7
0x41e1e524  add      ip, sb
0x41e1e526  add.w    fp, r3, #-1
0x41e1e52a  mov      r0, r8
0x41e1e52c  add      r2, fp
0x41e1e52e  and.w    r1, ip, lr
0x41e1e532  and.w    r2, r2, lr
0x41e1e536  ldr      r3, [r4, #0x10]
0x41e1e538  bl       #0x41e10e98
0x41e1e53c  cmp      r0, #0
0x41e1e53e  blt      #0x41e1e59a
0x41e1e540  str      r7, [r4, #8]
0x41e1e542  b        #0x41e1e56c
0x41e1e544  mov      r0, r8
0x41e1e546  mov      r1, sb
0x41e1e548  ldr      r3, [r4, #8]
0x41e1e54a  bl       #0x41e10e98
0x41e1e54e  cmp      r0, #0
0x41e1e550  blt      #0x41e1e59a
0x41e1e552  ldr      r0, [r4, #0x24]
0x41e1e554  ldr      r3, [r4, #8]
0x41e1e556  rsbs     r2, r0, #0
0x41e1e558  add      r3, r0
0x41e1e55a  subs     r1, r3, #1
0x41e1e55c  add      sb, r1
0x41e1e55e  mov      r1, sl
0x41e1e560  and.w    r0, sb, r2
0x41e1e564  mov      r2, r7
0x41e1e566  blx      #0x41e1f270
0x41e1e56a  str      r7, [r4, #0x10]
0x41e1e56c  ldr      r7, [r4, #0x24]
0x41e1e56e  ldr      r0, [r4, #8]
0x41e1e570  ldr      r4, [r4, #0x10]
0x41e1e572  rsbs     r1, r7, #0
0x41e1e574  add      r0, r7
0x41e1e576  add      r4, r7
0x41e1e578  subs     r3, r0, #1
0x41e1e57a  subs     r2, r4, #1
0x41e1e57c  ands     r3, r1
0x41e1e57e  ands     r1, r2
0x41e1e580  mov      r0, r5
0x41e1e582  add      r3, r1
0x41e1e584  ldr      r1, [pc, #0x24]
0x41e1e586  add      r7, r3
0x41e1e588  str      r7, [r6]
0x41e1e58a  add      r1, pc   ; 'boot'
0x41e1e58c  bl       #0x41e1f46a
0x41e1e590  movs     r0, #0
0x41e1e592  pop.w    {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}
0x41e1e596  mvn      r0, #0xb
0x41e1e59a  pop.w    {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}
0x41e1e59e  nop      
0x41e1e5a0  lsls     r4, r1, #2
0x41e1e5a2  movs     r1, r0
0x41e1e5a4  lsls     r3, r7, #1
0x41e1e5a6  movs     r1, r0
0x41e1e5a8  b        #0x41e1df22
0x41e1e5aa  movs     r0, r0
0x41e1e5ac  b        #0x41e1ddce
0x41e1e5ae  movs     r0, r0