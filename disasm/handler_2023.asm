0x41e1f4a4  push.w   {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1f4a8  sub      sp, #0x44
0x41e1f4aa  mov      r6, r0
0x41e1f4ac  mov      r4, r1
0x41e1f4ae  bl       #0x41e14b20
0x41e1f4b2  adds     r3, r0, #1
0x41e1f4b4  mov      r5, r0
0x41e1f4b6  bne      #0x41e1f4be
0x41e1f4b8  ldr      r0, [pc, #0x2ac]
0x41e1f4ba  add      r0, pc
0x41e1f4bc  b        #0x41e1f4d6
0x41e1f4be  bl       #0x41e14b94
0x41e1f4c2  mov      r3, r1
0x41e1f4c4  strd     r0, r1, [sp, #0x10]
0x41e1f4c8  adds     r3, #1
0x41e1f4ca  it       eq
0x41e1f4cc  cmpeq.w  r0, #-1
0x41e1f4d0  bne      #0x41e1f4e0
0x41e1f4d2  ldr      r0, [pc, #0x298]
0x41e1f4d4  add      r0, pc
0x41e1f4d6  add      sp, #0x44
0x41e1f4d8  pop.w    {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1f4dc  b.w      #0x41e1e140
0x41e1f4e0  ldrd     r0, r1, [sp, #0x10]
0x41e1f4e4  mov      r2, r5
0x41e1f4e6  strd     r0, r1, [sp]
0x41e1f4ea  mov      r1, r6
0x41e1f4ec  ldr      r0, [pc, #0x280]
0x41e1f4ee  add      r0, pc
0x41e1f4f0  bl       #0x41e1fb7c
0x41e1f4f4  mov      r0, r5
0x41e1f4f6  bl       #0x41e14b70
0x41e1f4fa  str      r0, [sp, #0x28]
0x41e1f4fc  mov      r0, r5
0x41e1f4fe  bl       #0x41e14bec
0x41e1f502  ldr      r5, [r4, #0xc]
0x41e1f504  mov      r7, r1
0x41e1f506  ldr      r1, [r4, #0x10]
0x41e1f508  mov      r6, r0
0x41e1f50a  ldr      r0, [pc, #0x268]
0x41e1f50c  strd     r6, r7, [sp]
0x41e1f510  umull    r2, r3, r5, r1
0x41e1f514  add      r0, pc
0x41e1f516  bl       #0x41e1fb7c
0x41e1f51a  ldr      r2, [r4, #0x10]
0x41e1f51c  ldr      r3, [r4, #0xc]
0x41e1f51e  umull    r2, r3, r3, r2
0x41e1f522  cmp      r7, r3
0x41e1f524  it       eq
0x41e1f526  cmpeq    r6, r2
0x41e1f528  bhs      #0x41e1f530
0x41e1f52a  ldr      r0, [pc, #0x24c]
0x41e1f52c  add      r0, pc
0x41e1f52e  b        #0x41e1f4d6
0x41e1f530  ldrh     r7, [r4, #8]
0x41e1f532  ldr      r0, [pc, #0x248]
0x41e1f534  cmp      r7, #0x1c
0x41e1f536  add.w    r6, r4, r7
0x41e1f53a  add      r0, pc
0x41e1f53c  itt      hi
0x41e1f53e  subhi    r7, #0x1c
0x41e1f540  addhi    r6, r6, r7
0x41e1f542  bl       #0x41e1fb7c
0x41e1f546  ldr      r0, [pc, #0x238]
0x41e1f548  ldr      r1, [r4]
0x41e1f54a  add      r0, pc
0x41e1f54c  bl       #0x41e1fb7c
0x41e1f550  ldr      r0, [pc, #0x230]
0x41e1f552  ldrh     r1, [r4, #4]
0x41e1f554  add      r0, pc
0x41e1f556  bl       #0x41e1fb7c
0x41e1f55a  ldr      r0, [pc, #0x22c]
0x41e1f55c  ldrh     r1, [r4, #6]
0x41e1f55e  add      r0, pc
0x41e1f560  bl       #0x41e1fb7c
0x41e1f564  ldr      r0, [pc, #0x224]
0x41e1f566  ldrh     r1, [r4, #8]
0x41e1f568  add      r0, pc
0x41e1f56a  bl       #0x41e1fb7c
0x41e1f56e  ldr      r0, [pc, #0x220]
0x41e1f570  ldrh     r1, [r4, #0xa]
0x41e1f572  add      r0, pc
0x41e1f574  bl       #0x41e1fb7c
0x41e1f578  ldr      r0, [pc, #0x218]
0x41e1f57a  ldr      r1, [r4, #0xc]
0x41e1f57c  add      r0, pc
0x41e1f57e  bl       #0x41e1fb7c
0x41e1f582  ldr      r0, [pc, #0x214]
0x41e1f584  ldr      r1, [r4, #0x10]
0x41e1f586  add      r0, pc
0x41e1f588  bl       #0x41e1fb7c
0x41e1f58c  ldr      r0, [pc, #0x20c]
0x41e1f58e  ldr      r1, [r4, #0x14]
0x41e1f590  add      r0, pc
0x41e1f592  bl       #0x41e1fb7c
0x41e1f596  ldr      r1, [r4, #0xc]
0x41e1f598  movs     r0, #0x40
0x41e1f59a  adds     r1, #0x3f
0x41e1f59c  bic      r1, r1, #0x3f
0x41e1f5a0  bl       #0x41e20582
0x41e1f5a4  mov      fp, r0
0x41e1f5a6  cbz      r0, #0x41e1f5cc
0x41e1f5a8  ldr      r0, [pc, #0x1f4]
0x41e1f5aa  movs     r5, #0
0x41e1f5ac  ldr      r2, [pc, #0x1f4]
0x41e1f5ae  ldr      r3, [pc, #0x1f8]
0x41e1f5b0  ldr      r7, [pc, #0x1f8]
0x41e1f5b2  add      r0, pc
0x41e1f5b4  ldr      r1, [pc, #0x1f8]
0x41e1f5b6  add      r2, pc
0x41e1f5b8  add      r3, pc
0x41e1f5ba  str      r5, [sp, #0x1c]
0x41e1f5bc  add      r7, pc
0x41e1f5be  str      r0, [sp, #0x2c]
0x41e1f5c0  add      r1, pc
0x41e1f5c2  str      r2, [sp, #0x30]
0x41e1f5c4  str      r3, [sp, #0x34]
0x41e1f5c6  str      r7, [sp, #0x38]
0x41e1f5c8  str      r1, [sp, #0x3c]
0x41e1f5ca  b        #0x41e1f5e8
0x41e1f5cc  ldr      r0, [pc, #0x1e4]
0x41e1f5ce  add      r0, pc
0x41e1f5d0  b        #0x41e1f4d6
0x41e1f5d2  ldr      r0, [sp, #0x38]
0x41e1f5d4  mov      r1, r5
0x41e1f5d6  bl       #0x41e1fb7c
0x41e1f5da  ldr      r6, [r6, #4]
0x41e1f5dc  add      r6, r5
0x41e1f5de  ldr      r5, [sp, #0x1c]
0x41e1f5e0  adds     r5, #1
0x41e1f5e2  str      r5, [sp, #0x1c]
0x41e1f5e4  mov      r5, r6
0x41e1f5e6  mov      r6, r7
0x41e1f5e8  ldr      r3, [r4, #0x14]
0x41e1f5ea  ldr      r0, [sp, #0x1c]
0x41e1f5ec  cmp      r0, r3
0x41e1f5ee  bhs.w    #0x41e1f73a
0x41e1f5f2  ldrh     r0, [r4, #0xa]
0x41e1f5f4  add.w    r7, r6, #0xc
0x41e1f5f8  ldrh.w   r8, [r6]
0x41e1f5fc  ldr      r1, [r4, #0xc]
0x41e1f5fe  ldr      r2, [r6, #4]
0x41e1f600  cmp      r0, #0xc
0x41e1f602  sub.w    sb, r8, #0xca00
0x41e1f606  it       hi
0x41e1f608  subhi.w  r3, r0, #0xc
0x41e1f60c  sub.w    ip, sb, #0xc1
0x41e1f610  it       hi
0x41e1f612  addhi    r7, r7, r3
0x41e1f614  mul      sl, r1, r2
0x41e1f618  cmp.w    ip, #3
0x41e1f61c  bhi.w    #0x41e1f72c
0x41e1f620  addw     lr, pc, #8
0x41e1f624  ldr.w    r3, [lr, ip, lsl #2]
0x41e1f628  add      lr, r3
0x41e1f62a  bx       lr
0x41e1f62c  movs     r1, r2
0x41e1f62e  movs     r0, r0
0x41e1f630  lsls     r1, r3, #1
0x41e1f632  movs     r0, r0