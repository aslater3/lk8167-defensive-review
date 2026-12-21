0x41e1f988  push.w   {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1f98c  sub      sp, #0x44
0x41e1f98e  mov      r6, r0
0x41e1f990  mov      r4, r1
0x41e1f992  bl       #0x41e15080
0x41e1f996  adds     r3, r0, #1
0x41e1f998  mov      r5, r0
0x41e1f99a  bne      #0x41e1f9a2
0x41e1f99c  ldr      r0, [pc, #0x2ac]
0x41e1f99e  add      r0, pc
0x41e1f9a0  b        #0x41e1f9ba
0x41e1f9a2  bl       #0x41e150f4
0x41e1f9a6  mov      r3, r1
0x41e1f9a8  strd     r0, r1, [sp, #0x10]
0x41e1f9ac  adds     r3, #1
0x41e1f9ae  it       eq
0x41e1f9b0  cmpeq.w  r0, #-1
0x41e1f9b4  bne      #0x41e1f9c4
0x41e1f9b6  ldr      r0, [pc, #0x298]
0x41e1f9b8  add      r0, pc
0x41e1f9ba  add      sp, #0x44
0x41e1f9bc  pop.w    {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1f9c0  b.w      #0x41e1e6dc
0x41e1f9c4  ldrd     r0, r1, [sp, #0x10]
0x41e1f9c8  mov      r2, r5
0x41e1f9ca  strd     r0, r1, [sp]
0x41e1f9ce  mov      r1, r6
0x41e1f9d0  ldr      r0, [pc, #0x280]
0x41e1f9d2  add      r0, pc
0x41e1f9d4  bl       #0x41e20060
0x41e1f9d8  mov      r0, r5
0x41e1f9da  bl       #0x41e150d0
0x41e1f9de  str      r0, [sp, #0x28]
0x41e1f9e0  mov      r0, r5
0x41e1f9e2  bl       #0x41e1514c
0x41e1f9e6  ldr      r5, [r4, #0xc]
0x41e1f9e8  mov      r7, r1
0x41e1f9ea  ldr      r1, [r4, #0x10]
0x41e1f9ec  mov      r6, r0
0x41e1f9ee  ldr      r0, [pc, #0x268]
0x41e1f9f0  strd     r6, r7, [sp]
0x41e1f9f4  umull    r2, r3, r5, r1
0x41e1f9f8  add      r0, pc
0x41e1f9fa  bl       #0x41e20060
0x41e1f9fe  ldr      r2, [r4, #0x10]
0x41e1fa00  ldr      r3, [r4, #0xc]
0x41e1fa02  umull    r2, r3, r3, r2
0x41e1fa06  cmp      r7, r3
0x41e1fa08  it       eq
0x41e1fa0a  cmpeq    r6, r2
0x41e1fa0c  bhs      #0x41e1fa14
0x41e1fa0e  ldr      r0, [pc, #0x24c]
0x41e1fa10  add      r0, pc
0x41e1fa12  b        #0x41e1f9ba
0x41e1fa14  ldrh     r7, [r4, #8]
0x41e1fa16  ldr      r0, [pc, #0x248]
0x41e1fa18  cmp      r7, #0x1c
0x41e1fa1a  add.w    r6, r4, r7
0x41e1fa1e  add      r0, pc
0x41e1fa20  itt      hi
0x41e1fa22  subhi    r7, #0x1c
0x41e1fa24  addhi    r6, r6, r7
0x41e1fa26  bl       #0x41e20060
0x41e1fa2a  ldr      r0, [pc, #0x238]
0x41e1fa2c  ldr      r1, [r4]
0x41e1fa2e  add      r0, pc
0x41e1fa30  bl       #0x41e20060
0x41e1fa34  ldr      r0, [pc, #0x230]
0x41e1fa36  ldrh     r1, [r4, #4]
0x41e1fa38  add      r0, pc
0x41e1fa3a  bl       #0x41e20060
0x41e1fa3e  ldr      r0, [pc, #0x22c]
0x41e1fa40  ldrh     r1, [r4, #6]
0x41e1fa42  add      r0, pc
0x41e1fa44  bl       #0x41e20060
0x41e1fa48  ldr      r0, [pc, #0x224]
0x41e1fa4a  ldrh     r1, [r4, #8]
0x41e1fa4c  add      r0, pc
0x41e1fa4e  bl       #0x41e20060
0x41e1fa52  ldr      r0, [pc, #0x220]
0x41e1fa54  ldrh     r1, [r4, #0xa]
0x41e1fa56  add      r0, pc
0x41e1fa58  bl       #0x41e20060
0x41e1fa5c  ldr      r0, [pc, #0x218]
0x41e1fa5e  ldr      r1, [r4, #0xc]
0x41e1fa60  add      r0, pc
0x41e1fa62  bl       #0x41e20060
0x41e1fa66  ldr      r0, [pc, #0x214]
0x41e1fa68  ldr      r1, [r4, #0x10]
0x41e1fa6a  add      r0, pc
0x41e1fa6c  bl       #0x41e20060
0x41e1fa70  ldr      r0, [pc, #0x20c]
0x41e1fa72  ldr      r1, [r4, #0x14]
0x41e1fa74  add      r0, pc
0x41e1fa76  bl       #0x41e20060
0x41e1fa7a  ldr      r1, [r4, #0xc]
0x41e1fa7c  movs     r0, #0x40
0x41e1fa7e  adds     r1, #0x3f
0x41e1fa80  bic      r1, r1, #0x3f
0x41e1fa84  bl       #0x41e20a66
0x41e1fa88  mov      fp, r0
0x41e1fa8a  cbz      r0, #0x41e1fab0
0x41e1fa8c  ldr      r0, [pc, #0x1f4]
0x41e1fa8e  movs     r5, #0
0x41e1fa90  ldr      r2, [pc, #0x1f4]
0x41e1fa92  ldr      r3, [pc, #0x1f8]
0x41e1fa94  ldr      r7, [pc, #0x1f8]
0x41e1fa96  add      r0, pc
0x41e1fa98  ldr      r1, [pc, #0x1f8]
0x41e1fa9a  add      r2, pc
0x41e1fa9c  add      r3, pc
0x41e1fa9e  str      r5, [sp, #0x1c]
0x41e1faa0  add      r7, pc
0x41e1faa2  str      r0, [sp, #0x2c]
0x41e1faa4  add      r1, pc
0x41e1faa6  str      r2, [sp, #0x30]
0x41e1faa8  str      r3, [sp, #0x34]
0x41e1faaa  str      r7, [sp, #0x38]
0x41e1faac  str      r1, [sp, #0x3c]
0x41e1faae  b        #0x41e1facc
0x41e1fab0  ldr      r0, [pc, #0x1e4]
0x41e1fab2  add      r0, pc
0x41e1fab4  b        #0x41e1f9ba
0x41e1fab6  ldr      r0, [sp, #0x38]
0x41e1fab8  mov      r1, r5
0x41e1faba  bl       #0x41e20060
0x41e1fabe  ldr      r6, [r6, #4]
0x41e1fac0  add      r6, r5
0x41e1fac2  ldr      r5, [sp, #0x1c]
0x41e1fac4  adds     r5, #1
0x41e1fac6  str      r5, [sp, #0x1c]
0x41e1fac8  mov      r5, r6
0x41e1faca  mov      r6, r7
0x41e1facc  ldr      r3, [r4, #0x14]
0x41e1face  ldr      r0, [sp, #0x1c]
0x41e1fad0  cmp      r0, r3
0x41e1fad2  bhs.w    #0x41e1fc1e
0x41e1fad6  ldrh     r0, [r4, #0xa]
0x41e1fad8  add.w    r7, r6, #0xc
0x41e1fadc  ldrh.w   r8, [r6]
0x41e1fae0  ldr      r1, [r4, #0xc]
0x41e1fae2  ldr      r2, [r6, #4]
0x41e1fae4  cmp      r0, #0xc
0x41e1fae6  sub.w    sb, r8, #0xca00
0x41e1faea  it       hi
0x41e1faec  subhi.w  r3, r0, #0xc
0x41e1faf0  sub.w    ip, sb, #0xc1
0x41e1faf4  it       hi
0x41e1faf6  addhi    r7, r7, r3
0x41e1faf8  mul      sl, r1, r2
0x41e1fafc  cmp.w    ip, #3
0x41e1fb00  bhi.w    #0x41e1fc10
0x41e1fb04  addw     lr, pc, #8
0x41e1fb08  ldr.w    r3, [lr, ip, lsl #2]
0x41e1fb0c  add      lr, r3
0x41e1fb0e  bx       lr
0x41e1fb10  movs     r1, r2
0x41e1fb12  movs     r0, r0
0x41e1fb14  lsls     r1, r3, #1
0x41e1fb16  movs     r0, r0