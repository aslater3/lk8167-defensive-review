0x41E1E148  ldr      r0, [pc, #0x280]
0x41E1E14A  add      r0, pc
0x41E1E14C  bl       #0x41e1e7d8
0x41E1E150  mov      r0, r5
0x41E1E152  bl       #0x41e13a18
0x41E1E156  str      r0, [sp, #0x28]
0x41E1E158  mov      r0, r5
0x41E1E15A  bl       #0x41e13a94
0x41E1E15E  ldr      r5, [r4, #0xc]
0x41E1E160  mov      r7, r1
0x41E1E162  ldr      r1, [r4, #0x10]
0x41E1E164  mov      r6, r0
0x41E1E166  ldr      r0, [pc, #0x268]
0x41E1E168  strd     r6, r7, [sp]
0x41E1E16C  umull    r2, r3, r5, r1
0x41E1E170  add      r0, pc
0x41E1E172  bl       #0x41e1e7d8
0x41E1E176  ldr      r2, [r4, #0x10]
0x41E1E178  ldr      r3, [r4, #0xc]
0x41E1E17A  umull    r2, r3, r3, r2
0x41E1E17E  cmp      r7, r3
0x41E1E180  it       eq
0x41E1E182  cmpeq    r6, r2
0x41E1E184  bhs      #0x41e1e18c
0x41E1E186  ldr      r0, [pc, #0x24c]
0x41E1E188  add      r0, pc
0x41E1E18A  b        #0x41e1e132
0x41E1E18C  ldrh     r7, [r4, #8]
0x41E1E18E  ldr      r0, [pc, #0x248]
0x41E1E190  cmp      r7, #0x1c
0x41E1E192  add.w    r6, r4, r7
0x41E1E196  add      r0, pc
0x41E1E198  itt      hi
0x41E1E19A  subhi    r7, #0x1c
0x41E1E19C  addhi    r6, r6, r7
0x41E1E19E  bl       #0x41e1e7d8
0x41E1E1A2  ldr      r0, [pc, #0x238]
0x41E1E1A4  ldr      r1, [r4]
0x41E1E1A6  add      r0, pc
0x41E1E1A8  bl       #0x41e1e7d8
0x41E1E1AC  ldr      r0, [pc, #0x230]
0x41E1E1AE  ldrh     r1, [r4, #4]
0x41E1E1B0  add      r0, pc
0x41E1E1B2  bl       #0x41e1e7d8
0x41E1E1B6  ldr      r0, [pc, #0x22c]
0x41E1E1B8  ldrh     r1, [r4, #6]
0x41E1E1BA  add      r0, pc
0x41E1E1BC  bl       #0x41e1e7d8
0x41E1E1C0  ldr      r0, [pc, #0x224]
0x41E1E1C2  ldrh     r1, [r4, #8]
0x41E1E1C4  add      r0, pc
0x41E1E1C6  bl       #0x41e1e7d8
0x41E1E1CA  ldr      r0, [pc, #0x220]
0x41E1E1CC  ldrh     r1, [r4, #0xa]
0x41E1E1CE  add      r0, pc
0x41E1E1D0  bl       #0x41e1e7d8
0x41E1E1D4  ldr      r0, [pc, #0x218]
0x41E1E1D6  ldr      r1, [r4, #0xc]
0x41E1E1D8  add      r0, pc
0x41E1E1DA  bl       #0x41e1e7d8
0x41E1E1DE  ldr      r0, [pc, #0x214]
0x41E1E1E0  ldr      r1, [r4, #0x10]
0x41E1E1E2  add      r0, pc
0x41E1E1E4  bl       #0x41e1e7d8
0x41E1E1E8  ldr      r0, [pc, #0x20c]
0x41E1E1EA  ldr      r1, [r4, #0x14]
0x41E1E1EC  add      r0, pc
0x41E1E1EE  bl       #0x41e1e7d8
0x41E1E1F2  ldr      r1, [r4, #0xc]
0x41E1E1F4  movs     r0, #0x40
0x41E1E1F6  adds     r1, #0x3f
0x41E1E1F8  bic      r1, r1, #0x3f
0x41E1E1FC  bl       #0x41e1f1ca
0x41E1E200  mov      fp, r0
0x41E1E202  cbz      r0, #0x41e1e228
0x41E1E204  ldr      r0, [pc, #0x1f4]
0x41E1E206  movs     r5, #0
0x41E1E208  ldr      r2, [pc, #0x1f4]
0x41E1E20A  ldr      r3, [pc, #0x1f8]
0x41E1E20C  ldr      r7, [pc, #0x1f8]
0x41E1E20E  add      r0, pc
0x41E1E210  ldr      r1, [pc, #0x1f8]
0x41E1E212  add      r2, pc
0x41E1E214  add      r3, pc
0x41E1E216  str      r5, [sp, #0x1c]
0x41E1E218  add      r7, pc
0x41E1E21A  str      r0, [sp, #0x2c]
0x41E1E21C  add      r1, pc
0x41E1E21E  str      r2, [sp, #0x30]
0x41E1E220  str      r3, [sp, #0x34]
0x41E1E222  str      r7, [sp, #0x38]
0x41E1E224  str      r1, [sp, #0x3c]
0x41E1E226  b        #0x41e1e244
0x41E1E228  ldr      r0, [pc, #0x1e4]
0x41E1E22A  add      r0, pc
0x41E1E22C  b        #0x41e1e132
0x41E1E22E  ldr      r0, [sp, #0x38]
0x41E1E230  mov      r1, r5
0x41E1E232  bl       #0x41e1e7d8
0x41E1E236  ldr      r6, [r6, #4]
0x41E1E238  add      r6, r5
0x41E1E23A  ldr      r5, [sp, #0x1c]
0x41E1E23C  adds     r5, #1
0x41E1E23E  str      r5, [sp, #0x1c]
0x41E1E240  mov      r5, r6
0x41E1E242  mov      r6, r7
0x41E1E244  ldr      r3, [r4, #0x14]
0x41E1E246  ldr      r0, [sp, #0x1c]
0x41E1E248  cmp      r0, r3
0x41E1E24A  bhs.w    #0x41e1e396
0x41E1E24E  ldrh     r0, [r4, #0xa]
0x41E1E250  add.w    r7, r6, #0xc
0x41E1E254  ldrh.w   r8, [r6]
0x41E1E258  ldr      r1, [r4, #0xc]
0x41E1E25A  ldr      r2, [r6, #4]
0x41E1E25C  cmp      r0, #0xc
0x41E1E25E  sub.w    sb, r8, #0xca00
0x41E1E262  it       hi
0x41E1E264  subhi.w  r3, r0, #0xc
0x41E1E268  sub.w    ip, sb, #0xc1
0x41E1E26C  it       hi
0x41E1E26E  addhi    r7, r7, r3
0x41E1E270  mul      sl, r1, r2
0x41E1E274  cmp.w    ip, #3
0x41E1E278  bhi.w    #0x41e1e388
0x41E1E27C  addw     lr, pc, #8
0x41E1E280  ldr.w    r3, [lr, ip, lsl #2]
0x41E1E284  add      lr, r3
0x41E1E286  bx       lr
0x41E1E288  movs     r1, r2
0x41E1E28A  movs     r0, r0
0x41E1E28C  lsls     r1, r3, #1
0x41E1E28E  movs     r0, r0