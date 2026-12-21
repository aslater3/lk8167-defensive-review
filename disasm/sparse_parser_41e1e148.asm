; Sparse parser function (0x41E1E148)
; Source: binaries/lidar2022-lk-payload.bin (sha256 6d71f9b5...)
; Generated with capstone 5.0.7, Thumb-2
; Contains: allocation site, FILL loop, memalign thunk, allocator body

; === Sparse parser (0x41E1E148) ===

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
0x41E1E182  cmp      r6, r2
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
0x41E1E19A  subs     r7, #0x1c
0x41E1E19C  adds     r6, r6, r7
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
0x41E1E264  sub.w    r3, r0, #0xc
0x41E1E268  sub.w    ip, sb, #0xc1
0x41E1E26C  it       hi
0x41E1E26E  adds     r7, r7, r3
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
0x41E1E290  .short   0xffa7
0x41E1E292  .short   0xffff
0x41E1E294  lsls     r3, r4, #3
0x41E1E296  movs     r0, r0
0x41E1E298  ldr      r2, [r6, #8]
0x41E1E29A  add      r0, sl
0x41E1E29C  cmp      r2, r0
0x41E1E29E  beq      #0x41e1e2a6
0x41E1E2A0  ldr      r0, [pc, #0x170]
0x41E1E2A2  add      r0, pc
0x41E1E2A4  b        #0x41e1e132
0x41E1E2A6  ldrd     r8, sb, [sp, #0x10]
0x41E1E2AA  mov      r2, sl
0x41E1E2AC  ldr      r0, [sp, #0x3c]
0x41E1E2AE  umlal    r8, sb, r1, r5
0x41E1E2B2  muls     r1, r5, r1
0x41E1E2B4  strd     r8, sb, [sp, #0x20]
0x41E1E2B8  bl       #0x41e1e7d8
0x41E1E2BC  movs     r3, #0
0x41E1E2BE  mov      r2, sl
0x41E1E2C0  mov      sb, r3
0x41E1E2C2  strd     r2, r3, [sp, #8]
0x41E1E2C6  str      r7, [sp]
0x41E1E2C8  ldr      r0, [sp, #0x28]
0x41E1E2CA  ldrd     r2, r3, [sp, #0x20]
0x41E1E2CE  bl       #0x41e13bfc
0x41E1E2D2  cmp      r1, sb
0x41E1E2D4  it       eq
0x41E1E2D6  cmp      r0, sl
0x41E1E2D8  beq      #0x41e1e380
0x41E1E2DA  ldr      r0, [pc, #0x13c]
0x41E1E2DC  add      r0, pc
0x41E1E2DE  b        #0x41e1e132
0x41E1E2E0  adds     r1, #0x3f
0x41E1E2E2  ldr      r0, [sp, #0x30]
0x41E1E2E4  bic      r1, r1, #0x3f
0x41E1E2E8  movw     r2, #0x2be
0x41E1E2EC  stm.w    sp, {r1, sl}
0x41E1E2F0  ldr      r1, [sp, #0x34]
0x41E1E2F2  ldr      r3, [r7]
0x41E1E2F4  bl       #0x41e1e7d8
0x41E1E2F8  ldrh     r3, [r4, #0xa]
0x41E1E2FA  ldr      r6, [r6, #8]
0x41E1E2FC  adds     r3, #4
0x41E1E2FE  cmp      r6, r3
0x41E1E300  beq      #0x41e1e308
0x41E1E302  ldr      r0, [pc, #0x118]
0x41E1E304  add      r0, pc
0x41E1E306  b        #0x41e1e132
0x41E1E308  ldr      r6, [r4, #0xc]
0x41E1E30A  mov      r0, sl
0x41E1E30C  ldr.w    r8, [r7]
0x41E1E310  mov      sb, fp
0x41E1E312  mov      r1, r6
0x41E1E314  bl       #0x41e21b54
0x41E1E318  bic      r1, r6, #3
0x41E1E31C  add.w    r3, fp, r1
0x41E1E320  cmp      sb, r3
0x41E1E322  beq      #0x41e1e32a
0x41E1E324  str      r8, [sb], #4
0x41E1E328  b        #0x41e1e320
0x41E1E32A  adds     r6, r5, r0
0x41E1E32C  mov.w    sl, #0
0x41E1E330  cmp      r5, r6
0x41E1E332  beq      #0x41e1e392
0x41E1E334  ldr      r2, [r4, #0xc]
0x41E1E336  ldrd     r8, sb, [sp, #0x10]
0x41E1E33A  str.w    fp, [sp]
0x41E1E33E  str      r2, [sp, #8]
0x41E1E340  str.w    sl, [sp, #0xc]
0x41E1E344  umlal    r8, sb, r2, r5
0x41E1E348  ldr      r0, [sp, #0x28]
0x41E1E34A  mov      r2, r8
0x41E1E34C  mov      r3, sb
0x41E1E34E  bl       #0x41e13bfc
0x41E1E352  ldr      r2, [r4, #0xc]
0x41E1E354  mov.w    r8, #0
0x41E1E358  cmp      r1, r8
0x41E1E35A  it       eq
0x41E1E35C  cmp      r0, r2
0x41E1E35E  beq      #0x41e1e366
0x41E1E360  ldr      r0, [pc, #0xbc]
0x41E1E362  add      r0, pc
0x41E1E364  b        #0x41e1e38c
0x41E1E366  adds     r5, #1
0x41E1E368  b        #0x41e1e330
0x41E1E36A  mov      r1, r5
0x41E1E36C  ldr      r0, [sp, #0x2c]
0x41E1E36E  bl       #0x41e1e7d8
0x41E1E372  ldrh     r1, [r4, #0xa]
0x41E1E374  ldr      r2, [r6, #8]
0x41E1E376  cmp      r2, r1
0x41E1E378  beq      #0x41e1e380
0x41E1E37A  ldr      r0, [pc, #0xa8]
0x41E1E37C  add      r0, pc
0x41E1E37E  b        #0x41e1e38c
0x41E1E380  ldr      r6, [r6, #4]
0x41E1E382  add      r7, sl
0x41E1E384  add      r6, r5
0x41E1E386  b        #0x41e1e23a
0x41E1E388  ldr      r0, [pc, #0x9c]
0x41E1E38A  add      r0, pc
0x41E1E38C  bl       #0x41e1cda8
0x41E1E390  b        #0x41e1e3b6
0x41E1E392  adds     r7, #4
0x41E1E394  b        #0x41e1e23a
0x41E1E396  ldr      r0, [pc, #0x94]
0x41E1E398  mov      r1, r5
0x41E1E39A  ldr      r2, [r4, #0x10]
0x41E1E39C  add      r0, pc
0x41E1E39E  bl       #0x41e1e7d8
0x41E1E3A2  ldr      r4, [r4, #0x10]
0x41E1E3A4  cmp      r5, r4
0x41E1E3A6  beq      #0x41e1e3ae
0x41E1E3A8  ldr      r0, [pc, #0x84]
0x41E1E3AA  add      r0, pc
0x41E1E3AC  b        #0x41e1e38c
0x41E1E3AE  ldr      r0, [pc, #0x84]
0x41E1E3B0  add      r0, pc
0x41E1E3B2  bl       #0x41e1cf54
0x41E1E3B6  mov      r0, fp
0x41E1E3B8  add      sp, #0x44
0x41E1E3BA  pop.w    {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41E1E3BE  b.w      #0x41e1f20a

; === memalign thunk (0x41E1F1CA): swaps args, tail-calls allocator ===

0x41E1F1CA  mov      r3, r0
0x41E1F1CC  mov      r0, r1
0x41E1F1CE  mov      r1, r3
0x41E1F1D0  b.w      #0x41e1e9ac

; === Real allocator (0x41E1E9AC): DLmalloc-style free-list allocator ===
; r0=size, r1=alignment (after thunk swap)
; Zero-size: allocates header+minimum (~28 bytes), returns valid ptr
; Non-power-of-2 alignment: returns null

0x41E1E9AC  push.w   {r3, r4, r5, r6, r7, r8, sb, lr}
0x41E1E9B0  subs     r3, r1, #1
0x41E1E9B2  tst      r3, r1
0x41E1E9B4  mov      r7, r1
0x41E1E9B6  bne      #0x41e1ea90
0x41E1E9B8  adds     r0, #0xc
0x41E1E9BA  cmp      r0, #0xb
0x41E1E9BC  ite      hi
0x41E1E9BE  mov      r4, r0
0x41E1E9C0  movs     r4, #0xc
0x41E1E9C2  adds     r4, #3
0x41E1E9C4  bic      r4, r4, #3
0x41E1E9C8  cbz      r1, #0x41e1e9d2
0x41E1E9CA  cmp      r1, #0xf
0x41E1E9CC  it       ls
0x41E1E9CE  movs     r7, #0x10
0x41E1E9D0  add      r4, r7
0x41E1E9D2  ldr      r0, [pc, #0xcc]
0x41E1E9D4  add      r0, pc
0x41E1E9D6  ldr      r0, [r0]
0x41E1E9D8  ldr      r2, [r0]
0x41E1E9DA  mov      sb, r0
0x41E1E9DC  adds     r2, #1
0x41E1E9DE  cmp      r2, #1
0x41E1E9E0  str      r2, [r0]
0x41E1E9E2  bne      #0x41e1e9e8
0x41E1E9E4  blx      #0x41e191c4
0x41E1E9E8  ldr      r5, [pc, #0xb8]
0x41E1E9EA  add      r5, pc
0x41E1E9EC  ldr      r6, [r5, #0xc]
0x41E1E9EE  adds     r5, #8
0x41E1E9F0  cmp      r6, r5
0x41E1E9F2  beq      #0x41e1ea7c
0x41E1E9F4  ldr      r1, [r6, #8]
0x41E1E9F6  cmp      r1, r4
0x41E1E9F8  blo      #0x41e1ea78
0x41E1E9FA  ldr      r3, [r6, #4]
0x41E1E9FC  ldr      r0, [r6]
0x41E1E9FE  cmp      r3, r5
0x41E1EA00  ite      ne
0x41E1EA02  mov      r8, r3
0x41E1EA04  mov.w    r8, #0
0x41E1EA08  str      r0, [r3]
0x41E1EA0A  add.w    r0, r4, #0xc
0x41E1EA0E  ldr      r2, [r6]
0x41E1EA10  cmp      r1, r0
0x41E1EA12  str      r3, [r2, #4]
0x41E1EA14  mov.w    r3, #0
0x41E1EA18  str      r3, [r6, #4]
0x41E1EA1A  str      r3, [r6]
0x41E1EA1C  bls      #0x41e1ea56
0x41E1EA1E  adds     r0, r6, r4
0x41E1EA20  subs     r1, r1, r4
0x41E1EA22  bl       #0x41e1e9a8
0x41E1EA26  str      r4, [r6, #8]
0x41E1EA28  cmp.w    r8, #0
0x41E1EA2C  beq      #0x41e1ea42
0x41E1EA2E  ldr.w    r3, [r8]
0x41E1EA32  stm.w    r0, {r3, r8}
0x41E1EA36  ldr.w    r4, [r8]
0x41E1EA3A  str      r0, [r4, #4]
0x41E1EA3C  str.w    r0, [r8]
0x41E1EA40  b        #0x41e1ea56
0x41E1EA42  mov      r8, r5
0x41E1EA44  ldr      r2, [r8], #-8
0x41E1EA48  stm.w    r0, {r2, r5}
0x41E1EA4C  ldr.w    r5, [r8, #8]
0x41E1EA50  str      r0, [r5, #4]
0x41E1EA52  str.w    r0, [r8, #8]
0x41E1EA56  ldr      r1, [r6, #8]
0x41E1EA58  add.w    r5, r6, #0xc
0x41E1EA5C  cbz      r7, #0x41e1ea68
0x41E1EA5E  add.w    ip, r7, #-1
0x41E1EA62  rsbs     r7, r7, #0
0x41E1EA64  add      r5, ip
0x41E1EA66  ands     r5, r7
0x41E1EA68  ldr      r2, [pc, #0x30]
0x41E1EA6A  str      r6, [r5, #-0x8]
0x41E1EA6E  str      r1, [r5, #-0x4]
0x41E1EA72  str      r2, [r5, #-0xc]
0x41E1EA76  b        #0x41e1ea7e
0x41E1EA78  ldr      r6, [r6, #4]
0x41E1EA7A  b        #0x41e1e9f0
0x41E1EA7C  movs     r5, #0
0x41E1EA7E  ldr.w    r6, [sb]
0x41E1EA82  subs     r3, r6, #1
0x41E1EA84  str.w    r3, [sb]
0x41E1EA88  cbnz     r3, #0x41e1ea96
0x41E1EA8A  blx      #0x41e191b4
0x41E1EA8E  b        #0x41e1ea96
0x41E1EA90  movs     r0, #0
0x41E1EA92  pop.w    {r3, r4, r5, r6, r7, r8, sb, pc}
0x41E1EA96  mov      r0, r5
0x41E1EA98  pop.w    {r3, r4, r5, r6, r7, r8, sb, pc}
0x41E1EA9C  adcs     r0, r2
0x41E1EA9E  ldr      r0, [pc, #0x114]
0x41E1EAA0  ldr      r7, [pc, #0x360]
0x41E1EAA2  movs     r1, r0
0x41E1EAA4  ble      #0x41e1ea0c
0x41E1EAA6  movs     r1, r0
0x41E1EAA8  push     {r3, r4, r5, lr}
0x41E1EAAA  mov      r5, r0
0x41E1EAAC  cbz      r0, #0x41e1eae0
0x41E1EAAE  ldr      r3, [pc, #0x34]
0x41E1EAB0  add      r3, pc
0x41E1EAB2  ldr      r3, [r3]
0x41E1EAB4  ldr      r2, [r3]
0x41E1EAB6  mov      r4, r3
0x41E1EAB8  adds     r2, #1
0x41E1EABA  cmp      r2, #1
0x41E1EABC  str      r2, [r3]
0x41E1EABE  bne      #0x41e1eac4
0x41E1EAC0  blx      #0x41e191c4
0x41E1EAC4  ldmdb    r5, {r0, r1}
0x41E1EAC8  bl       #0x41e1e9a8
0x41E1EACC  bl       #0x41e1e91c
0x41E1EAD0  ldr      r0, [r4]
0x41E1EAD2  subs     r1, r0, #1
0x41E1EAD4  str      r1, [r4]
0x41E1EAD6  cbnz     r1, #0x41e1eae0
0x41E1EAD8  pop.w    {r3, r4, r5, lr}
0x41E1EADC  b.w      #0x41e22058
0x41E1EAE0  pop      {r3, r4, r5, pc}
0x41E1EAE2  nop      
0x41E1EAE4  ldr      r6, [pc, #0x3f0]
0x41E1EAE6  movs     r1, r0
0x41E1EAE8  push     {r4, r5, r6, lr}
0x41E1EAEA  mov      r4, r0
0x41E1EAEC  mov      r6, r1
0x41E1EAEE  cbz      r1, #0x41e1eb16
0x41E1EAF0  mov      r0, r1
0x41E1EAF2  movs     r1, #0
0x41E1EAF4  bl       #0x41e1e9ac
0x41E1EAF8  mov      r5, r0
0x41E1EAFA  cbz      r4, #0x41e1eb22
0x41E1EAFC  cbz      r0, #0x41e1eb22
0x41E1EAFE  ldr      r2, [r4, #-0x4]
