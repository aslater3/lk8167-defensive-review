  0x41e1c1c0  cmp      r0, #7
  0x41e1c1c2  beq      #0x41e1c1e4
  0x41e1c1c4  b        #0x41e1c362
  0x41e1c1c6  cmp      r0, #0x61
  0x41e1c1c8  beq      #0x41e1c24e
  0x41e1c1ca  cmp      r0, #0x62
  0x41e1c1cc  beq      #0x41e1c21e
  0x41e1c1ce  b        #0x41e1c362
  0x41e1c1d0  cmp      r0, #0xa
  0x41e1c1d2  bne      #0x41e1c1e4
  0x41e1c1d4  ldr      r0, [pc, #0x29c]
  0x41e1c1d6  add      r0, pc
  0x41e1c1d8  bl       #0x41e1e820
  0x41e1c1dc  ldr      r0, [pc, #0x298]
  0x41e1c1de  add      r0, pc
  0x41e1c1e0  bl       #0x41e1ac98
  0x41e1c1e4  mov      r0, r4
  0x41e1c1e6  ldr      r1, [pc, #0x27c]
  0x41e1c1e8  bl       #0x41e10700
  0x41e1c1ec  cmp      r0, #0
  0x41e1c1ee  bge      #0x41e1c1f8
  0x41e1c1f0  ldr      r0, [pc, #0x288]
  0x41e1c1f2  add      r0, pc
  0x41e1c1f4  bl       #0x41e1ad04
  0x41e1c1f8  bl       #0x41e110f4
  0x41e1c1fc  mov      r1, r0
  0x41e1c1fe  mov      r0, r4
  0x41e1c200  bl       #0x41e10b60
  0x41e1c204  cmp      r0, #0
  0x41e1c206  bge      #0x41e1c210
  0x41e1c208  ldr      r0, [pc, #0x274]
  0x41e1c20a  add      r0, pc
  0x41e1c20c  bl       #0x41e1adb4
  0x41e1c210  mov      r0, r5
  0x41e1c212  bl       #0x41e11714
  0x41e1c216  mov      r1, r0
  0x41e1c218  ldr      r0, [pc, #0x268]
  0x41e1c21a  add      r0, pc
  0x41e1c21c  b        #0x41e1c35e
  0x41e1c21e  ldr      r0, [pc, #0x268]
  0x41e1c220  ldr      r1, [pc, #0x240]
  0x41e1c222  add      r0, pc
  0x41e1c224  bl       #0x41e10700
  0x41e1c228  cmp      r0, #0
  0x41e1c22a  bge      #0x41e1c234
  0x41e1c22c  ldr      r0, [pc, #0x25c]
  0x41e1c22e  add      r0, pc
  0x41e1c230  bl       #0x41e1ad04
  0x41e1c234  bl       #0x41e110f4
  0x41e1c238  mov      r1, r0
  0x41e1c23a  ldr      r0, [pc, #0x254]
  0x41e1c23c  add      r0, pc
  0x41e1c23e  bl       #0x41e10b60
  0x41e1c242  cmp      r0, #0
  0x41e1c244  bge.w    #0x41e1c362
  0x41e1c248  ldr      r0, [pc, #0x248]
  0x41e1c24a  add      r0, pc
  0x41e1c24c  b        #0x41e1c27a
  0x41e1c24e  ldr      r0, [pc, #0x248]
  0x41e1c250  ldr      r1, [pc, #0x210]
  0x41e1c252  add      r0, pc
  0x41e1c254  bl       #0x41e10700
  0x41e1c258  cmp      r0, #0
  0x41e1c25a  bge      #0x41e1c264
  0x41e1c25c  ldr      r0, [pc, #0x23c]
  0x41e1c25e  add      r0, pc
  0x41e1c260  bl       #0x41e1ad04
  0x41e1c264  bl       #0x41e110f4
  0x41e1c268  mov      r1, r0
  0x41e1c26a  ldr      r0, [pc, #0x234]
  0x41e1c26c  add      r0, pc
  0x41e1c26e  bl       #0x41e10b60
  0x41e1c272  cmp      r0, #0
  0x41e1c274  bge      #0x41e1c362
  0x41e1c276  ldr      r0, [pc, #0x22c]
  0x41e1c278  add      r0, pc
  0x41e1c27a  bl       #0x41e1adb4
  0x41e1c27e  b        #0x41e1c362
  0x41e1c280  ldr      r0, [pc, #0x224]
  0x41e1c282  ldr      r1, [pc, #0x1e0]
  0x41e1c284  add      r0, pc
  0x41e1c286  bl       #0x41e109ec
  0x41e1c28a  cmp      r0, #0
  0x41e1c28c  bge      #0x41e1c2de
  0x41e1c28e  ldr      r0, [pc, #0x21c]
  0x41e1c290  add      r0, pc
  0x41e1c292  bl       #0x41e1e820
  0x41e1c296  mov      r0, r4
  0x41e1c298  ldr      r1, [pc, #0x1c8]
  0x41e1c29a  bl       #0x41e10700
  0x41e1c29e  cmp      r0, #0
  0x41e1c2a0  bge      #0x41e1c2aa
  0x41e1c2a2  ldr      r0, [pc, #0x20c]
  0x41e1c2a4  add      r0, pc
  0x41e1c2a6  bl       #0x41e1ad04
  0x41e1c2aa  bl       #0x41e110f4
  0x41e1c2ae  mov      r1, r0
  0x41e1c2b0  mov      r0, r4
  0x41e1c2b2  bl       #0x41e10b60
  0x41e1c2b6  cmn.w    r0, #0xd
  0x41e1c2ba  bne      #0x41e1c2d4
  0x41e1c2bc  ldr      r7, [pc, #0x1f4]
  0x41e1c2be  add      r7, pc
  0x41e1c2c0  mov      r0, r7
  0x41e1c2c2  bl       #0x41e1e820
  0x41e1c2c6  ldr      r0, [pc, #0x1f0]
  0x41e1c2c8  add      r0, pc
  0x41e1c2ca  bl       #0x41e1e820
  0x41e1c2ce  ldr      r0, [pc, #0x1ec]
  0x41e1c2d0  add      r0, pc
  0x41e1c2d2  b        #0x41e1c310
  0x41e1c2d4  cmp      r0, #0
  0x41e1c2d6  bge      #0x41e1c352
  0x41e1c2d8  ldr      r0, [pc, #0x1e4]
  0x41e1c2da  add      r0, pc
  0x41e1c2dc  b        #0x41e1c34e
  0x41e1c2de  ldr      r1, [pc, #0x1e4]
  0x41e1c2e0  ldr      r2, [r7, r1]
  0x41e1c2e2  ldr      r5, [r2]
  0x41e1c2e4  cbz      r5, #0x41e1c2ea
  0x41e1c2e6  ldr      r1, [r5, #0xc]
  0x41e1c2e8  b        #0x41e1c2ec
  0x41e1c2ea  ldr      r1, [pc, #0x178]
  0x41e1c2ec  ldr      r0, [pc, #0x1d8]
  0x41e1c2ee  add      r0, pc
  0x41e1c2f0  bl       #0x41e10d70
  0x41e1c2f4  cmn.w    r0, #0xd
  0x41e1c2f8  bne      #0x41e1c346
  0x41e1c2fa  ldr      r7, [pc, #0x1d0]
  0x41e1c2fc  add      r7, pc
  0x41e1c2fe  mov      r0, r7
  0x41e1c300  bl       #0x41e1e820
  0x41e1c304  ldr      r0, [pc, #0x1c8]
  0x41e1c306  add      r0, pc
  0x41e1c308  bl       #0x41e1e820
  0x41e1c30c  ldr      r0, [pc, #0x1c4]
  0x41e1c30e  add      r0, pc
  0x41e1c310  bl       #0x41e1e820
  0x41e1c314  mov      r0, r7
  0x41e1c316  bl       #0x41e1e820
  0x41e1c31a  bl       #0x41e0df22
  0x41e1c31e  ldr      r0, [pc, #0x1b8]
  0x41e1c320  add      r0, pc
  0x41e1c322  bl       #0x41e12f88
  0x41e1c326  bl       #0x41e13928
  0x41e1c32a  bl       #0x41e19b20
  0x41e1c32e  mov      r8, r0
  0x41e1c330  bl       #0x41e110f4
  0x41e1c334  mov      r1, r8
  0x41e1c336  bl       #0x41e1d060
  0x41e1c33a  bl       #0x41e132d0
  0x41e1c33e  movs     r0, #0
  0x41e1c340  add      sp, #0x1d4
  0x41e1c342  pop.w    {r4, r5, r6, r7, r8, sb, pc}
  0x41e1c346  cmp      r0, #0
  0x41e1c348  bge      #0x41e1c352
  0x41e1c34a  ldr      r0, [pc, #0x190]
  0x41e1c34c  add      r0, pc
  0x41e1c34e  bl       #0x41e1adb4
  0x41e1c352  movs     r0, #0
  0x41e1c354  bl       #0x41e11714
  0x41e1c358  mov      r1, r0
  0x41e1c35a  ldr      r0, [pc, #0x184]
  0x41e1c35c  add      r0, pc
  0x41e1c35e  bl       #0x41e1e820
  0x41e1c362  ldr      r4, [pc, #0x180]
  0x41e1c364  ldr      r0, [pc, #0x15c]
  0x41e1c366  ldr      r4, [r7, r4]
  0x41e1c368  ldr      r5, [r7, r0]
  0x41e1c36a  ldr      r3, [r4]
  0x41e1c36c  cbnz     r3, #0x41e1c376
  0x41e1c36e  ldr      r1, [r5]
  0x41e1c370  cbz      r1, #0x41e1c376
  0x41e1c372  ldr      r2, [r1, #0x10]
  0x41e1c374  str      r2, [r4]
  0x41e1c376  ldr      r3, [r5]
  0x41e1c378  cbz      r3, #0x41e1c396
  0x41e1c37a  ldr      r1, [r4]
  0x41e1c37c  ldr      r0, [r3, #0x14]
  0x41e1c37e  addw     r2, r1, #0xfff
  0x41e1c382  movs     r1, #0
  0x41e1c384  bic      ip, r2, #0xff0
  0x41e1c388  mov      r2, r0
  0x41e1c38a  bic      r3, ip, #0xf
  0x41e1c38e  str      r3, [sp]
  0x41e1c390  movs     r3, #0x1c
  0x41e1c392  bl       #0x41e19784
  0x41e1c396  ldr      r0, [r5]
  0x41e1c398  cbz      r0, #0x41e1c39e
  0x41e1c39a  ldr      r0, [r0, #0x14]
  0x41e1c39c  b        #0x41e1c3a2
  0x41e1c39e  mov.w    r0, #0x44000000
  0x41e1c3a2  ldr      r1, [pc, #0x144]
  0x41e1c3a4  ldr      r2, [r4]
  0x41e1c3a6  ldr      r7, [r7, r1]
  0x41e1c3a8  ldr      r1, [r7]
  0x41e1c3aa  blx      #0x41e1f270
  0x41e1c3ae  ldr      r2, [r5]
  0x41e1c3b0  cbz      r2, #0x41e1c3b6
  0x41e1c3b2  ldr      r3, [r2, #0x14]
  0x41e1c3b4  b        #0x41e1c3ba
  0x41e1c3b6  mov.w    r3, #0x44000000
  0x41e1c3ba  str      r3, [r7]
  0x41e1c3bc  bl       #0x41e19b1c
  0x41e1c3c0  bl       #0x41e19b1e
  0x41e1c3c4  ldr      r7, [r6]
  0x41e1c3c6  bl       #0x41e1ac8c
  0x41e1c3ca  mov      r1, r0
  0x41e1c3cc  mov      r0, r7
  0x41e1c3ce  bl       #0x41e0fb48
  0x41e1c3d2  ldr      r3, [r5]
  0x41e1c3d4  cbz      r3, #0x41e1c3ec
  0x41e1c3d6  ldr      r2, [pc, #0x114]
  0x41e1c3d8  add      r7, sp, #0x40
  0x41e1c3da  mov      r0, r7
  0x41e1c3dc  movs     r1, #0xc8
  0x41e1c3de  adds     r3, #0x40
  0x41e1c3e0  add      r2, pc
  0x41e1c3e2  bl       #0x41e1f1c4
  0x41e1c3e6  mov      r0, r7
  0x41e1c3e8  bl       #0x41e1ac98
  0x41e1c3ec  bl       #0x41e1c0e8
  0x41e1c3f0  bl       #0x41e1d490
  0x41e1c3f4  cmp.w    sb, #0
  0x41e1c3f8  beq      #0x41e1c410
  0x41e1c3fa  ldr      r2, [pc, #0xf4]
  0x41e1c3fc  add      r7, sp, #0x40
  0x41e1c3fe  mov      r0, r7
  0x41e1c400  movs     r1, #0xc8
  0x41e1c402  mov      r3, sb
  0x41e1c404  add      r2, pc
  0x41e1c406  bl       #0x41e1f1c4
  0x41e1c40a  mov      r0, r7
  0x41e1c40c  bl       #0x41e1ac98
  0x41e1c410  ldr      r0, [pc, #0xe0]
  0x41e1c412  add      r0, pc
  0x41e1c414  bl       #0x41e1ac98
  0x41e1c418  mov      r0, r8
  0x41e1c41a  bl       #0x41e18664
  0x41e1c41e  mov      r8, r0