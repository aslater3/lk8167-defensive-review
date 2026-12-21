  0x41e01e40  add      r7, sp, #8
  0x41e01e42  str      r3, [r7, #0xc]
  0x41e01e44  mov      sl, r0
  0x41e01e46  str      r3, [r7, #0x10]
  0x41e01e48  str      r2, [r7, #0x14]
  0x41e01e4a  str      r3, [r7, #0x18]
  0x41e01e4c  cmp      r0, #0
  0x41e01e4e  beq.w    #0x41e01fde
  0x41e01e52  cmp.w    r1, #0x100
  0x41e01e56  bne.w    #0x41e01fde
  0x41e01e5a  add.w    r0, r7, #0x18
  0x41e01e5e  add.w    r1, r7, #0xc
  0x41e01e62  bl       #0x41e19c64
  0x41e01e66  mov      r6, r0
  0x41e01e68  cmp      r0, #0
  0x41e01e6a  bne.w    #0x41e01fe4
  0x41e01e6e  ldr      r0, [r7, #0x18]
  0x41e01e70  cmp      r0, #0
  0x41e01e72  beq.w    #0x41e01fe4
  0x41e01e76  ldr      r1, [r7, #0xc]
  0x41e01e78  cmp      r1, #0
  0x41e01e7a  beq.w    #0x41e01fe4
  0x41e01e7e  add.w    r0, r7, #0x10
  0x41e01e82  add.w    r1, r7, #0x14
  0x41e01e86  bl       #0x41e01cc8
  0x41e01e8a  cbz      r0, #0x41e01e9e
  0x41e01e8c  ldr      r0, [pc, #0x164]
  0x41e01e8e  mvn      r6, #7
  0x41e01e92  ldr      r1, [pc, #0x164]
  0x41e01e94  add      r0, pc
  0x41e01e96  add      r1, pc
  0x41e01e98  bl       #0x41e1ee1c
  0x41e01e9c  b        #0x41e01fe8
  0x41e01e9e  ldr      r5, [pc, #0x15c]
  0x41e01ea0  str.w    sp, [r7, #4]
  0x41e01ea4  ldr      r4, [r7, #0x10]
  0x41e01ea6  add      r5, pc
  0x41e01ea8  ldr      r5, [r5]
  0x41e01eaa  ldr.w    sb, [r7, #0x14]
  0x41e01eae  ldr      r2, [r5, #8]
  0x41e01eb0  adds     r3, r2, #7
  0x41e01eb2  str      r2, [r7, #0x20]
  0x41e01eb4  bic      r0, r3, #7
  0x41e01eb8  sub.w    sp, sp, r0
  0x41e01ebc  ldr      r0, [pc, #0x140]
  0x41e01ebe  add.w    r8, sp, #8
  0x41e01ec2  add      r0, pc
  0x41e01ec4  bl       #0x41e083bc
  0x41e01ec8  str      r6, [r7, #0x24]
  0x41e01eca  mov      fp, r0
  0x41e01ecc  str      r6, [r7, #0x28]
  0x41e01ece  str      r6, [r7, #0x2c]
  0x41e01ed0  cmp      r4, #0
  0x41e01ed2  beq      #0x41e01f5e
  0x41e01ed4  cmp.w    sb, #0
  0x41e01ed8  beq      #0x41e01f5e
  0x41e01eda  add.w    r0, r7, #0x2c
  0x41e01ede  add.w    r1, r7, #0x28
  0x41e01ee2  bl       #0x41e19ca0
  0x41e01ee6  cmp      r0, #0
  0x41e01ee8  bne      #0x41e01f64
  0x41e01eea  ldr      r2, [r7, #0x2c]
  0x41e01eec  cbz      r2, #0x41e01f64
  0x41e01eee  ldr      r3, [r7, #0x28]
  0x41e01ef0  cbz      r3, #0x41e01f64
  0x41e01ef2  stm.w    sp, {r2, r3}
  0x41e01ef6  mov      r0, r4
  0x41e01ef8  sub.w    r1, sb, #0x100
  0x41e01efc  add.w    r2, r4, #0x150
  0x41e01f00  mov.w    r3, #0x100
  0x41e01f04  bl       #0x41e019a8
  0x41e01f08  cbnz     r0, #0x41e01f6a
  0x41e01f0a  mov      r0, r4
  0x41e01f0c  movs     r1, #0x20
  0x41e01f0e  bl       #0x41e01c34
  0x41e01f12  cbnz     r0, #0x41e01f70
  0x41e01f14  mov      r0, r5
  0x41e01f16  bl       #0x41e08450
  0x41e01f1a  add.w    r1, r7, #0x20
  0x41e01f1e  mov      r0, fp
  0x41e01f20  str      r1, [sp]
  0x41e01f22  mov      r3, r8
  0x41e01f24  add.w    r1, r4, #0x24
  0x41e01f28  ldr      r2, [r4, #0x20]
  0x41e01f2a  bl       #0x41e073d8
  0x41e01f2e  cbnz     r0, #0x41e01f76
  0x41e01f30  add.w    r0, r7, #0x24
  0x41e01f34  add.w    r1, r7, #0x1c
  0x41e01f38  bl       #0x41e01c38
  0x41e01f3c  cbnz     r0, #0x41e01f80
  0x41e01f3e  ldr      r5, [r7, #0x24]
  0x41e01f40  cbz      r5, #0x41e01f80
  0x41e01f42  ldr.w    sb, [r7, #0x1c]
  0x41e01f46  mov      r4, r0
  0x41e01f48  cmp      r4, sb
  0x41e01f4a  beq      #0x41e01f80
  0x41e01f4c  add.w    r0, r5, r4, lsl #5
  0x41e01f50  mov      r1, r8
  0x41e01f52  movs     r2, #0x20
  0x41e01f54  bl       #0x41e1f42c
  0x41e01f58  cbz      r0, #0x41e01f7c
  0x41e01f5a  adds     r4, #1
  0x41e01f5c  b        #0x41e01f48
  0x41e01f5e  mvn      r6, #7
  0x41e01f62  b        #0x41e01f80
  0x41e01f64  mvn      r6, #3
  0x41e01f68  b        #0x41e01f80
  0x41e01f6a  mvn      r6, #4
  0x41e01f6e  b        #0x41e01f80
  0x41e01f70  mvn      r6, #9
  0x41e01f74  b        #0x41e01f80
  0x41e01f76  mvn      r6, #5
  0x41e01f7a  b        #0x41e01f80
  0x41e01f7c  mvn      r6, #0xb
  0x41e01f80  ldr.w    sp, [r7, #4]
  0x41e01f84  cbz      r6, #0x41e01f9e
  0x41e01f86  ldr      r0, [pc, #0x7c]
  0x41e01f88  mov      r2, r6
  0x41e01f8a  ldr      r1, [pc, #0x7c]
  0x41e01f8c  mvn      r6, #8
  0x41e01f90  add      r0, pc
  0x41e01f92  add      r1, pc
  0x41e01f94  bl       #0x41e1ee1c
  0x41e01f98  bl       #0x41e01dc8
  0x41e01f9c  b        #0x41e01fe8
  0x41e01f9e  mov      r4, r6
  0x41e01fa0  ldr      r2, [r7, #0xc]
  0x41e01fa2  cmp      r4, r2
  0x41e01fa4  bhs      #0x41e01fd6
  0x41e01fa6  ldr      r3, [r7, #0x10]
  0x41e01fa8  mov      r2, sl
  0x41e01faa  ldr      r0, [r7, #0x18]
  0x41e01fac  add.w    r1, r3, #0x24
  0x41e01fb0  str      r1, [sp]
  0x41e01fb2  movs     r1, #0x20
  0x41e01fb4  ldr      r5, [r3, #0x20]
  0x41e01fb6  add.w    r0, r0, r4, lsl #5
  0x41e01fba  mov.w    r3, #0x100
  0x41e01fbe  str      r5, [sp, #4]
  0x41e01fc0  bl       #0x41e019a8
  0x41e01fc4  cbnz     r0, #0x41e01fd2
  0x41e01fc6  ldr      r0, [pc, #0x44]
  0x41e01fc8  mov      r1, r4
  0x41e01fca  add      r0, pc
  0x41e01fcc  bl       #0x41e1ee1c
  0x41e01fd0  b        #0x41e01fe8
  0x41e01fd2  adds     r4, #1
  0x41e01fd4  b        #0x41e01fa0
  0x41e01fd6  bl       #0x41e01dc8
  0x41e01fda  movs     r6, #1
  0x41e01fdc  b        #0x41e01fe8
  0x41e01fde  mov.w    r6, #-1
  0x41e01fe2  b        #0x41e01fe8
  0x41e01fe4  mvn      r6, #6
  0x41e01fe8  mov      r0, r6
  0x41e01fea  adds     r7, #0x34
  0x41e01fec  mov      sp, r7
  0x41e01fee  pop.w    {r4, r5, r6, r7, r8, sb, sl, fp, pc}
  0x41e01ff2  nop      
  0x41e01ff4  adds     r4, r1, #6
  0x41e01ff6  movs     r2, r0
  0x41e01ff8  subs     r2, r2, #0
  0x41e01ffa  movs     r2, r0
  0x41e01ffc  adds     r6, r2, #1
  0x41e01ffe  movs     r3, r0
  0x41e02000  asrs     r6, r6, #0x1f
  0x41e02002  movs     r2, r0
  0x41e02004  adds     r4, r6, #2
  0x41e02006  movs     r2, r0
  0x41e02008  adds     r6, r2, #4
  0x41e0200a  movs     r2, r0
  0x41e0200c  adds     r6, r4, #2
  0x41e0200e  movs     r2, r0
  0x41e02010  b.w      #0x41e0836c
  0x41e02014  b.w      #0x41e08204
  0x41e02018  ldr      r3, [r1]
  0x41e0201a  push.w   {r4, r5, r6, r7, r8, sb, sl, fp, lr}
  0x41e0201e  sub      sp, #0x84
  0x41e02020  str      r0, [sp, #0x18]
  0x41e02022  mov      sl, r1
  0x41e02024  cmp      r3, #0
  0x41e02026  str      r2, [sp, #0x1c]
  0x41e02028  ble      #0x41e02038
  0x41e0202a  ldr      r0, [r1, #0xc]
  0x41e0202c  ldr      r1, [r0]
  0x41e0202e  lsls     r4, r1, #0x1f
  0x41e02030  bmi      #0x41e02038
  0x41e02032  mvn      r0, #2
  0x41e02036  b        #0x41e021cc
  0x41e02038  add      r2, sp, #0x30
  0x41e0203a  add.w    r8, sp, #0x20
  0x41e0203e  str      r2, [sp, #0x14]
  0x41e02040  add.w    fp, sp, #0x40
  0x41e02044  add      r6, sp, #0x50
  0x41e02046  add      r7, sp, #0x60
  0x41e02048  add      r5, sp, #0x70
  0x41e0204a  movs     r4, #0
  0x41e0204c  str      r7, [sp]
  0x41e0204e  mov      r0, r8
  0x41e02050  str      r5, [sp, #4]
  0x41e02052  mov      r2, fp
  0x41e02054  str      r4, [sp, #8]
  0x41e02056  mov      r3, r6
  0x41e02058  ldr      r1, [sp, #0x14]
  0x41e0205a  bl       #0x41e03796
  0x41e0205e  cmp      r0, #0
  0x41e02060  bne.w    #0x41e021cc
  0x41e02064  mov      r0, sl
  0x41e02066  mov      r1, r8
  0x41e02068  bl       #0x41e0294c
  0x41e0206c  mov      r4, r0
  0x41e0206e  cmp      r0, #0
  0x41e02070  bne      #0x41e02138
  0x41e02072  ldr      r0, [sp, #0x18]
  0x41e02074  mov      r1, sl
  0x41e02076  ldr      r2, [sp, #0x14]
  0x41e02078  bl       #0x41e04016
  0x41e0207c  mov      r4, r0
  0x41e0207e  cmp      r0, #0
  0x41e02080  bne      #0x41e02138
  0x41e02082  mov      r0, r8
  0x41e02084  mov      r1, fp
  0x41e02086  bl       #0x41e0294c
  0x41e0208a  mov      r4, r0
  0x41e0208c  cmp      r0, #0
  0x41e0208e  bne      #0x41e02138
  0x41e02090  ldr      r0, [sp, #0x14]
  0x41e02092  mov      r1, r6
  0x41e02094  bl       #0x41e0294c
  0x41e02098  mov      r4, r0
  0x41e0209a  cmp      r0, #0
  0x41e0209c  bne      #0x41e02138