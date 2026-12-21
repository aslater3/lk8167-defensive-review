; lk_a.bin 0x41e19254-0x41e19700
0x41e19254: 02 0f 41 ec  mcrr p15, #0, r0, r1, c2
0x41e19258: 1e ff 2f e1  bx lr
0x41e1925c: 10 0f 03 ee  mcr p15, #0, r0, c3, c0, #0
0x41e19260: 1e ff 2f e1  bx lr
0x41e19264: 00 00 a0 e3  mov r0, #0
0x41e19268: 17 0f 08 ee  mcr p15, #0, r0, c8, c7, #0
0x41e1926c: 1e ff 2f e1  bx lr
0x41e19270: 01 d0 a0 e1  mov sp, r1
0x41e19274: 10 ff 2f e1  bx r0
0x41e19278: 1e ff 2f e1  bx lr
0x41e1927c: 1e ff 2f e1  bx lr
0x41e19280: 1e ff 2f e1  bx lr
0x41e19284: 00 00 a0 e3  mov r0, #0
0x41e19288: 1e ff 2f e1  bx lr
0x41e1928c: 01 40 a0 e1  mov r4, r1
0x41e19290: 02 50 a0 e1  mov r5, r2
0x41e19294: 00 f0 a0 e1  mov pc, r0
0x41e19298: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e1929c: 0c d0 4d e2  sub sp, sp, #0xc
0x41e192a0: 0d 00 a0 e1  mov r0, sp
0x41e192a4: 00 10 4f e1  mrs r1, spsr
0x41e192a8: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e192ac: 83 23 00 ea  b #0x41e220c0
0x41e192b0: fe ff ff ea  b #0x41e192b0
0x41e192b4: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e192b8: 0c d0 4d e2  sub sp, sp, #0xc
0x41e192bc: 0d 00 a0 e1  mov r0, sp
0x41e192c0: 00 10 4f e1  mrs r1, spsr
0x41e192c4: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e192c8: 74 23 00 ea  b #0x41e220a0
0x41e192cc: fe ff ff ea  b #0x41e192cc
0x41e192d0: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e192d4: 0c d0 4d e2  sub sp, sp, #0xc
0x41e192d8: 0d 00 a0 e1  mov r0, sp
0x41e192dc: 00 10 4f e1  mrs r1, spsr
0x41e192e0: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e192e4: 7b 23 00 ea  b #0x41e220d8
0x41e192e8: fe ff ff ea  b #0x41e192e8
0x41e192ec: ff 5f 2d e9  push {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, ip, lr}
0x41e192f0: 0c d0 4d e2  sub sp, sp, #0xc
0x41e192f4: 0d 00 a0 e1  mov r0, sp
0x41e192f8: 00 10 4f e1  mrs r1, spsr
0x41e192fc: 02 60 c0 e8  stm r0, {r1, sp, lr} ^
0x41e19300: 72 23 00 ea  b #0x41e220d0
0x41e19304: fe ff ff ea  b #0x41e19304
0x41e19308: fe ff ff ea  b #0x41e19308
0x41e1930c: 70 00 8d e8  stm sp, {r4, r5, r6}
0x41e19310: 0d 40 a0 e1  mov r4, sp
0x41e19314: 04 50 4e e2  sub r5, lr, #4
0x41e19318: 00 60 4f e1  mrs r6, spsr
0x41e1931c: d3 f0 21 e3  msr cpsr_c, #0xd3
0x41e19320: 20 00 2d e9  stmdb sp!, {r5}
0x41e19324: 0f 50 2d e9  push {r0, r1, r2, r3, ip, lr}
0x41e19328: 40 00 2d e9  stmdb sp!, {r6}
0x41e1932c: 70 00 94 e8  ldm r4, {r4, r5, r6}
0x41e19330: 44 10 9f e5  ldr r1, [pc, #0x44]
0x41e19334: 00 00 91 e5  ldr r0, [r1]
0x41e19338: 01 00 80 e2  add r0, r0, #1
0x41e1933c: 00 00 81 e5  str r0, [r1]
0x41e19340: 0d 00 a0 e1  mov r0, sp
0x41e19344: c1 da ff fa  blx #0x41e0fe50
0x41e19348: 00 00 50 e3  cmp r0, #0
0x41e1934c: 69 23 00 1b  blne #0x41e220f8
0x41e19350: 24 10 9f e5  ldr r1, [pc, #0x24]
0x41e19354: 00 00 91 e5  ldr r0, [r1]
0x41e19358: 01 00 40 e2  sub r0, r0, #1
0x41e1935c: 00 00 81 e5  str r0, [r1]
0x41e19360: 01 00 bd e8  ldm sp!, {r0}
0x41e19364: 00 f0 6f e1  msr spsr_fsxc, r0
0x41e19368: 0f d0 fd e8  ldm sp!, {r0, r1, r2, r3, ip, lr, pc} ^
0x41e1936c: 04 e0 4e e2  sub lr, lr, #4
0x41e19370: 0f 50 2d e9  push {r0, r1, r2, r3, ip, lr}
0x41e19374: c1 da ff fa  blx #0x41e0fe80
0x41e19378: 0f 90 fd e8  ldm sp!, {r0, r1, r2, r3, ip, pc} ^
0x41e1937c: 1c 2d e3 41  mvnmi r2, ip, lsl sp
0x41e19380: 01 40 a0 e1  mov r4, r1
0x41e19384: 02 50 a0 e1  mov r5, r2
0x41e19388: 00 60 a0 e1  mov r6, r0
0x41e1938c: 01 01 a0 e3  mov r0, #0x40000000
0x41e19390: c0 10 9f e5  ldr r1, [pc, #0xc0]
0x41e19394: 00 00 81 e5  str r0, [r1]
0x41e19398: 50 0f 1c ee  mrc p15, #0, r0, c12, c0, #2
0x41e1939c: 01 00 80 e3  orr r0, r0, #1
0x41e193a0: 50 0f 0c ee  mcr p15, #0, r0, c12, c0, #2
0x41e193a4: 4f f0 7f f5  dsb sy
0x41e193a8: 6f f0 7f f5  isb sy
0x41e193ac: 50 0f 1c ee  mrc p15, #0, r0, c12, c0, #2
0x41e193b0: 02 00 80 e3  orr r0, r0, #2
0x41e193b4: 50 0f 0c ee  mcr p15, #0, r0, c12, c0, #2
0x41e193b8: 4f f0 7f f5  dsb sy
0x41e193bc: 6f f0 7f f5  isb sy
0x41e193c0: 04 00 a0 e1  mov r0, r4
0x41e193c4: 05 10 a0 e1  mov r1, r5
0x41e193c8: 00 20 a0 e1  mov r2, r0
0x41e193cc: 03 f0 20 e3  wfi 
0x41e193d0: fd ff ff ea  b #0x41e193cc
0x41e193d4: 03 40 a0 e1  mov r4, r3
0x41e193d8: 02 30 a0 e1  mov r3, r2
0x41e193dc: 01 20 a0 e1  mov r2, r1
0x41e193e0: 00 10 a0 e1  mov r1, r0
0x41e193e4: 70 00 9f e5  ldr r0, [pc, #0x70]
0x41e193e8: 70 00 60 e1  smc #0
0x41e193ec: fe ff ff ea  b #0x41e193ec
0x41e193f0: 02 30 a0 e1  mov r3, r2
0x41e193f4: 01 20 a0 e1  mov r2, r1
0x41e193f8: 00 10 a0 e1  mov r1, r0
0x41e193fc: 5c 00 9f e5  ldr r0, [pc, #0x5c]
0x41e19400: 70 00 60 e1  smc #0
0x41e19404: 1e ff 2f e1  bx lr
0x41e19408: 03 40 a0 e1  mov r4, r3
0x41e1940c: 02 30 a0 e1  mov r3, r2
0x41e19410: 01 20 a0 e1  mov r2, r1
0x41e19414: 00 10 a0 e1  mov r1, r0
0x41e19418: 44 00 9f e5  ldr r0, [pc, #0x44]
0x41e1941c: 70 00 60 e1  smc #0
0x41e19420: 1e ff 2f e1  bx lr
0x41e19424: 3c 00 9f e5  ldr r0, [pc, #0x3c]
0x41e19428: 70 00 60 e1  smc #0
0x41e1942c: 1e ff 2f e1  bx lr
0x41e19430: 34 00 9f e5  ldr r0, [pc, #0x34]
0x41e19434: 70 00 60 e1  smc #0
0x41e19438: 1e ff 2f e1  bx lr
0x41e1943c: 01 20 a0 e1  mov r2, r1
0x41e19440: 00 10 a0 e1  mov r1, r0
0x41e19444: 24 00 9f e5  ldr r0, [pc, #0x24]
0x41e19448: 70 00 60 e1  smc #0
0x41e1944c: 1e ff 2f e1  bx lr
0x41e19450: 70 00 60 e1  smc #0
0x41e19454: 1e ff 2f e1  bx lr
0x41e19458: 38 00 20 10  eorne r0, r0, r8, lsr r0
0x41e1945c: 00 02 00 82  andhi r0, r0, #0, #4
0x41e19460: 01 01 00 82  andhi r0, r0, #0x40000000
0x41e19464: 02 01 00 82  andhi r0, r0, #0x80000000
0x41e19468: 03 01 00 82  andhi r0, r0, #0xc0000000
0x41e1946c: 04 01 00 82  andhi r0, r0, #4, #2
0x41e19470: 05 01 00 82  andhi r0, r0, #0x40000001
