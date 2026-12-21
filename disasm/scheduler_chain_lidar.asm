# scheduler-chain disassembly evidence (lidar build)
# source: images/lidar/lk_a.bin payload @0x200, dsize 0x33d38, base 0x41e00000
# produced for Addendum 6 evidence (adjudication 4, finding F01)
# tool: capstone 5.0.7 (thumb + arm modes as marked)

## IRQ entry shim (ARM) 0x41e1930c
0x41e1930c: 70008de8     stm sp, {r4, r5, r6}
0x41e19310: 0d40a0e1     mov r4, sp
0x41e19314: 04504ee2     sub r5, lr, #4
0x41e19318: 00604fe1     mrs r6, spsr
0x41e1931c: d3f021e3     msr cpsr_c, #0xd3
0x41e19320: 20002de9     stmdb sp!, {r5}
0x41e19324: 0f502de9     push {r0, r1, r2, r3, ip, lr}
0x41e19328: 40002de9     stmdb sp!, {r6}
0x41e1932c: 700094e8     ldm r4, {r4, r5, r6}
0x41e19330: 44109fe5     ldr r1, [pc, #0x44]
0x41e19334: 000091e5     ldr r0, [r1]
0x41e19338: 010080e2     add r0, r0, #1
0x41e1933c: 000081e5     str r0, [r1]
0x41e19340: 0d00a0e1     mov r0, sp
0x41e19344: c1dafffa     blx #0x41e0fe50
0x41e19348: 000050e3     cmp r0, #0
0x41e1934c: 6923001b     blne #0x41e220f8
0x41e19350: 24109fe5     ldr r1, [pc, #0x24]
0x41e19354: 000091e5     ldr r0, [r1]
0x41e19358: 010040e2     sub r0, r0, #1
0x41e1935c: 000081e5     str r0, [r1]
0x41e19360: 0100bde8     ldm sp!, {r0}
0x41e19364: 00f06fe1     msr spsr_fsxc, r0
0x41e19368: 0fd0fde8     ldm sp!, {r0, r1, r2, r3, ip, lr, pc} ^
0x41e1936c: 04e04ee2     sub lr, lr, #4
0x41e19370: 0f502de9     push {r0, r1, r2, r3, ip, lr}
0x41e19374: c1dafffa     blx #0x41e0fe80
0x41e19378: 0f90fde8     ldm sp!, {r0, r1, r2, r3, ip, pc} ^
0x41e1937c: 1c2de341     mvnmi r2, ip, lsl sp
0x41e19380: 0140a0e1     mov r4, r1
0x41e19384: 0250a0e1     mov r5, r2
0x41e19388: 0060a0e1     mov r6, r0
0x41e1938c: 0101a0e3     mov r0, #0x40000000
0x41e19390: c0109fe5     ldr r1, [pc, #0xc0]
0x41e19394: 000081e5     str r0, [r1]
0x41e19398: 500f1cee     mrc p15, #0, r0, c12, c0, #2
0x41e1939c: 010080e3     orr r0, r0, #1
0x41e193a0: 500f0cee     mcr p15, #0, r0, c12, c0, #2
0x41e193a4: 4ff07ff5     dsb sy
0x41e193a8: 6ff07ff5     isb sy
0x41e193ac: 500f1cee     mrc p15, #0, r0, c12, c0, #2

## IRQ dispatcher (Thumb) 0x41e0fe50
0x41e0fe50: 08b5         push {r3, lr}
0x41e0fe52: 0a4b         ldr r3, [pc, #0x28]
0x41e0fe54: 1868         ldr r0, [r3]
0x41e0fe56: a428         cmp r0, #0xa4
0x41e0fe58: 02d1         bne #0x41e0fe60
0x41e0fe5a: 00f057f8     bl #0x41e0ff0c
0x41e0fe5e: 0ae0         b #0x41e0fe76
0x41e0fe60: 6828         cmp r0, #0x68
0x41e0fe62: 02d1         bne #0x41e0fe6a
0x41e0fe64: 03f05cf8     bl #0x41e12f20
0x41e0fe68: 05e0         b #0x41e0fe76
0x41e0fe6a: a0f16e01     sub.w r1, r0, #0x6e
0x41e0fe6e: 0129         cmp r1, #1
0x41e0fe70: 01d8         bhi #0x41e0fe76
0x41e0fe72: 07f0a7ff     bl #0x41e17dc4
0x41e0fe76: 0120         movs r0, #1
0x41e0fe78: 08bd         pop {r3, pc}
0x41e0fe7a: 00bf         nop 
0x41e0fe7c: 0c00         movs r4, r1
0x41e0fe7e: 3210         asrs r2, r6, #0x20
0x41e0fe80: 7047         bx lr
0x41e0fe82: 1f28         cmp r0, #0x1f
0x41e0fe84: 10b5         push {r4, lr}
0x41e0fe86: 14d9         bls #0x41e0feb2
0x41e0fe88: 00f01f04     and r4, r0, #0x1f
0x41e0fe8c: 2038         subs r0, #0x20
0x41e0fe8e: 4309         lsrs r3, r0, #5

## tick handler (Thumb) 0x41e1a294
0x41e1a294: 1e4a         ldr r2, [pc, #0x78]
0x41e1a296: 70b5         push {r4, r5, r6, lr}
0x41e1a298: 7a44         add r2, pc
0x41e1a29a: 1268         ldr r2, [r2]
0x41e1a29c: 1368         ldr r3, [r2]
0x41e1a29e: 1446         mov r4, r2
0x41e1a2a0: 0133         adds r3, #1
0x41e1a2a2: 012b         cmp r3, #1
0x41e1a2a4: 1360         str r3, [r2]
0x41e1a2a6: 01d1         bne #0x41e1a2ac
0x41e1a2a8: fef78cef     blx #0x41e191c4
0x41e1a2ac: 1948         ldr r0, [pc, #0x64]
0x41e1a2ae: 0122         movs r2, #1
0x41e1a2b0: 7844         add r0, pc
0x41e1a2b2: 0068         ldr r0, [r0]
0x41e1a2b4: 0068         ldr r0, [r0]
0x41e1a2b6: 016a         ldr r1, [r0, #0x20]
0x41e1a2b8: 8261         str r2, [r0, #0x18]
0x41e1a2ba: 0029         cmp r1, #0
0x41e1a2bc: 02dd         ble #0x41e1a2c4
0x41e1a2be: fff761fe     bl #0x41e19f84
0x41e1a2c2: 19e0         b #0x41e1a2f8
0x41e1a2c4: dff850c0     ldr.w ip, [pc, #0x50]
0x41e1a2c8: 00f10c05     add.w r5, r0, #0xc
0x41e1a2cc: 4369         ldr r3, [r0, #0x14]
0x41e1a2ce: dff84ce0     ldr.w lr, [pc, #0x4c]
0x41e1a2d2: fc44         add ip, pc
0x41e1a2d4: 5cf83360     ldr.w r6, [ip, r3, lsl #3]
0x41e1a2d8: 0cebc301     add.w r1, ip, r3, lsl #3
0x41e1a2dc: fe44         add lr, pc
0x41e1a2de: 9a40         lsls r2, r3
0x41e1a2e0: c660         str r6, [r0, #0xc]
0x41e1a2e2: 0161         str r1, [r0, #0x10]
0x41e1a2e4: 5cf83300     ldr.w r0, [ip, r3, lsl #3]
0x41e1a2e8: 4560         str r5, [r0, #4]
0x41e1a2ea: 4cf83350     str.w r5, [ip, r3, lsl #3]
0x41e1a2ee: def80030     ldr.w r3, [lr]
0x41e1a2f2: 1a43         orrs r2, r3
0x41e1a2f4: cef80020     str.w r2, [lr]
0x41e1a2f8: fff76afe     bl #0x41e19fd0
0x41e1a2fc: 2268         ldr r2, [r4]
0x41e1a2fe: 551e         subs r5, r2, #1

## scheduler (Thumb) 0x41e19fd0
0x41e19fd0: 224b         ldr r3, [pc, #0x88]
0x41e19fd2: dff88cc0     ldr.w ip, [pc, #0x8c]
0x41e19fd6: f0b5         push {r4, r5, r6, r7, lr}
0x41e19fd8: 7b44         add r3, pc
0x41e19fda: 224e         ldr r6, [pc, #0x88]
0x41e19fdc: fc44         add ip, pc
0x41e19fde: 1a68         ldr r2, [r3]
0x41e19fe0: b2fa82f4     clz r4, r2
0x41e19fe4: c4f11f04     rsb.w r4, r4, #0x1f
0x41e19fe8: 7e44         add r6, pc
0x41e19fea: 3668         ldr r6, [r6]
0x41e19fec: e500         lsls r5, r4, #3
0x41e19fee: 3068         ldr r0, [r6]
0x41e19ff0: b646         mov lr, r6
0x41e19ff2: ac44         add ip, r5
0x41e19ff4: dcf80410     ldr.w r1, [ip, #4]
0x41e19ff8: 6145         cmp r1, ip
0x41e19ffa: 17bf         itett ne
0x41e19ffc: 91e8c000     ldmne.w r1, {r6, r7}
0x41e1a000: 0021         moveq r1, #0
0x41e1a002: 3e60         strne r6, [r7]
0x41e1a004: 0e68         ldrne r6, [r1]
0x41e1a006: 1fbf         itttt ne
0x41e1a008: 7760         strne r7, [r6, #4]
0x41e1a00a: 0027         movne r7, #0
0x41e1a00c: 4f60         strne r7, [r1, #4]
0x41e1a00e: 41f80c79     strne r7, [r1], #-0xc
0x41e1a012: 154f         ldr r7, [pc, #0x54]
0x41e1a014: 7f44         add r7, pc
0x41e1a016: 3d44         add r5, r7
0x41e1a018: 6e68         ldr r6, [r5, #4]
0x41e1a01a: 6645         cmp r6, ip
0x41e1a01c: 06d1         bne #0x41e1a02c
0x41e1a01e: 0123         movs r3, #1
0x41e1a020: a340         lsls r3, r4
0x41e1a022: 124c         ldr r4, [pc, #0x48]
0x41e1a024: 22ea0302     bic.w r2, r2, r3
0x41e1a028: 7c44         add r4, pc
0x41e1a02a: 2260         str r2, [r4]
0x41e1a02c: 8142         cmp r1, r0
0x41e1a02e: 4ff00205     mov.w r5, #2
0x41e1a032: 8d61         str r5, [r1, #0x18]
0x41e1a034: 11d0         beq #0x41e1a05a
0x41e1a036: 0e4e         ldr r6, [pc, #0x38]
0x41e1a038: 0f6a         ldr r7, [r1, #0x20]
0x41e1a03a: cef80010     str.w r1, [lr]
0x41e1a03e: 7e44         add r6, pc
0x41e1a040: 3668         ldr r6, [r6]
0x41e1a042: 3368         ldr r3, [r6]
0x41e1a044: 002f         cmp r7, #0
0x41e1a046: dcbf         itt le
0x41e1a048: 0527         movle r7, #5
0x41e1a04a: 0f62         strle r7, [r1, #0x20]
0x41e1a04c: c361         str r3, [r0, #0x1c]
0x41e1a04e: ca69         ldr r2, [r1, #0x1c]
0x41e1a050: 3260         str r2, [r6]
0x41e1a052: bde8f040     pop.w {r4, r5, r6, r7, lr}
0x41e1a056: fff75dbd     b.w #0x41e19b14
0x41e1a05a: f0bd         pop {r4, r5, r6, r7, pc}
0x41e1a05c: c411         asrs r4, r0, #7
0x41e1a05e: 0200         movs r2, r0

## scheduler tail (Thumb) 0x41e19b14
0x41e19b14: 2c30         adds r0, #0x2c
0x41e19b16: c96a         ldr r1, [r1, #0x2c]
0x41e19b18: 08f0eaba     b.w #0x41e220f0

## interwork trampoline (Thumb 0x41e220f0 = 'bx pc', then ARM from 0x41e220f4)
0x41e220f0: 7847         bx pc                      ; switches to ARM at 0x41e220f4
0x41e220f2: c046         mov r8, r8                 ; (halfword; not executed as insn)
0x41e220f4: 80dbffea     b #0x41e18efc              ; ARM branch to the context switch
0x41e220f8: 04f01fe5     ldr pc, [pc, #-4]          ; ARM; second trampoline (reschedule)

## arm_context_switch (ARM) 0x41e18efc
0x41e18efc: 2c304de2     sub r3, sp, #0x2c
0x41e18f00: 0ec0a0e1     mov ip, lr
0x41e18f04: f07fc3e8     stm r3, {r4, r5, r6, r7, r8, sb, sl, fp, ip, sp, lr} ^
0x41e18f08: 003080e5     str r3, [r0]
0x41e18f0c: 1ff07ff5     clrex 
0x41e18f10: f07fd1e8     ldm r1, {r4, r5, r6, r7, r8, sb, sl, fp, ip, sp, lr} ^
0x41e18f14: 0ce0a0e1     mov lr, ip
0x41e18f18: 2cd081e2     add sp, r1, #0x2c
0x41e18f1c: 1eff2fe1     bx lr

## sparse parse path (Thumb) [0x41e1e148, 0x41e1e6c0) — appended for the
## instruction-absence observation (no cpsid/cpsie/msr among the DECODED
## instructions in this window; undecoded data halfwords annotated below;
## adjudication 5, F15; complete regeneration — zero-padding skipped,
## 565 decoded + 3 .hword data annotations). Control flow enters from the dispatcher at
## 0x41e1e6a8 (bl); fill-loop store at 0x41e1e368/0x41e1e36c.
0x41e1e148: 2de9f04f     push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1e14c: 91b0         sub sp, #0x44
0x41e1e14e: 0646         mov r6, r0
0x41e1e150: 0c46         mov r4, r1
0x41e1e152: f5f739fc     bl #0x41e139c8
0x41e1e156: 431c         adds r3, r0, #1
0x41e1e158: 0546         mov r5, r0
0x41e1e15a: 02d1         bne #0x41e1e162
0x41e1e15c: ab48         ldr r0, [pc, #0x2ac]
0x41e1e15e: 7844         add r0, pc
0x41e1e160: 0be0         b #0x41e1e17a
0x41e1e162: f5f76bfc     bl #0x41e13a3c
0x41e1e166: 0b46         mov r3, r1
0x41e1e168: cde90401     strd r0, r1, [sp, #0x10]
0x41e1e16c: 0133         adds r3, #1
0x41e1e16e: 08bf         it eq
0x41e1e170: b0f1ff3f     cmp.w r0, #-1
0x41e1e174: 06d1         bne #0x41e1e184
0x41e1e176: a648         ldr r0, [pc, #0x298]
0x41e1e178: 7844         add r0, pc
0x41e1e17a: 11b0         add sp, #0x44
0x41e1e17c: bde8f04f     pop.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1e180: fef736be     b.w #0x41e1cdf0
0x41e1e184: dde90401     ldrd r0, r1, [sp, #0x10]
0x41e1e188: 2a46         mov r2, r5
0x41e1e18a: cde90001     strd r0, r1, [sp]
0x41e1e18e: 3146         mov r1, r6
0x41e1e190: a048         ldr r0, [pc, #0x280]
0x41e1e192: 7844         add r0, pc
0x41e1e194: 00f044fb     bl #0x41e1e820
0x41e1e198: 2846         mov r0, r5
0x41e1e19a: f5f73dfc     bl #0x41e13a18
0x41e1e19e: 0a90         str r0, [sp, #0x28]
0x41e1e1a0: 2846         mov r0, r5
0x41e1e1a2: f5f777fc     bl #0x41e13a94
0x41e1e1a6: e568         ldr r5, [r4, #0xc]
0x41e1e1a8: 0f46         mov r7, r1
0x41e1e1aa: 2169         ldr r1, [r4, #0x10]
0x41e1e1ac: 0646         mov r6, r0
0x41e1e1ae: 9a48         ldr r0, [pc, #0x268]
0x41e1e1b0: cde90067     strd r6, r7, [sp]
0x41e1e1b4: a5fb0123     umull r2, r3, r5, r1
0x41e1e1b8: 7844         add r0, pc
0x41e1e1ba: 00f031fb     bl #0x41e1e820
0x41e1e1be: 2269         ldr r2, [r4, #0x10]
0x41e1e1c0: e368         ldr r3, [r4, #0xc]
0x41e1e1c2: a3fb0223     umull r2, r3, r3, r2
0x41e1e1c6: 9f42         cmp r7, r3
0x41e1e1c8: 08bf         it eq
0x41e1e1ca: 9642         cmp r6, r2
0x41e1e1cc: 02d2         bhs #0x41e1e1d4
0x41e1e1ce: 9348         ldr r0, [pc, #0x24c]
0x41e1e1d0: 7844         add r0, pc
0x41e1e1d2: d2e7         b #0x41e1e17a
0x41e1e1d4: 2789         ldrh r7, [r4, #8]
0x41e1e1d6: 9248         ldr r0, [pc, #0x248]
0x41e1e1d8: 1c2f         cmp r7, #0x1c
0x41e1e1da: 04eb0706     add.w r6, r4, r7
0x41e1e1de: 7844         add r0, pc
0x41e1e1e0: 84bf         itt hi
0x41e1e1e2: 1c3f         subs r7, #0x1c
0x41e1e1e4: f619         adds r6, r6, r7
0x41e1e1e6: 00f01bfb     bl #0x41e1e820
0x41e1e1ea: 8e48         ldr r0, [pc, #0x238]
0x41e1e1ec: 2168         ldr r1, [r4]
0x41e1e1ee: 7844         add r0, pc
0x41e1e1f0: 00f016fb     bl #0x41e1e820
0x41e1e1f4: 8c48         ldr r0, [pc, #0x230]
0x41e1e1f6: a188         ldrh r1, [r4, #4]
0x41e1e1f8: 7844         add r0, pc
0x41e1e1fa: 00f011fb     bl #0x41e1e820
0x41e1e1fe: 8b48         ldr r0, [pc, #0x22c]
0x41e1e200: e188         ldrh r1, [r4, #6]
0x41e1e202: 7844         add r0, pc
0x41e1e204: 00f00cfb     bl #0x41e1e820
0x41e1e208: 8948         ldr r0, [pc, #0x224]
0x41e1e20a: 2189         ldrh r1, [r4, #8]
0x41e1e20c: 7844         add r0, pc
0x41e1e20e: 00f007fb     bl #0x41e1e820
0x41e1e212: 8848         ldr r0, [pc, #0x220]
0x41e1e214: 6189         ldrh r1, [r4, #0xa]
0x41e1e216: 7844         add r0, pc
0x41e1e218: 00f002fb     bl #0x41e1e820
0x41e1e21c: 8648         ldr r0, [pc, #0x218]
0x41e1e21e: e168         ldr r1, [r4, #0xc]
0x41e1e220: 7844         add r0, pc
0x41e1e222: 00f0fdfa     bl #0x41e1e820
0x41e1e226: 8548         ldr r0, [pc, #0x214]
0x41e1e228: 2169         ldr r1, [r4, #0x10]
0x41e1e22a: 7844         add r0, pc
0x41e1e22c: 00f0f8fa     bl #0x41e1e820
0x41e1e230: 8348         ldr r0, [pc, #0x20c]
0x41e1e232: 6169         ldr r1, [r4, #0x14]
0x41e1e234: 7844         add r0, pc
0x41e1e236: 00f0f3fa     bl #0x41e1e820
0x41e1e23a: e168         ldr r1, [r4, #0xc]
0x41e1e23c: 4020         movs r0, #0x40
0x41e1e23e: 3f31         adds r1, #0x3f
0x41e1e240: 21f03f01     bic r1, r1, #0x3f
0x41e1e244: 00f0e5ff     bl #0x41e1f212
0x41e1e248: 8346         mov fp, r0
0x41e1e24a: 88b1         cbz r0, #0x41e1e270
0x41e1e24c: 7d48         ldr r0, [pc, #0x1f4]
0x41e1e24e: 0025         movs r5, #0
0x41e1e250: 7d4a         ldr r2, [pc, #0x1f4]
0x41e1e252: 7e4b         ldr r3, [pc, #0x1f8]
0x41e1e254: 7e4f         ldr r7, [pc, #0x1f8]
0x41e1e256: 7844         add r0, pc
0x41e1e258: 7e49         ldr r1, [pc, #0x1f8]
0x41e1e25a: 7a44         add r2, pc
0x41e1e25c: 7b44         add r3, pc
0x41e1e25e: 0795         str r5, [sp, #0x1c]
0x41e1e260: 7f44         add r7, pc
0x41e1e262: 0b90         str r0, [sp, #0x2c]
0x41e1e264: 7944         add r1, pc
0x41e1e266: 0c92         str r2, [sp, #0x30]
0x41e1e268: 0d93         str r3, [sp, #0x34]
0x41e1e26a: 0e97         str r7, [sp, #0x38]
0x41e1e26c: 0f91         str r1, [sp, #0x3c]
0x41e1e26e: 0de0         b #0x41e1e28c
0x41e1e270: 7948         ldr r0, [pc, #0x1e4]
0x41e1e272: 7844         add r0, pc
0x41e1e274: 81e7         b #0x41e1e17a
0x41e1e276: 0e98         ldr r0, [sp, #0x38]
0x41e1e278: 2946         mov r1, r5
0x41e1e27a: 00f0d1fa     bl #0x41e1e820
0x41e1e27e: 7668         ldr r6, [r6, #4]
0x41e1e280: 2e44         add r6, r5
0x41e1e282: 079d         ldr r5, [sp, #0x1c]
0x41e1e284: 0135         adds r5, #1
0x41e1e286: 0795         str r5, [sp, #0x1c]
0x41e1e288: 3546         mov r5, r6
0x41e1e28a: 3e46         mov r6, r7
0x41e1e28c: 6369         ldr r3, [r4, #0x14]
0x41e1e28e: 0798         ldr r0, [sp, #0x1c]
0x41e1e290: 9842         cmp r0, r3
0x41e1e292: 80f0a480     bhs.w #0x41e1e3de
0x41e1e296: 6089         ldrh r0, [r4, #0xa]
0x41e1e298: 06f10c07     add.w r7, r6, #0xc
0x41e1e29c: b6f80080     ldrh.w r8, [r6]
0x41e1e2a0: e168         ldr r1, [r4, #0xc]
0x41e1e2a2: 7268         ldr r2, [r6, #4]
0x41e1e2a4: 0c28         cmp r0, #0xc
0x41e1e2a6: a8f54a49     sub.w sb, r8, #0xca00
0x41e1e2aa: 88bf         it hi
0x41e1e2ac: a0f10c03     sub.w r3, r0, #0xc
0x41e1e2b0: a9f1c10c     sub.w ip, sb, #0xc1
0x41e1e2b4: 88bf         it hi
0x41e1e2b6: ff18         adds r7, r7, r3
0x41e1e2b8: 01fb02fa     mul sl, r1, r2
0x41e1e2bc: bcf1030f     cmp.w ip, #3
0x41e1e2c0: 00f28680     bhi.w #0x41e1e3d0
0x41e1e2c4: 0ff2080e     addw lr, pc, #8
0x41e1e2c8: 5ef82c30     ldr.w r3, [lr, ip, lsl #2]
0x41e1e2cc: 9e44         add lr, r3
0x41e1e2ce: 7047         bx lr
0x41e1e2d0: 1100         movs r1, r2
0x41e1e2d4: 5900         lsls r1, r3, #1
0x41e1e2d8: a7ff           .hword 0xffa7 (undecodable; bytes shown raw, value LE)
0x41e1e2da: ffff           .hword 0xffff (undecodable; bytes shown raw, value LE)
0x41e1e2dc: e300         lsls r3, r4, #3
0x41e1e2e0: b268         ldr r2, [r6, #8]
0x41e1e2e2: 5044         add r0, sl
0x41e1e2e4: 8242         cmp r2, r0
0x41e1e2e6: 02d0         beq #0x41e1e2ee
0x41e1e2e8: 5c48         ldr r0, [pc, #0x170]
0x41e1e2ea: 7844         add r0, pc
0x41e1e2ec: 45e7         b #0x41e1e17a
0x41e1e2ee: dde90489     ldrd r8, sb, [sp, #0x10]
0x41e1e2f2: 5246         mov r2, sl
0x41e1e2f4: 0f98         ldr r0, [sp, #0x3c]
0x41e1e2f6: e1fb0589     umlal r8, sb, r1, r5
0x41e1e2fa: 6943         muls r1, r5, r1
0x41e1e2fc: cde90889     strd r8, sb, [sp, #0x20]
0x41e1e300: 00f08efa     bl #0x41e1e820
0x41e1e304: 0023         movs r3, #0
0x41e1e306: 5246         mov r2, sl
0x41e1e308: 9946         mov sb, r3
0x41e1e30a: cde90223     strd r2, r3, [sp, #8]
0x41e1e30e: 0097         str r7, [sp]
0x41e1e310: 0a98         ldr r0, [sp, #0x28]
0x41e1e312: dde90823     ldrd r2, r3, [sp, #0x20]
0x41e1e316: f5f771fc     bl #0x41e13bfc
0x41e1e31a: 4945         cmp r1, sb
0x41e1e31c: 08bf         it eq
0x41e1e31e: 5045         cmp r0, sl
0x41e1e320: 52d0         beq #0x41e1e3c8
0x41e1e322: 4f48         ldr r0, [pc, #0x13c]
0x41e1e324: 7844         add r0, pc
0x41e1e326: 28e7         b #0x41e1e17a
0x41e1e328: 3f31         adds r1, #0x3f
0x41e1e32a: 0c98         ldr r0, [sp, #0x30]
0x41e1e32c: 21f03f01     bic r1, r1, #0x3f
0x41e1e330: 40f2be22     movw r2, #0x2be
0x41e1e334: 8de80204     stm.w sp, {r1, sl}
0x41e1e338: 0d99         ldr r1, [sp, #0x34]
0x41e1e33a: 3b68         ldr r3, [r7]
0x41e1e33c: 00f070fa     bl #0x41e1e820
0x41e1e340: 6389         ldrh r3, [r4, #0xa]
0x41e1e342: b668         ldr r6, [r6, #8]
0x41e1e344: 0433         adds r3, #4
0x41e1e346: 9e42         cmp r6, r3
0x41e1e348: 02d0         beq #0x41e1e350
0x41e1e34a: 4648         ldr r0, [pc, #0x118]
0x41e1e34c: 7844         add r0, pc
0x41e1e34e: 14e7         b #0x41e1e17a
0x41e1e350: e668         ldr r6, [r4, #0xc]
0x41e1e352: 5046         mov r0, sl
0x41e1e354: d7f80080     ldr.w r8, [r7]
0x41e1e358: d946         mov sb, fp
0x41e1e35a: 3146         mov r1, r6
0x41e1e35c: 03f02afc     bl #0x41e21bb4
0x41e1e360: 26f00301     bic r1, r6, #3
0x41e1e364: 0beb0103     add.w r3, fp, r1
0x41e1e368: 9945         cmp sb, r3
0x41e1e36a: 02d0         beq #0x41e1e372
0x41e1e36c: 49f8048b     str r8, [sb], #4
0x41e1e370: fae7         b #0x41e1e368
0x41e1e372: 2e18         adds r6, r5, r0
0x41e1e374: 4ff0000a     mov.w sl, #0
0x41e1e378: b542         cmp r5, r6
0x41e1e37a: 2ed0         beq #0x41e1e3da
0x41e1e37c: e268         ldr r2, [r4, #0xc]
0x41e1e37e: dde90489     ldrd r8, sb, [sp, #0x10]
0x41e1e382: cdf800b0     str.w fp, [sp]
0x41e1e386: 0292         str r2, [sp, #8]
0x41e1e388: cdf80ca0     str.w sl, [sp, #0xc]
0x41e1e38c: e2fb0589     umlal r8, sb, r2, r5
0x41e1e390: 0a98         ldr r0, [sp, #0x28]
0x41e1e392: 4246         mov r2, r8
0x41e1e394: 4b46         mov r3, sb
0x41e1e396: f5f731fc     bl #0x41e13bfc
0x41e1e39a: e268         ldr r2, [r4, #0xc]
0x41e1e39c: 4ff00008     mov.w r8, #0
0x41e1e3a0: 4145         cmp r1, r8
0x41e1e3a2: 08bf         it eq
0x41e1e3a4: 9042         cmp r0, r2
0x41e1e3a6: 02d0         beq #0x41e1e3ae
0x41e1e3a8: 2f48         ldr r0, [pc, #0xbc]
0x41e1e3aa: 7844         add r0, pc
0x41e1e3ac: 12e0         b #0x41e1e3d4
0x41e1e3ae: 0135         adds r5, #1
0x41e1e3b0: e2e7         b #0x41e1e378
0x41e1e3b2: 2946         mov r1, r5
0x41e1e3b4: 0b98         ldr r0, [sp, #0x2c]
0x41e1e3b6: 00f033fa     bl #0x41e1e820
0x41e1e3ba: 6189         ldrh r1, [r4, #0xa]
0x41e1e3bc: b268         ldr r2, [r6, #8]
0x41e1e3be: 8a42         cmp r2, r1
0x41e1e3c0: 02d0         beq #0x41e1e3c8
0x41e1e3c2: 2a48         ldr r0, [pc, #0xa8]
0x41e1e3c4: 7844         add r0, pc
0x41e1e3c6: 05e0         b #0x41e1e3d4
0x41e1e3c8: 7668         ldr r6, [r6, #4]
0x41e1e3ca: 5744         add r7, sl
0x41e1e3cc: 2e44         add r6, r5
0x41e1e3ce: 58e7         b #0x41e1e282
0x41e1e3d0: 2748         ldr r0, [pc, #0x9c]
0x41e1e3d2: 7844         add r0, pc
0x41e1e3d4: fef70cfd     bl #0x41e1cdf0
0x41e1e3d8: 11e0         b #0x41e1e3fe
0x41e1e3da: 0437         adds r7, #4
0x41e1e3dc: 51e7         b #0x41e1e282
0x41e1e3de: 2548         ldr r0, [pc, #0x94]
0x41e1e3e0: 2946         mov r1, r5
0x41e1e3e2: 2269         ldr r2, [r4, #0x10]
0x41e1e3e4: 7844         add r0, pc
0x41e1e3e6: 00f01bfa     bl #0x41e1e820
0x41e1e3ea: 2469         ldr r4, [r4, #0x10]
0x41e1e3ec: a542         cmp r5, r4
0x41e1e3ee: 02d0         beq #0x41e1e3f6
0x41e1e3f0: 2148         ldr r0, [pc, #0x84]
0x41e1e3f2: 7844         add r0, pc
0x41e1e3f4: eee7         b #0x41e1e3d4
0x41e1e3f6: 2148         ldr r0, [pc, #0x84]
0x41e1e3f8: 7844         add r0, pc
0x41e1e3fa: fef7cffd     bl #0x41e1cf9c
0x41e1e3fe: 5846         mov r0, fp
0x41e1e400: 11b0         add sp, #0x44
0x41e1e402: bde8f04f     pop.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1e406: 00f024bf     b.w #0x41e1f252
0x41e1e40a: 00bf         nop 
0x41e1e40c: fcff           .hword 0xfffc (undecodable; bytes shown raw, value LE)
0x41e1e410: 9c00         lsls r4, r3, #2
0x41e1e412: 0100         movs r1, r0
0x41e1e414: 9c00         lsls r4, r3, #2
0x41e1e416: 0100         movs r1, r0
0x41e1e418: a000         lsls r0, r4, #2
0x41e1e41a: 0100         movs r1, r0
0x41e1e41c: b700         lsls r7, r6, #2
0x41e1e41e: 0100         movs r1, r0
0x41e1e420: ca00         lsls r2, r1, #3
0x41e1e422: 0100         movs r1, r0
0x41e1e424: d700         lsls r7, r2, #3
0x41e1e426: 0100         movs r1, r0
0x41e1e428: da00         lsls r2, r3, #3
0x41e1e42a: 0100         movs r1, r0
0x41e1e42c: e500         lsls r5, r4, #3
0x41e1e42e: 0100         movs r1, r0
0x41e1e430: f000         lsls r0, r6, #3
0x41e1e432: 0100         movs r1, r0
0x41e1e434: f700         lsls r7, r6, #3
0x41e1e436: 0100         movs r1, r0
0x41e1e438: ff00         lsls r7, r7, #3
0x41e1e43a: 0100         movs r1, r0
0x41e1e43c: 0101         lsls r1, r0, #4
0x41e1e43e: 0100         movs r1, r0
0x41e1e440: 0701         lsls r7, r0, #4
0x41e1e442: 0100         movs r1, r0
0x41e1e444: 1302         lsls r3, r2, #8
0x41e1e446: 0100         movs r1, r0
0x41e1e448: 8801         lsls r0, r1, #6
0x41e1e44a: 0100         movs r1, r0
0x41e1e44c: 18fe0000     cdp2 p0, #1, c0, c8, c0, #0
0x41e1e450: 5e01         lsls r6, r3, #5
0x41e1e452: 0100         movs r1, r0
0x41e1e454: 3001         lsls r0, r6, #4
0x41e1e456: 0100         movs r1, r0
0x41e1e458: db00         lsls r3, r3, #3
0x41e1e45a: 0100         movs r1, r0
0x41e1e45c: 8600         lsls r6, r0, #2
0x41e1e45e: 0100         movs r1, r0
0x41e1e460: 3101         lsls r1, r6, #4
0x41e1e462: 0100         movs r1, r0
0x41e1e464: d400         lsls r4, r2, #3
0x41e1e466: 0100         movs r1, r0
0x41e1e468: 9b00         lsls r3, r3, #2
0x41e1e46a: 0100         movs r1, r0
0x41e1e46c: d200         lsls r2, r2, #3
0x41e1e46e: 0100         movs r1, r0
0x41e1e470: ee00         lsls r6, r5, #3
0x41e1e472: 0100         movs r1, r0
0x41e1e474: ef00         lsls r7, r5, #3
0x41e1e476: 0100         movs r1, r0
0x41e1e478: 0f01         lsls r7, r1, #4
0x41e1e47a: 0100         movs r1, r0
0x41e1e47c: c2a7         adr r7, #0x308
0x41e1e480: 2de9f84f     push.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1e484: 0546         mov r5, r0
0x41e1e486: dff81881     ldr.w r8, [pc, #0x118]
0x41e1e48a: 0c46         mov r4, r1
0x41e1e48c: 1646         mov r6, r2
0x41e1e48e: 1768         ldr r7, [r2]
0x41e1e490: f844         add r8, pc
0x41e1e492: 4046         mov r0, r8
0x41e1e494: 01f018f8     bl #0x41e1f4c8
0x41e1e498: 4146         mov r1, r8
0x41e1e49a: 0246         mov r2, r0
0x41e1e49c: 2846         mov r0, r5
0x41e1e49e: 00f0c5ff     bl #0x41e1f42c
0x41e1e4a2: 70b1         cbz r0, #0x41e1e4c2
0x41e1e4a4: dff8fc90     ldr.w sb, [pc, #0xfc]
0x41e1e4a8: f944         add sb, pc
0x41e1e4aa: 4846         mov r0, sb
0x41e1e4ac: 01f00cf8     bl #0x41e1f4c8
0x41e1e4b0: 4946         mov r1, sb
0x41e1e4b2: 0246         mov r2, r0
0x41e1e4b4: 2846         mov r0, r5
0x41e1e4b6: 00f0b9ff     bl #0x41e1f42c
0x41e1e4ba: 0028         cmp r0, #0
0x41e1e4bc: 68d1         bne #0x41e1e590
0x41e1e4be: 8346         mov fp, r0
0x41e1e4c0: 01e0         b #0x41e1e4c6
0x41e1e4c2: 4ff0010b     mov.w fp, #1
0x41e1e4c6: b7f1507f     cmp.w r7, #0x3400000
0x41e1e4ca: 64d8         bhi #0x41e1e596
0x41e1e4cc: dff8d880     ldr.w r8, [pc, #0xd8]
0x41e1e4d0: 04f1986a     add.w sl, r4, #0x4c00000
0x41e1e4d4: 2146         mov r1, r4
0x41e1e4d6: 3a46         mov r2, r7
0x41e1e4d8: 5046         mov r0, sl
0x41e1e4da: 00f0caee     blx #0x41e1f270
0x41e1e4de: f844         add r8, pc
0x41e1e4e0: 0021         movs r1, #0
0x41e1e4e2: 4ff40052     mov.w r2, #0x2000
0x41e1e4e6: 2046         mov r0, r4
0x41e1e4e8: 00f048ef     blx #0x41e1f37c
0x41e1e4ec: 4046         mov r0, r8
0x41e1e4ee: 2146         mov r1, r4
0x41e1e4f0: 0022         movs r2, #0
0x41e1e4f2: 4ff41873     mov.w r3, #0x260
0x41e1e4f6: f2f7cffc     bl #0x41e10e98
0x41e1e4fa: 0028         cmp r0, #0
0x41e1e4fc: 4ddb         blt #0x41e1e59a
0x41e1e4fe: 626a         ldr r2, [r4, #0x24]
0x41e1e500: bbf1010f     cmp.w fp, #1
0x41e1e504: 04eb0209     add.w sb, r4, r2
0x41e1e508: 1cd1         bne #0x41e1e544
0x41e1e50a: 5146         mov r1, sl
0x41e1e50c: 3a46         mov r2, r7
0x41e1e50e: 4846         mov r0, sb
0x41e1e510: 00f0aeee     blx #0x41e1f270
0x41e1e514: 606a         ldr r0, [r4, #0x24]
0x41e1e516: a268         ldr r2, [r4, #8]
0x41e1e518: 00f1ff3c     add.w ip, r0, #-1
0x41e1e51c: c0f1000e     rsb.w lr, r0, #0
0x41e1e520: 4300         lsls r3, r0, #1
0x41e1e522: bc44         add ip, r7
0x41e1e524: cc44         add ip, sb
0x41e1e526: 03f1ff3b     add.w fp, r3, #-1
0x41e1e52a: 4046         mov r0, r8
0x41e1e52c: 5a44         add r2, fp
0x41e1e52e: 0cea0e01     and.w r1, ip, lr
0x41e1e532: 02ea0e02     and.w r2, r2, lr
0x41e1e536: 2369         ldr r3, [r4, #0x10]
0x41e1e538: f2f7aefc     bl #0x41e10e98
0x41e1e53c: 0028         cmp r0, #0
0x41e1e53e: 2cdb         blt #0x41e1e59a
0x41e1e540: a760         str r7, [r4, #8]
0x41e1e542: 13e0         b #0x41e1e56c
0x41e1e544: 4046         mov r0, r8
0x41e1e546: 4946         mov r1, sb
0x41e1e548: a368         ldr r3, [r4, #8]
0x41e1e54a: f2f7a5fc     bl #0x41e10e98
0x41e1e54e: 0028         cmp r0, #0
0x41e1e550: 23db         blt #0x41e1e59a
0x41e1e552: 606a         ldr r0, [r4, #0x24]
0x41e1e554: a368         ldr r3, [r4, #8]
0x41e1e556: 4242         rsbs r2, r0, #0
0x41e1e558: 0344         add r3, r0
0x41e1e55a: 591e         subs r1, r3, #1
0x41e1e55c: 8944         add sb, r1
0x41e1e55e: 5146         mov r1, sl
0x41e1e560: 09ea0200     and.w r0, sb, r2
0x41e1e564: 3a46         mov r2, r7
0x41e1e566: 00f084ee     blx #0x41e1f270
0x41e1e56a: 2761         str r7, [r4, #0x10]
0x41e1e56c: 676a         ldr r7, [r4, #0x24]
0x41e1e56e: a068         ldr r0, [r4, #8]
0x41e1e570: 2469         ldr r4, [r4, #0x10]
0x41e1e572: 7942         rsbs r1, r7, #0
0x41e1e574: 3844         add r0, r7
0x41e1e576: 3c44         add r4, r7
0x41e1e578: 431e         subs r3, r0, #1
0x41e1e57a: 621e         subs r2, r4, #1
0x41e1e57c: 0b40         ands r3, r1
0x41e1e57e: 1140         ands r1, r2
0x41e1e580: 2846         mov r0, r5
0x41e1e582: 0b44         add r3, r1
0x41e1e584: 0949         ldr r1, [pc, #0x24]
0x41e1e586: 1f44         add r7, r3
0x41e1e588: 3760         str r7, [r6]
0x41e1e58a: 7944         add r1, pc
0x41e1e58c: 00f06dff     bl #0x41e1f46a
0x41e1e590: 0020         movs r0, #0
0x41e1e592: bde8f88f     pop.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}
0x41e1e596: 6ff00b00     mvn r0, #0xb
0x41e1e59a: bde8f88f     pop.w {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}
0x41e1e59e: 00bf         nop 
0x41e1e5a0: 8c00         lsls r4, r1, #2
0x41e1e5a2: 0100         movs r1, r0
0x41e1e5a4: 7b00         lsls r3, r7, #1
0x41e1e5a6: 0100         movs r1, r0
0x41e1e5a8: bbe4         b #0x41e1df22
0x41e1e5ac: 0fe4         b #0x41e1ddce
0x41e1e5b0: 2de9f04f     push.w {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1e5b4: 85b0         sub sp, #0x14
0x41e1e5b6: 0446         mov r4, r0
0x41e1e5b8: 0d46         mov r5, r1
0x41e1e5ba: 1646         mov r6, r2
0x41e1e5bc: 0392         str r2, [sp, #0xc]
0x41e1e5be: 22b9         cbnz r2, #0x41e1e5ca
0x41e1e5c0: 4048         ldr r0, [pc, #0x100]
0x41e1e5c2: 7844         add r0, pc
0x41e1e5c4: fef7eafc     bl #0x41e1cf9c
0x41e1e5c8: 76e0         b #0x41e1e6b8
0x41e1e5ca: 3f49         ldr r1, [pc, #0xfc]
0x41e1e5cc: 0527         movs r7, #5
0x41e1e5ce: dff8fc80     ldr.w r8, [pc, #0xfc]
0x41e1e5d2: dff8fc90     ldr.w sb, [pc, #0xfc]
0x41e1e5d6: 7944         add r1, pc
0x41e1e5d8: dff8f8a0     ldr.w sl, [pc, #0xf8]
0x41e1e5dc: dff8f8b0     ldr.w fp, [pc, #0xf8]
0x41e1e5e0: f844         add r8, pc
0x41e1e5e2: 00f034ff     bl #0x41e1f44e
0x41e1e5e6: 3d4b         ldr r3, [pc, #0xf4]
0x41e1e5e8: f944         add sb, pc
0x41e1e5ea: 0090         str r0, [sp]
0x41e1e5ec: fa44         add sl, pc
0x41e1e5ee: 3c48         ldr r0, [pc, #0xf0]
0x41e1e5f0: fb44         add fp, pc
0x41e1e5f2: 7b44         add r3, pc
0x41e1e5f4: 0193         str r3, [sp, #4]
0x41e1e5f6: 7844         add r0, pc
0x41e1e5f8: 0290         str r0, [sp, #8]
0x41e1e5fa: 0099         ldr r1, [sp]
0x41e1e5fc: 0029         cmp r1, #0
0x41e1e5fe: 35d1         bne #0x41e1e66c
0x41e1e600: 05f10804     add.w r4, r5, #8
0x41e1e604: 4146         mov r1, r8
0x41e1e606: 2046         mov r0, r4
0x41e1e608: 0222         movs r2, #2
0x41e1e60a: 00f071ff     bl #0x41e1f4f0
0x41e1e60e: 30b1         cbz r0, #0x41e1e61e
0x41e1e610: 3449         ldr r1, [pc, #0xd0]
0x41e1e612: 2046         mov r0, r4
0x41e1e614: 0222         movs r2, #2
0x41e1e616: 7944         add r1, pc
0x41e1e618: 00f06aff     bl #0x41e1f4f0
0x41e1e61c: 18b9         cbnz r0, #0x41e1e626
0x41e1e61e: 324c         ldr r4, [pc, #0xc8]
0x41e1e620: 6a68         ldr r2, [r5, #4]
0x41e1e622: 7c44         add r4, pc
0x41e1e624: 0392         str r2, [sp, #0xc]
0x41e1e626: 2046         mov r0, r4
0x41e1e628: 0199         ldr r1, [sp, #4]
0x41e1e62a: 0422         movs r2, #4
0x41e1e62c: 00f060ff     bl #0x41e1f4f0
0x41e1e630: 30b1         cbz r0, #0x41e1e640
0x41e1e632: 2e49         ldr r1, [pc, #0xb8]
0x41e1e634: 2046         mov r0, r4
0x41e1e636: 0422         movs r2, #4
0x41e1e638: 7944         add r1, pc
0x41e1e63a: 00f059ff     bl #0x41e1f4f0
0x41e1e63e: 10b9         cbnz r0, #0x41e1e646
0x41e1e640: 6c68         ldr r4, [r5, #4]
0x41e1e642: 0394         str r4, [sp, #0xc]
0x41e1e644: 5c46         mov r4, fp
0x41e1e646: 2046         mov r0, r4
0x41e1e648: 0299         ldr r1, [sp, #8]
0x41e1e64a: 0922         movs r2, #9
0x41e1e64c: 00f050ff     bl #0x41e1f4f0
0x41e1e650: 28b1         cbz r0, #0x41e1e65e
0x41e1e652: 2046         mov r0, r4
0x41e1e654: 5146         mov r1, sl
0x41e1e656: 0922         movs r2, #9
0x41e1e658: 00f04aff     bl #0x41e1f4f0
0x41e1e65c: 10b9         cbnz r0, #0x41e1e664
0x41e1e65e: 6b68         ldr r3, [r5, #4]
0x41e1e660: 4c46         mov r4, sb
0x41e1e662: 0393         str r3, [sp, #0xc]
0x41e1e664: 05f50075     add.w r5, r5, #0x200
0x41e1e668: a6f50076     sub.w r6, r6, #0x200
0x41e1e66c: f2f7a4ff     bl #0x41e115b8
0x41e1e670: f2f7d6ff     bl #0x41e11620
0x41e1e674: 1e49         ldr r1, [pc, #0x78]
0x41e1e676: 03aa         add r2, sp, #0xc
0x41e1e678: 7944         add r1, pc
0x41e1e67a: 0968         ldr r1, [r1]
0x41e1e67c: 0860         str r0, [r1]
0x41e1e67e: 2046         mov r0, r4
0x41e1e680: 2946         mov r1, r5
0x41e1e682: fff7fdfe     bl #0x41e1e480
0x41e1e686: 0028         cmp r0, #0
0x41e1e688: 04da         bge #0x41e1e694
0x41e1e68a: 1a48         ldr r0, [pc, #0x68]
0x41e1e68c: 7844         add r0, pc
0x41e1e68e: fef7affb     bl #0x41e1cdf0
0x41e1e692: 11e0         b #0x41e1e6b8
0x41e1e694: 2a68         ldr r2, [r5]
0x41e1e696: 2046         mov r0, r4
0x41e1e698: 094b         ldr r3, [pc, #0x24]
0x41e1e69a: 2946         mov r1, r5
0x41e1e69c: 9a42         cmp r2, r3
0x41e1e69e: 039a         ldr r2, [sp, #0xc]
0x41e1e6a0: 02d0         beq #0x41e1e6a8
0x41e1e6a2: fff725fc     bl #0x41e1def0
0x41e1e6a6: 01e0         b #0x41e1e6ac
0x41e1e6a8: fff74efd     bl #0x41e1e148
0x41e1e6ac: 0398         ldr r0, [sp, #0xc]
0x41e1e6ae: 361a         subs r6, r6, r0
0x41e1e6b0: 0544         add r5, r0
0x41e1e6b2: 01d0         beq #0x41e1e6b8
0x41e1e6b4: 013f         subs r7, #1
0x41e1e6b6: a0d1         bne #0x41e1e5fa
0x41e1e6b8: 05b0         add sp, #0x14
0x41e1e6ba: bde8f08f     pop.w {r4, r5, r6, r7, r8, sb, sl, fp, pc}
0x41e1e6be: 00bf         nop 
