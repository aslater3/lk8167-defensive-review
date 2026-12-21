0x41e1def0  push.w   {r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, lr}
0x41e1def4  mov      sl, r1
0x41e1def6  ldr      r1, [pc, #0x1e4]
0x41e1def8  mov      r4, r0
0x41e1defa  mov      r8, r2
0x41e1defc  add      r1, pc   ; 'boot0'
0x41e1defe  bl       #0x41e1f44e
0x41e1df02  cbnz     r0, #0x41e1df0c
0x41e1df04  bl       #0x41e16f54
0x41e1df08  movs     r5, #1
0x41e1df0a  b        #0x41e1e088
0x41e1df0c  ldr      r1, [pc, #0x1d0]
0x41e1df0e  mov      r0, r4
0x41e1df10  add      r1, pc   ; 'boot1'
0x41e1df12  bl       #0x41e1f44e
0x41e1df16  cmp      r0, #0
0x41e1df18  beq.w    #0x41e1e082
0x41e1df1c  ldr      r1, [pc, #0x1c4]
0x41e1df1e  mov      r0, r4
0x41e1df20  add      r1, pc   ; 'partition'
0x41e1df22  bl       #0x41e1f44e
0x41e1df26  cmp      r0, #0
0x41e1df28  beq.w    #0x41e1e086
0x41e1df2c  ldr      r1, [pc, #0x1b8]
0x41e1df2e  mov      r0, r4
0x41e1df30  add      r1, pc   ; 'unlock'
0x41e1df32  bl       #0x41e1f44e
0x41e1df36  cbnz     r0, #0x41e1df9c
0x41e1df38  mov      r0, sl
0x41e1df3a  mov      r1, r8
0x41e1df3c  bl       #0x41e01ae0
0x41e1df40  cbz      r0, #0x41e1df48
0x41e1df42  ldr      r0, [pc, #0x1a8]
0x41e1df44  add      r0, pc   ; 'unlock code error'
0x41e1df46  b        #0x41e1dfd6
0x41e1df48  ldr      r0, [pc, #0x1a4]
0x41e1df4a  mov      r1, sl
0x41e1df4c  mov.w    r2, #0x100
0x41e1df50  add      r0, pc   ; 'unlock_code'
0x41e1df52  bl       #0x41e00208
0x41e1df56  cbz      r0, #0x41e1df8e
0x41e1df58  ldr      r0, [pc, #0x198]
0x41e1df5a  add      r0, pc   ; 'unlock failed'
0x41e1df5c  b        #0x41e1dfd6
0x41e1df5e  ldr      r1, [pc, #0x198]
0x41e1df60  mov      r0, r4
0x41e1df62  add      r1, pc   ; 'partition'
0x41e1df64  bl       #0x41e1f44e
0x41e1df68  cmp      r0, #0
0x41e1df6a  beq.w    #0x41e1e0cc
0x41e1df6e  ldr      r1, [pc, #0x18c]
0x41e1df70  mov      r0, r4
0x41e1df72  add      r1, pc   ; 'nand0'
0x41e1df74  bl       #0x41e1f44e
0x41e1df78  cmp      r0, #0
0x41e1df7a  beq.w    #0x41e1e0cc
0x41e1df7e  ldr      r1, [pc, #0x180]
0x41e1df80  mov      r0, r4
0x41e1df82  add      r1, pc   ; 'brhgptpl_0'
0x41e1df84  bl       #0x41e1f44e
0x41e1df88  cmp      r0, #0
0x41e1df8a  beq.w    #0x41e1e0cc
0x41e1df8e  ldr      r0, [pc, #0x174]
0x41e1df90  add      r0, pc
0x41e1df92  add      sp, #0x10
0x41e1df94  pop.w    {r4, r5, r6, r7, r8, sb, sl, lr}
0x41e1df98  b.w      #0x41e1cf9c
0x41e1df9c  ldr      r1, [pc, #0x168]
0x41e1df9e  mov      r0, r4
0x41e1dfa0  add      r1, pc   ; 'tucert'
0x41e1dfa2  bl       #0x41e1f44e
0x41e1dfa6  cbnz     r0, #0x41e1dfba
0x41e1dfa8  mov      r0, sl
0x41e1dfaa  mov      r1, r8
0x41e1dfac  bl       #0x41e01d88
0x41e1dfb0  cmp      r0, #0
0x41e1dfb2  beq      #0x41e1df8e
0x41e1dfb4  ldr      r0, [pc, #0x154]
0x41e1dfb6  add      r0, pc   ; 'write tucert failed'
0x41e1dfb8  b        #0x41e1dfd6
0x41e1dfba  ldr      r1, [pc, #0x154]
0x41e1dfbc  mov      r0, r4
0x41e1dfbe  add      r1, pc   ; 'tucode'
0x41e1dfc0  bl       #0x41e1f44e
0x41e1dfc4  cbnz     r0, #0x41e1dfdc
0x41e1dfc6  mov      r0, sl
0x41e1dfc8  mov      r1, r8
0x41e1dfca  bl       #0x41e01da8
0x41e1dfce  cmp      r0, #0
0x41e1dfd0  beq      #0x41e1df8e
0x41e1dfd2  ldr      r0, [pc, #0x140]
0x41e1dfd4  add      r0, pc   ; 'write tucode failed'
0x41e1dfd6  bl       #0x41e1cdf0
0x41e1dfda  b        #0x41e1e086
0x41e1dfdc  mov      r0, r4
0x41e1dfde  bl       #0x41e139c8
0x41e1dfe2  cmp.w    r0, #-1
0x41e1dfe6  mov      sb, r0
0x41e1dfe8  bne      #0x41e1dff0
0x41e1dfea  ldr      r0, [pc, #0x12c]
0x41e1dfec  add      r0, pc   ; "This partition doesn't exist"
0x41e1dfee  b        #0x41e1e0c2
0x41e1dff0  bl       #0x41e13a3c
0x41e1dff4  adds     r2, r1, #1
0x41e1dff6  mov      r6, r0
0x41e1dff8  it       eq
0x41e1dffa  cmpeq.w  r0, #-1
0x41e1dffe  mov      r7, r1
0x41e1e000  bne      #0x41e1e008
0x41e1e002  ldr      r0, [pc, #0x118]
0x41e1e004  add      r0, pc   ; "partition table doesn't exist"
0x41e1e006  b        #0x41e1e0c2
0x41e1e008  mov      r0, sb
0x41e1e00a  bl       #0x41e13a18
0x41e1e00e  ldr      r1, [pc, #0x110]
0x41e1e010  mov      r5, r0
0x41e1e012  mov      r0, r4
0x41e1e014  add      r1, pc   ; 'boot'
0x41e1e016  bl       #0x41e1f44e
0x41e1e01a  cbz      r0, #0x41e1e028
0x41e1e01c  ldr      r1, [pc, #0x104]
0x41e1e01e  mov      r0, r4
0x41e1e020  add      r1, pc   ; 'recovery'
0x41e1e022  bl       #0x41e1f44e
0x41e1e026  cbnz     r0, #0x41e1e03c
0x41e1e028  ldr      r1, [pc, #0xfc]
0x41e1e02a  mov      r0, sl
0x41e1e02c  movs     r2, #7
0x41e1e02e  add      r1, pc   ; 'ANDROID!'
0x41e1e030  bl       #0x41e1f42c
0x41e1e034  cbz      r0, #0x41e1e03c
0x41e1e036  ldr      r0, [pc, #0xf4]
0x41e1e038  add      r0, pc   ; 'image is not a boot image'
0x41e1e03a  b        #0x41e1e0c2
0x41e1e03c  ldr      r1, [pc, #0xf0]
0x41e1e03e  mov      r0, r4
0x41e1e040  add      r1, pc   ; 'preloader'
0x41e1e042  bl       #0x41e1f44e
0x41e1e046  cbnz     r0, #0x41e1e060
0x41e1e048  bl       #0x41e163c4
0x41e1e04c  ldrb.w   r3, [r0, #0xf9]
0x41e1e050  lsls     r3, r3, #0x1d
0x41e1e052  bpl      #0x41e1e05a
0x41e1e054  ldr      r0, [pc, #0xdc]
0x41e1e056  add      r0, pc   ; 'flash preloader is not permitted.'
0x41e1e058  b        #0x41e1e0c2
0x41e1e05a  mov.w    r6, #0x800
0x41e1e05e  movs     r7, #0
0x41e1e060  mov      r0, sb
0x41e1e062  bl       #0x41e13a94
0x41e1e066  addw     r2, r8, #0x1ff
0x41e1e06a  bic      r3, r2, #0x1fe
0x41e1e06e  movs     r2, #0
0x41e1e070  bic      ip, r3, #1
0x41e1e074  cmp      r1, r2
0x41e1e076  it       eq
0x41e1e078  cmpeq    r0, ip
0x41e1e07a  bhs      #0x41e1e08c
0x41e1e07c  ldr      r0, [pc, #0xb8]
0x41e1e07e  add      r0, pc   ; 'size too large'
0x41e1e080  b        #0x41e1e0c2
0x41e1e082  movs     r5, #2
0x41e1e084  b        #0x41e1e088
0x41e1e086  movs     r5, #8
0x41e1e088  movs     r6, #0
0x41e1e08a  movs     r7, #0
0x41e1e08c  ldr      r0, [pc, #0xac]
0x41e1e08e  mov      r1, r5
0x41e1e090  mov      r2, r6
0x41e1e092  mov      r3, r7
0x41e1e094  mov.w    sb, #0
0x41e1e098  str.w    r8, [sp]
0x41e1e09c  add      r0, pc   ; 'partid %d, addr 0x%llx, size 0x%x\n'
0x41e1e09e  bl       #0x41e1e820
0x41e1e0a2  str.w    sl, [sp]
0x41e1e0a6  mov      r0, r5
0x41e1e0a8  strd     r8, sb, [sp, #8]
0x41e1e0ac  mov      r2, r6
0x41e1e0ae  mov      r3, r7
0x41e1e0b0  bl       #0x41e13bfc
0x41e1e0b4  cmp      r1, sb
0x41e1e0b6  it       eq
0x41e1e0b8  cmpeq    r0, r8
0x41e1e0ba  beq.w    #0x41e1df5e
0x41e1e0be  ldr      r0, [pc, #0x80]
0x41e1e0c0  add      r0, pc   ; 'flash write failure'
0x41e1e0c2  add      sp, #0x10
0x41e1e0c4  pop.w    {r4, r5, r6, r7, r8, sb, sl, lr}
0x41e1e0c8  b.w      #0x41e1cdf0
0x41e1e0cc  ldr      r0, [pc, #0x74]
0x41e1e0ce  add      r0, pc
0x41e1e0d0  ldr      r0, [r0]
0x41e1e0d2  ldr      r0, [r0]
0x41e1e0d4  bl       #0x41e183d8
0x41e1e0d8  b        #0x41e1df8e
0x41e1e0da  nop      
0x41e1e0dc  lsls     r0, r0, #8
0x41e1e0de  movs     r1, r0
0x41e1e0e0  lsls     r2, r6, #7
0x41e1e0e2  movs     r1, r0
0x41e1e0e4  lsls     r0, r5, #7
0x41e1e0e6  movs     r1, r0
0x41e1e0e8  ldr      r5, [sp, #0x1c0]
0x41e1e0ea  movs     r0, r0
0x41e1e0ec  lsls     r6, r1, #7
0x41e1e0ee  movs     r1, r0
0x41e1e0f0  ldrb     r1, [r4, r2]
0x41e1e0f2  movs     r0, r0
0x41e1e0f4  lsls     r2, r1, #7
0x41e1e0f6  movs     r1, r0
0x41e1e0f8  lsls     r6, r4, #6
0x41e1e0fa  movs     r1, r0
0x41e1e0fc  lsls     r1, r2, #0xa
0x41e1e0fe  movs     r1, r0
0x41e1e100  lsls     r7, r0, #0xa
0x41e1e102  movs     r1, r0
0x41e1e104  add      r4, sp, #0xa8
0x41e1e106  movs     r0, r0
0x41e1e108  ldr      r5, [sp, #0x34]
0x41e1e10a  movs     r0, r0
0x41e1e10c  lsls     r4, r7, #5
0x41e1e10e  movs     r1, r0
0x41e1e110  ldr      r4, [sp, #0x3f0]
0x41e1e112  movs     r0, r0
0x41e1e114  lsls     r2, r6, #5
0x41e1e116  movs     r1, r0
0x41e1e118  lsls     r6, r5, #5
0x41e1e11a  movs     r1, r0
0x41e1e11c  lsls     r3, r6, #5
0x41e1e11e  movs     r1, r0
0x41e1e120  .byte    0x85, 0xe9
0x41e1e122  movs     r0, r0
0x41e1e124  .byte    0x7b, 0xf7
0x41e1e126  movs     r0, r0
0x41e1e128  sub      sp, #0x1e8
0x41e1e12a  movs     r0, r0
0x41e1e12c  lsls     r5, r3, #5
0x41e1e12e  movs     r1, r0
0x41e1e130  .byte    0xe8, 0xf6
0x41e1e132  movs     r0, r0
0x41e1e134  lsls     r1, r3, #5
0x41e1e136  movs     r1, r0
0x41e1e138  lsls     r3, r2, #5
0x41e1e13a  movs     r1, r0
0x41e1e13c  lsls     r4, r0, #5
0x41e1e13e  movs     r1, r0
0x41e1e140  lsls     r5, r2, #0xe
0x41e1e142  movs     r1, r0
0x41e1e144  ldrh     r6, [r3, r4]
0x41e1e146  movs     r1, r0