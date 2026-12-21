0x41e1e148  push.w   {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1e14c  sub      sp, #0x44
0x41e1e14e  mov      r6, r0
0x41e1e150  mov      r4, r1
0x41e1e152  bl       #0x41e139c8
0x41e1e156  adds     r3, r0, #1
0x41e1e158  mov      r5, r0
0x41e1e15a  bne      #0x41e1e162
0x41e1e15c  ldr      r0, [pc, #0x2ac]
0x41e1e15e  add      r0, pc   ; "This partition doesn't exist"
0x41e1e160  b        #0x41e1e17a
0x41e1e162  bl       #0x41e13a3c
0x41e1e166  mov      r3, r1
0x41e1e168  strd     r0, r1, [sp, #0x10]
0x41e1e16c  adds     r3, #1
0x41e1e16e  it       eq
0x41e1e170  cmpeq.w  r0, #-1
0x41e1e174  bne      #0x41e1e184
0x41e1e176  ldr      r0, [pc, #0x298]
0x41e1e178  add      r0, pc   ; 'partition offset is wrong'
0x41e1e17a  add      sp, #0x44
0x41e1e17c  pop.w    {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1e180  b.w      #0x41e1cdf0
0x41e1e184  ldrd     r0, r1, [sp, #0x10]
0x41e1e188  mov      r2, r5
0x41e1e18a  strd     r0, r1, [sp]
0x41e1e18e  mov      r1, r6
0x41e1e190  ldr      r0, [pc, #0x280]
0x41e1e192  add      r0, pc   ; 'partition(%s) index is %d, ptn is 0x%llx\n'
0x41e1e194  bl       #0x41e1e820
0x41e1e198  mov      r0, r5
0x41e1e19a  bl       #0x41e13a18
0x41e1e19e  str      r0, [sp, #0x28]
0x41e1e1a0  mov      r0, r5
0x41e1e1a2  bl       #0x41e13a94
0x41e1e1a6  ldr      r5, [r4, #0xc]
0x41e1e1a8  mov      r7, r1
0x41e1e1aa  ldr      r1, [r4, #0x10]
0x41e1e1ac  mov      r6, r0
0x41e1e1ae  ldr      r0, [pc, #0x268]
0x41e1e1b0  strd     r6, r7, [sp]
0x41e1e1b4  umull    r2, r3, r5, r1
0x41e1e1b8  add      r0, pc   ; 'Image size span 0x%llx, partition size 0x%llx\n'
0x41e1e1ba  bl       #0x41e1e820
0x41e1e1be  ldr      r2, [r4, #0x10]
0x41e1e1c0  ldr      r3, [r4, #0xc]
0x41e1e1c2  umull    r2, r3, r3, r2
0x41e1e1c6  cmp      r7, r3
0x41e1e1c8  it       eq
0x41e1e1ca  cmpeq    r6, r2
0x41e1e1cc  bhs      #0x41e1e1d4
0x41e1e1ce  ldr      r0, [pc, #0x24c]
0x41e1e1d0  add      r0, pc   ; 'sparse image size span overflow.'
0x41e1e1d2  b        #0x41e1e17a
0x41e1e1d4  ldrh     r7, [r4, #8]
0x41e1e1d6  ldr      r0, [pc, #0x248]
0x41e1e1d8  cmp      r7, #0x1c
0x41e1e1da  add.w    r6, r4, r7
0x41e1e1de  add      r0, pc   ; '=== Sparse Image Header ===\n'
0x41e1e1e0  itt      hi
0x41e1e1e2  subhi    r7, #0x1c
0x41e1e1e4  addhi    r6, r6, r7
0x41e1e1e6  bl       #0x41e1e820
0x41e1e1ea  ldr      r0, [pc, #0x238]
0x41e1e1ec  ldr      r1, [r4]
0x41e1e1ee  add      r0, pc   ; 'magic: 0x%x\n'
0x41e1e1f0  bl       #0x41e1e820
0x41e1e1f4  ldr      r0, [pc, #0x230]
0x41e1e1f6  ldrh     r1, [r4, #4]
0x41e1e1f8  add      r0, pc   ; 'major_version: 0x%x\n'
0x41e1e1fa  bl       #0x41e1e820
0x41e1e1fe  ldr      r0, [pc, #0x22c]
0x41e1e200  ldrh     r1, [r4, #6]
0x41e1e202  add      r0, pc   ; 'minor_version: 0x%x\n'
0x41e1e204  bl       #0x41e1e820
0x41e1e208  ldr      r0, [pc, #0x224]
0x41e1e20a  ldrh     r1, [r4, #8]
0x41e1e20c  add      r0, pc   ; 'file_hdr_sz: %d\n'
0x41e1e20e  bl       #0x41e1e820
0x41e1e212  ldr      r0, [pc, #0x220]
0x41e1e214  ldrh     r1, [r4, #0xa]
0x41e1e216  add      r0, pc   ; 'chunk_hdr_sz: %d\n'
0x41e1e218  bl       #0x41e1e820
0x41e1e21c  ldr      r0, [pc, #0x218]
0x41e1e21e  ldr      r1, [r4, #0xc]
0x41e1e220  add      r0, pc   ; 'blk_sz: %d\n'
0x41e1e222  bl       #0x41e1e820
0x41e1e226  ldr      r0, [pc, #0x214]
0x41e1e228  ldr      r1, [r4, #0x10]
0x41e1e22a  add      r0, pc   ; 'total_blks: %d\n'
0x41e1e22c  bl       #0x41e1e820
0x41e1e230  ldr      r0, [pc, #0x20c]
0x41e1e232  ldr      r1, [r4, #0x14]
0x41e1e234  add      r0, pc   ; 'total_chunks: %d\n'
0x41e1e236  bl       #0x41e1e820
0x41e1e23a  ldr      r1, [r4, #0xc]
0x41e1e23c  movs     r0, #0x40
0x41e1e23e  adds     r1, #0x3f
0x41e1e240  bic      r1, r1, #0x3f
0x41e1e244  bl       #0x41e1f212
0x41e1e248  mov      fp, r0
0x41e1e24a  cbz      r0, #0x41e1e270
0x41e1e24c  ldr      r0, [pc, #0x1f4]
0x41e1e24e  movs     r5, #0
0x41e1e250  ldr      r2, [pc, #0x1f4]
0x41e1e252  ldr      r3, [pc, #0x1f8]
0x41e1e254  ldr      r7, [pc, #0x1f8]
0x41e1e256  add      r0, pc   ; '!!CHUNK_TYPE_CRC: start: 0x%x  offset: 0x%x\n'
0x41e1e258  ldr      r1, [pc, #0x1f8]
0x41e1e25a  add      r2, pc   ; '%s %d: CHUNK_TYPE_FILL=0x%x cache size=%d chunk_data_sz=0x%x\n'
0x41e1e25c  add      r3, pc   ; 'cmd_flash_mmc_sparse_img'
0x41e1e25e  str      r5, [sp, #0x1c]
0x41e1e260  add      r7, pc   ; '!!Blank: start: 0x%x  offset: 0x%x\n'
0x41e1e262  str      r0, [sp, #0x2c]
0x41e1e264  add      r1, pc   ; 'Raw: start addr: 0x%x chunk_data_sz:0x%x\n'
0x41e1e266  str      r2, [sp, #0x30]
0x41e1e268  str      r3, [sp, #0x34]
0x41e1e26a  str      r7, [sp, #0x38]
0x41e1e26c  str      r1, [sp, #0x3c]
0x41e1e26e  b        #0x41e1e28c
0x41e1e270  ldr      r0, [pc, #0x1e4]
0x41e1e272  add      r0, pc   ; 'Malloc failed for: CHUNK_TYPE_FILL'
0x41e1e274  b        #0x41e1e17a
0x41e1e276  ldr      r0, [sp, #0x38]
0x41e1e278  mov      r1, r5
0x41e1e27a  bl       #0x41e1e820
0x41e1e27e  ldr      r6, [r6, #4]
0x41e1e280  add      r6, r5
0x41e1e282  ldr      r5, [sp, #0x1c]
0x41e1e284  adds     r5, #1
0x41e1e286  str      r5, [sp, #0x1c]
0x41e1e288  mov      r5, r6
0x41e1e28a  mov      r6, r7
0x41e1e28c  ldr      r3, [r4, #0x14]
0x41e1e28e  ldr      r0, [sp, #0x1c]
0x41e1e290  cmp      r0, r3
0x41e1e292  bhs.w    #0x41e1e3de
0x41e1e296  ldrh     r0, [r4, #0xa]
0x41e1e298  add.w    r7, r6, #0xc
0x41e1e29c  ldrh.w   r8, [r6]
0x41e1e2a0  ldr      r1, [r4, #0xc]
0x41e1e2a2  ldr      r2, [r6, #4]
0x41e1e2a4  cmp      r0, #0xc
0x41e1e2a6  sub.w    sb, r8, #0xca00
0x41e1e2aa  it       hi
0x41e1e2ac  subhi.w  r3, r0, #0xc
0x41e1e2b0  sub.w    ip, sb, #0xc1
0x41e1e2b4  it       hi
0x41e1e2b6  addhi    r7, r7, r3
0x41e1e2b8  mul      sl, r1, r2
0x41e1e2bc  cmp.w    ip, #3
0x41e1e2c0  bhi.w    #0x41e1e3d0
0x41e1e2c4  addw     lr, pc, #8
0x41e1e2c8  ldr.w    r3, [lr, ip, lsl #2]
0x41e1e2cc  add      lr, r3
0x41e1e2ce  bx       lr
0x41e1e2d0  movs     r1, r2
0x41e1e2d2  movs     r0, r0
0x41e1e2d4  lsls     r1, r3, #1
0x41e1e2d6  movs     r0, r0
0x41e1e2d8  .byte    0xa7, 0xff
0x41e1e2da  .byte    0xff, 0xff
0x41e1e2dc  lsls     r3, r4, #3
0x41e1e2de  movs     r0, r0
0x41e1e2e0  ldr      r2, [r6, #8]
0x41e1e2e2  add      r0, sl
0x41e1e2e4  cmp      r2, r0
0x41e1e2e6  beq      #0x41e1e2ee
0x41e1e2e8  ldr      r0, [pc, #0x170]
0x41e1e2ea  add      r0, pc   ; 'Bogus chunk size for chunk type Raw'
0x41e1e2ec  b        #0x41e1e17a
0x41e1e2ee  ldrd     r8, sb, [sp, #0x10]
0x41e1e2f2  mov      r2, sl
0x41e1e2f4  ldr      r0, [sp, #0x3c]
0x41e1e2f6  umlal    r8, sb, r1, r5
0x41e1e2fa  muls     r1, r5, r1
0x41e1e2fc  strd     r8, sb, [sp, #0x20]
0x41e1e300  bl       #0x41e1e820
0x41e1e304  movs     r3, #0
0x41e1e306  mov      r2, sl
0x41e1e308  mov      sb, r3
0x41e1e30a  strd     r2, r3, [sp, #8]
0x41e1e30e  str      r7, [sp]
0x41e1e310  ldr      r0, [sp, #0x28]
0x41e1e312  ldrd     r2, r3, [sp, #0x20]
0x41e1e316  bl       #0x41e13bfc
0x41e1e31a  cmp      r1, sb
0x41e1e31c  it       eq
0x41e1e31e  cmpeq    r0, sl
0x41e1e320  beq      #0x41e1e3c8
0x41e1e322  ldr      r0, [pc, #0x13c]
0x41e1e324  add      r0, pc   ; 'flash write failure'
0x41e1e326  b        #0x41e1e17a
0x41e1e328  adds     r1, #0x3f
0x41e1e32a  ldr      r0, [sp, #0x30]
0x41e1e32c  bic      r1, r1, #0x3f
0x41e1e330  movw     r2, #0x2be
0x41e1e334  stm.w    sp, {r1, sl}
0x41e1e338  ldr      r1, [sp, #0x34]
0x41e1e33a  ldr      r3, [r7]
0x41e1e33c  bl       #0x41e1e820
0x41e1e340  ldrh     r3, [r4, #0xa]
0x41e1e342  ldr      r6, [r6, #8]
0x41e1e344  adds     r3, #4
0x41e1e346  cmp      r6, r3
0x41e1e348  beq      #0x41e1e350
0x41e1e34a  ldr      r0, [pc, #0x118]
0x41e1e34c  add      r0, pc   ; 'Bogus chunk size for chunk type FILL'
0x41e1e34e  b        #0x41e1e17a
0x41e1e350  ldr      r6, [r4, #0xc]
0x41e1e352  mov      r0, sl
0x41e1e354  ldr.w    r8, [r7]
0x41e1e358  mov      sb, fp
0x41e1e35a  mov      r1, r6
0x41e1e35c  bl       #0x41e21bb4
0x41e1e360  bic      r1, r6, #3
0x41e1e364  add.w    r3, fp, r1
0x41e1e368  cmp      sb, r3
0x41e1e36a  beq      #0x41e1e372
0x41e1e36c  str      r8, [sb], #4
0x41e1e370  b        #0x41e1e368
0x41e1e372  adds     r6, r5, r0
0x41e1e374  mov.w    sl, #0
0x41e1e378  cmp      r5, r6
0x41e1e37a  beq      #0x41e1e3da
0x41e1e37c  ldr      r2, [r4, #0xc]
0x41e1e37e  ldrd     r8, sb, [sp, #0x10]
0x41e1e382  str.w    fp, [sp]
0x41e1e386  str      r2, [sp, #8]
0x41e1e388  str.w    sl, [sp, #0xc]
0x41e1e38c  umlal    r8, sb, r2, r5
0x41e1e390  ldr      r0, [sp, #0x28]
0x41e1e392  mov      r2, r8
0x41e1e394  mov      r3, sb
0x41e1e396  bl       #0x41e13bfc
0x41e1e39a  ldr      r2, [r4, #0xc]
0x41e1e39c  mov.w    r8, #0
0x41e1e3a0  cmp      r1, r8
0x41e1e3a2  it       eq
0x41e1e3a4  cmpeq    r0, r2
0x41e1e3a6  beq      #0x41e1e3ae
0x41e1e3a8  ldr      r0, [pc, #0xbc]
0x41e1e3aa  add      r0, pc   ; 'CHUNK_TYPE_FILL flash write failure'
0x41e1e3ac  b        #0x41e1e3d4
0x41e1e3ae  adds     r5, #1
0x41e1e3b0  b        #0x41e1e378
0x41e1e3b2  mov      r1, r5
0x41e1e3b4  ldr      r0, [sp, #0x2c]
0x41e1e3b6  bl       #0x41e1e820
0x41e1e3ba  ldrh     r1, [r4, #0xa]
0x41e1e3bc  ldr      r2, [r6, #8]
0x41e1e3be  cmp      r2, r1
0x41e1e3c0  beq      #0x41e1e3c8
0x41e1e3c2  ldr      r0, [pc, #0xa8]
0x41e1e3c4  add      r0, pc   ; 'Bogus chunk size for chunk type Dont Care'
0x41e1e3c6  b        #0x41e1e3d4
0x41e1e3c8  ldr      r6, [r6, #4]
0x41e1e3ca  add      r7, sl
0x41e1e3cc  add      r6, r5
0x41e1e3ce  b        #0x41e1e282
0x41e1e3d0  ldr      r0, [pc, #0x9c]
0x41e1e3d2  add      r0, pc   ; 'Unknown chunk type'
0x41e1e3d4  bl       #0x41e1cdf0
0x41e1e3d8  b        #0x41e1e3fe
0x41e1e3da  adds     r7, #4
0x41e1e3dc  b        #0x41e1e282
0x41e1e3de  ldr      r0, [pc, #0x94]
0x41e1e3e0  mov      r1, r5
0x41e1e3e2  ldr      r2, [r4, #0x10]
0x41e1e3e4  add      r0, pc   ; 'Wrote %d blocks, expected to write %d blocks\n'
0x41e1e3e6  bl       #0x41e1e820
0x41e1e3ea  ldr      r4, [r4, #0x10]
0x41e1e3ec  cmp      r5, r4
0x41e1e3ee  beq      #0x41e1e3f6
0x41e1e3f0  ldr      r0, [pc, #0x84]
0x41e1e3f2  add      r0, pc   ; 'sparse image write failure'
0x41e1e3f4  b        #0x41e1e3d4
0x41e1e3f6  ldr      r0, [pc, #0x84]
0x41e1e3f8  add      r0, pc
0x41e1e3fa  bl       #0x41e1cf9c
0x41e1e3fe  mov      r0, fp
0x41e1e400  add      sp, #0x44
0x41e1e402  pop.w    {r4, r5, r6, r7, r8, sb, sl, fp, lr}
0x41e1e406  b.w      #0x41e1f252
0x41e1e40a  nop      
0x41e1e40c  .byte    0xfc, 0xff
0x41e1e40e  movs     r0, r0
0x41e1e410  lsls     r4, r3, #2
0x41e1e412  movs     r1, r0
0x41e1e414  lsls     r4, r3, #2
0x41e1e416  movs     r1, r0
0x41e1e418  lsls     r0, r4, #2
0x41e1e41a  movs     r1, r0
0x41e1e41c  lsls     r7, r6, #2
0x41e1e41e  movs     r1, r0
0x41e1e420  lsls     r2, r1, #3
0x41e1e422  movs     r1, r0
0x41e1e424  lsls     r7, r2, #3
0x41e1e426  movs     r1, r0
0x41e1e428  lsls     r2, r3, #3
0x41e1e42a  movs     r1, r0
0x41e1e42c  lsls     r5, r4, #3
0x41e1e42e  movs     r1, r0
0x41e1e430  lsls     r0, r6, #3
0x41e1e432  movs     r1, r0
0x41e1e434  lsls     r7, r6, #3
0x41e1e436  movs     r1, r0
0x41e1e438  lsls     r7, r7, #3
0x41e1e43a  movs     r1, r0
0x41e1e43c  lsls     r1, r0, #4
0x41e1e43e  movs     r1, r0
0x41e1e440  lsls     r7, r0, #4
0x41e1e442  movs     r1, r0
0x41e1e444  lsls     r3, r2, #8
0x41e1e446  movs     r1, r0
0x41e1e448  lsls     r0, r1, #6
0x41e1e44a  movs     r1, r0
0x41e1e44c  cdp2     p0, #1, c0, c8, c0, #0
0x41e1e450  lsls     r6, r3, #5
0x41e1e452  movs     r1, r0
0x41e1e454  lsls     r0, r6, #4
0x41e1e456  movs     r1, r0
0x41e1e458  lsls     r3, r3, #3
0x41e1e45a  movs     r1, r0
0x41e1e45c  lsls     r6, r0, #2
0x41e1e45e  movs     r1, r0
0x41e1e460  lsls     r1, r6, #4
0x41e1e462  movs     r1, r0
0x41e1e464  lsls     r4, r2, #3
0x41e1e466  movs     r1, r0
0x41e1e468  lsls     r3, r3, #2
0x41e1e46a  movs     r1, r0
0x41e1e46c  lsls     r2, r2, #3
0x41e1e46e  movs     r1, r0
0x41e1e470  lsls     r6, r5, #3
0x41e1e472  movs     r1, r0
0x41e1e474  lsls     r7, r5, #3
0x41e1e476  movs     r1, r0
0x41e1e478  lsls     r7, r1, #4
0x41e1e47a  movs     r1, r0
0x41e1e47c  adr      r7, #0x308
0x41e1e47e  movs     r0, r0