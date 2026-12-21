async function main() {
  const LK = '../rea-analysis/lidar2022-lk-payload.bin';
  const OUT = './generated/lidar-irq-controller-consumer.json';
  const BASE = 0x41e00000;
  const IMAGE_SIZE = 0x33c90;
  const EXPECTED_SHA = '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01';
  const HISTORICAL_REG = '7befb1a7a6c64d5bf8522dcc38c46db386bacf99914c01ba833feb2cf2aab7d3';
  const HISTORICAL_STATUS = '907cb974aef75201fb151db193f7d1310c8f98edd42c9ba75e54af20e9686508';
  const meta = await tools.file_system.bash({command: `sha256sum ${LK}`, timeout_seconds: 30, description: 'Verify LK image hash'});
  if (meta.returncode !== 0 || !meta.stdout.includes(EXPECTED_SHA)) throw new Error('LK_HASH_GATE_FAIL ' + JSON.stringify(meta));
  const bytes = [];
  const chunkSize = 16384;
  for (let off = 0; off < IMAGE_SIZE; off += chunkSize) {
    const n = Math.min(chunkSize, IMAGE_SIZE - off);
    const res = await tools.file_system.bash({command: `od -An -tx1 -v -j ${off} -N ${n} ${LK}`, timeout_seconds: 30, description: 'Dump LK byte chunk'});
    if (res.returncode !== 0) throw new Error('OD_FAIL ' + off + ' ' + JSON.stringify(res));
    const parts = res.stdout.trim().split(/\s+/).filter(Boolean);
    if (parts.length !== n) throw new Error('OD_LENGTH_FAIL ' + off + ' expected=' + n + ' actual=' + parts.length + ' truncated=' + res.was_truncated);
    for (const p of parts) bytes.push(parseInt(p, 16));
  }
  if (bytes.length !== IMAGE_SIZE) throw new Error('IMAGE_LENGTH_FAIL ' + bytes.length);
  function hword(off) { return bytes[off] | (bytes[off + 1] << 8); }
  function word(off) { return (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0; }
  function hex32(n) { return '0x' + (n >>> 0).toString(16).padStart(8, '0'); }
  function byteHex(addr, size) {
    const off = addr - BASE;
    return bytes.slice(off, off + size).map(b => b.toString(16).padStart(2, '0')).join('');
  }
  function decodeCall(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 4 > bytes.length) return null;
    const h1 = hword(off), h2 = hword(off + 2);
    if ((h1 & 0xf800) !== 0xf000 || (h2 & 0xc000) !== 0xc000) return null;
    const S = (h1 >>> 10) & 1;
    const imm10 = h1 & 0x3ff;
    const J1 = (h2 >>> 13) & 1;
    const J2 = (h2 >>> 11) & 1;
    const imm11 = h2 & 0x7ff;
    const I1 = (~(J1 ^ S)) & 1;
    const I2 = (~(J2 ^ S)) & 1;
    let imm = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1);
    if (imm & 0x01000000) imm -= 0x02000000;
    const blx = (h2 & 0x1000) === 0;
    const pc = blx ? ((addr + 4) & ~3) : (addr + 4);
    let target = (pc + imm) >>> 0;
    if (blx) target = (target & ~1) >>> 0;
    return {site: hex32(addr), target: hex32(target), mnemonic: blx ? 'blx' : 'bl', bytes: byteHex(addr, 4), h1: hex32(h1), h2: hex32(h2), imm, pc: hex32(pc)};
  }
  function decodeLdrLiteral(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 2 > bytes.length) return null;
    const h1 = hword(off);
    let size, reg, imm;
    if ((h1 & 0xf800) === 0x4800) {
      size = 2; reg = (h1 >>> 8) & 7; imm = (h1 & 0xff) * 4;
    } else if (h1 === 0xf8df && off + 4 <= bytes.length) {
      const h2 = hword(off + 2);
      size = 4; reg = (h2 >>> 12) & 0xf; imm = h2 & 0xfff;
    } else return null;
    const literalAddr = (((addr + 4) & ~3) + imm) >>> 0;
    const literalOff = literalAddr - BASE;
    const value = literalOff >= 0 && literalOff + 4 <= bytes.length ? word(literalOff) : null;
    return {site: hex32(addr), size, reg, imm, literalAddr: hex32(literalAddr), literalValue: value === null ? null : hex32(value), bytes: byteHex(addr, size), value};
  }
  function decodeAddReg(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 2 > bytes.length) return null;
    const h = hword(off);
    if ((h & 0xff00) !== 0x4400) return null;
    const rm = (h >>> 3) & 0xf;
    const rd = (h & 7) | ((h >>> 4) & 8);
    return {site: hex32(addr), size: 2, rd, rm, bytes: byteHex(addr, 2), h: hex32(h)};
  }
  function decodeAddWideImmediate(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 4 > bytes.length) return null;
    const h1 = hword(off), h2 = hword(off + 2);
    if ((h1 & 0xfbf0) !== 0xf100) return null;
    const i = (h1 >>> 10) & 1, rn = h1 & 0xf;
    const imm3 = (h2 >>> 12) & 7, rd = (h2 >>> 8) & 0xf, imm8 = h2 & 0xff;
    const control = (i << 11) | (imm3 << 8) | imm8;
    if ((control & 0xc00) === 0) return {site: hex32(addr), unsupportedForm: true, control: hex32(control), h1: hex32(h1), h2: hex32(h2)};
    const rot = (control >>> 7) & 0x1f;
    const unrotated = 0x80 | imm8;
    const imm = ((unrotated >>> rot) | (unrotated << (32 - rot))) >>> 0;
    return {site: hex32(addr), size: 4, op: 'add.w', rn, rd, imm, immHex: hex32(imm), bytes: byteHex(addr, 4), h1: hex32(h1), h2: hex32(h2)};
  }
  function decodeMemReg(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 2 > bytes.length) return null;
    const h1 = hword(off);
    let size, wide, store, rt, rn, imm;
    if ((h1 & 0xf800) === 0x6800 || (h1 & 0xf800) === 0x6000) {
      size = 2; wide = false; store = (h1 & 0xf800) === 0x6000;
      rt = h1 & 7; rn = (h1 >>> 3) & 7; imm = ((h1 >>> 6) & 0x1f) * 4;
    } else if ((h1 & 0xfff0) === 0xf8d0 || (h1 & 0xfff0) === 0xf8c0) {
      if (off + 4 > bytes.length) return null;
      const h2 = hword(off + 2);
      size = 4; wide = true; store = (h1 & 0xfff0) === 0xf8c0;
      rn = h1 & 0xf; rt = (h2 >>> 12) & 0xf; imm = h2 & 0xfff;
    } else return null;
    return {site: hex32(addr), size, wide, op: store ? 'str' : 'ldr', rt, rn, imm, bytes: byteHex(addr, size), h1: hex32(h1)};
  }
  function decodeBlxReg(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 2 > bytes.length) return null;
    const h = hword(off);
    if ((h & 0xff87) !== 0x4780) return null;
    return {site: hex32(addr), size: 2, op: 'blx', rm: (h >>> 3) & 0xf, bytes: byteHex(addr, 2), h: hex32(h)};
  }
  function materialize(ldrSite, addSite) {
    const ldr = decodeLdrLiteral(ldrSite);
    const add = decodeAddReg(addSite);
    if (!ldr || !add || add.rm !== 15 || add.rd !== ldr.reg || ldr.value === null) return {pass: false, ldr, add};
    const pc = (addSite + 4) >>> 0;
    const target = (ldr.value + pc) >>> 0;
    return {pass: true, ldr, add, pc: hex32(pc), target: hex32(target), targetValue: target};
  }
  const knownCalls = [
    [0x41e0ffd4, 0x41e0fee4], [0x41e13286, 0x41e0fee4],
    [0x41e1cdda, 0x41e19e44], [0x41e0ffaa, 0x41e0fe82],
    [0x41e12f48, 0x41e0fe82], [0x41e17e1e, 0x41e0fe82],
    [0x41e0ffa2, 0x41e0feb4], [0x41e12f40, 0x41e0feb4],
    [0x41e17e16, 0x41e0feb4], [0x41e0fdde, 0x41e19280],
    [0x41e0fe5a, 0x41e0ff0c], [0x41e0fe64, 0x41e12f20],
    [0x41e0fe72, 0x41e17dc4], [0x41e1e34e, 0x41e13bfc]
  ];
  const callControls = knownCalls.map(([site, expected]) => {
    const got = decodeCall(site);
    return {site: hex32(site), expected: hex32(expected), got, pass: !!got && got.target === hex32(expected)};
  });
  if (!callControls.every(c => c.pass)) throw new Error('CALL_CONTROL_FAIL ' + JSON.stringify(callControls));
  const materializationControls = [
    {name: 'independent_B_reference', ldr: 0x41e17d38, add: 0x41e17d40, expected: 0x41e3af48},
    {name: 'handler_callback_slot', ldr: 0x41e0ff32, add: 0x41e0ff3a, expected: 0x41e3925c},
    {name: 'handler_step_slot', ldr: 0x41e0ff18, add: 0x41e0ff22, expected: 0x41e39260},
    {name: 'handler_argument_slot', ldr: 0x41e0ff40, add: 0x41e0ff46, expected: 0x41e39264},
    {name: 'handler_accumulator_slot', ldr: 0x41e0ff10, add: 0x41e0ff1e, expected: 0x41e39268},
    {name: 'init_callback_writer', ldr: 0x41e0ff74, add: 0x41e0ff80, expected: 0x41e3925c},
    {name: 'init_step_writer', ldr: 0x41e0ff84, add: 0x41e0ff8c, expected: 0x41e39260},
    {name: 'init_argument_writer', ldr: 0x41e0ff92, add: 0x41e0ff94, expected: 0x41e39264},
    {name: 'accumulator_getter', ldr: 0x41e10008, add: 0x41e1000a, expected: 0x41e39268},
    {name: 'mtboot_post_getter_store', ldr: 0x41e1c8f4, add: 0x41e1c8fc, expected: 0x41e3b320}
  ].map(c => {
    const got = materialize(c.ldr, c.add);
    return {...c, ldr: hex32(c.ldr), add: hex32(c.add), expected: hex32(c.expected), got, pass: got.pass && got.target === hex32(c.expected)};
  });
  if (!materializationControls.every(c => c.pass)) throw new Error('MATERIALIZATION_CONTROL_FAIL ' + JSON.stringify(materializationControls));
  const addWideControls = [
    {site: 0x41e0fe90, expected: 0x04080000},
    {site: 0x41e0fe94, expected: 0x00000188},
    {site: 0x41e1c8f6, expected: 0x00001380}
  ].map(c => {
    const got = decodeAddWideImmediate(c.site);
    return {site: hex32(c.site), expected: hex32(c.expected), got, pass: !!got && !got.unsupportedForm && got.imm === c.expected};
  });
  if (!addWideControls.every(c => c.pass)) throw new Error('ADD_WIDE_CONTROL_FAIL ' + JSON.stringify(addWideControls));
  const timerWalkAdd = decodeAddReg(0x41e1a788);
  if (!timerWalkAdd || timerWalkAdd.rd !== 0 || timerWalkAdd.rm !== 5) throw new Error('TIMER_WALK_ADD_CONTROL_FAIL ' + JSON.stringify(timerWalkAdd));
  function expectMem(site, op, rt, rn, imm, wide) {
    const got = decodeMemReg(site);
    const pass = !!got && got.op === op && got.rt === rt && got.rn === rn && got.imm === imm && got.wide === wide;
    if (!pass) throw new Error('MEM_CONTROL_FAIL ' + hex32(site) + ' ' + JSON.stringify(got));
    return got;
  }
  const consumerOps = [
    expectMem(0x41e0fe54, 'ldr', 0, 3, 0, false),
    expectMem(0x41e0ff28, 'ldr', 2, 14, 0, true),
    expectMem(0x41e0ff2e, 'ldr', 3, 12, 0, true),
    expectMem(0x41e0ff36, 'str', 2, 12, 0, true),
    expectMem(0x41e0ff3c, 'ldr', 1, 12, 0, true),
    expectMem(0x41e0ff44, 'ldr', 3, 0, 0, false),
    expectMem(0x41e0ff48, 'ldr', 0, 12, 0, true),
    expectMem(0x41e0ff82, 'str', 0, 3, 0, false),
    expectMem(0x41e0ff8e, 'str', 2, 0, 0, false),
    expectMem(0x41e0ff96, 'str', 1, 2, 0, false),
    expectMem(0x41e1000c, 'ldr', 0, 3, 0, false),
    expectMem(0x41e10016, 'ldr', 3, 2, 0, false),
    expectMem(0x41e1001c, 'str', 0, 2, 0, false),
    expectMem(0x41e1a78a, 'str', 0, 4, 12, false),
    expectMem(0x41e1c8fe, 'str', 0, 1, 0, false),
    expectMem(0x41e1ac32, 'ldr', 1, 4, 0, false)
  ];
  const blx = decodeBlxReg(0x41e0ff4c);
  if (!blx || blx.rm !== 3) throw new Error('BLX_CONTROL_FAIL ' + JSON.stringify(blx));
  const dispatchLdr = decodeLdrLiteral(0x41e0fe52);
  const eoiLdr = decodeLdrLiteral(0x41e0ff00);
  const adjacentControllerLdr = decodeLdrLiteral(0x41e10014);
  if (!dispatchLdr || dispatchLdr.value !== 0x1032000c || !eoiLdr || eoiLdr.value !== 0x10320010 || !adjacentControllerLdr || adjacentControllerLdr.value !== 0x10003010) throw new Error('MMIO_CONTROL_FAIL ' + JSON.stringify({dispatchLdr, eoiLdr, adjacentControllerLdr}));
  const targets = [0x41e0ff74, 0x41e0ff76, 0x41e0ff0c, 0x41e0fe50, 0x41e10008, 0x41e10014, 0x41e10024];
  const inventory = Object.fromEntries(targets.map(t => [hex32(t), []]));
  let callCount = 0;
  for (let addr = BASE; addr < BASE + bytes.length - 3; addr += 2) {
    const c = decodeCall(addr);
    if (!c) continue;
    callCount++;
    if (inventory[c.target]) inventory[c.target].push(c);
  }
  const pointerTargets = [0x41e0ff74, 0x41e0ff75, 0x41e0ff76, 0x41e0ff77, 0x41e10008, 0x41e10009, 0x41e10014, 0x41e10015, 0x41e3925c, 0x41e39260, 0x41e39264, 0x41e39268];
  const pointerHits = Object.fromEntries(pointerTargets.map(t => [hex32(t), []]));
  for (let off = 0; off + 4 <= bytes.length; off += 2) {
    const value = word(off);
    const key = hex32(value);
    if (pointerHits[key]) pointerHits[key].push({address: hex32(BASE + off), fileOffset: hex32(off)});
  }
  const bootPointerControl = pointerHits['0x41e1c715'];
  const knownBootPointer = [];
  for (let off = 0; off + 4 <= bytes.length; off += 2) if (word(off) === 0x41e1c715) knownBootPointer.push({address: hex32(BASE + off), fileOffset: hex32(off)});
  if (!knownBootPointer.some(h => h.address === '0x41e2f528')) throw new Error('POINTER_POSITIVE_CONTROL_FAIL ' + JSON.stringify(knownBootPointer));
  const slotTargets = new Set([0x41e3925c, 0x41e39260, 0x41e39264, 0x41e39268]);
  const entryTargets = new Set([0x41e0ff74, 0x41e0ff75, 0x41e0ff76, 0x41e0ff77, 0x41e10008, 0x41e10009, 0x41e10014, 0x41e10015]);
  const materializationHits = [];
  const entryMaterializationHits = [];
  for (let addr = BASE; addr < BASE + bytes.length - 4; addr += 2) {
    const ldr = decodeLdrLiteral(addr);
    if (!ldr || ldr.value === null) continue;
    for (let addAddr = addr + ldr.size; addAddr <= addr + ldr.size + 12; addAddr += 2) {
      const add = decodeAddReg(addAddr);
      if (!add || add.rm !== 15 || add.rd !== ldr.reg) continue;
      const target = (ldr.value + addAddr + 4) >>> 0;
      if (slotTargets.has(target)) materializationHits.push({ldr, add, pc: hex32(addAddr + 4), target: hex32(target)});
      if (entryTargets.has(target)) entryMaterializationHits.push({ldr, add, pc: hex32(addAddr + 4), target: hex32(target)});
    }
  }
  const result = {
    lk_sha256: EXPECTED_SHA,
    historical_register_pre_sha256: HISTORICAL_REG,
    historical_status_pre_sha256: HISTORICAL_STATUS,
    imageBytes: bytes.length,
    rawCallCount: callCount,
    callPositiveControls: callControls,
    materializationPositiveControls: materializationControls,
    addWidePositiveControls: addWideControls,
    allPositiveControlsPass: true,
    controllerConsumer: {
      dispatch: {identityLoad: dispatchLdr, irqRead: consumerOps[0], dispatchCalls: {irq_a4: decodeCall(0x41e0fe5a), irq_68: decodeCall(0x41e0fe64), irq_6e_6f: decodeCall(0x41e0fe72)}},
      handler: {
        entry: '0x41e0ff0c',
        callbackSlot: materializationControls[1].got,
        stepSlot: materializationControls[2].got,
        argumentSlot: materializationControls[3].got,
        accumulatorSlot: materializationControls[4].got,
        operations: consumerOps.slice(1, 7),
        indirectCall: blx,
        eoiIdentityLoad: eoiLdr,
        interpretation: 'IRQ 0xa4 dispatch consumes the controller ID at 0x1032000c, enters 0x41e0ff0c, updates the accumulator by the step word, and calls *(0x41e3925c) with r0=*(0x41e39264) and r1=updated *(0x41e39268). This is a static instruction-chain interpretation, not runtime delivery or attacker control.'
      },
      initWriters: {
        possibleEntry: '0x41e0ff74',
        callbackWriter: {materialization: materializationControls[5].got, store: consumerOps[7], storedRegister: 'r0 (first init argument)'},
        stepWriter: {materialization: materializationControls[6].got, store: consumerOps[8], storedRegister: 'r2 (third init argument)'},
        argumentWriter: {materialization: materializationControls[7].got, store: consumerOps[9], storedRegister: 'r1 (second init argument)'}
      },
      accumulatorGetter: {
        entry: '0x41e10008',
        materialization: materializationControls[8].got,
        load: consumerOps[10],
        returnInstructionBytes: byteHex(0x41e1000e, 2),
        interpretation: 'Returns *(0x41e39268) in r0. Static getter identification only; callers and runtime value remain separate questions.'
      },
      adjacentControllerRoutine: {
        entry: '0x41e10014',
        identityLoad: adjacentControllerLdr,
        operations: consumerOps.slice(11, 13),
        bitClearBytes: byteHex(0x41e10018, 2),
        returnInstructionBytes: byteHex(0x41e1001e, 2),
        interpretation: 'Loads MMIO 0x10003010, clears bit 0x2000, and stores the result. Peripheral attribution and callers are not established by this byte check.'
      },
      higherLevelContexts: {
        timerWalkCandidate: {
          rawCall: inventory['0x41e10008'].find(c => c.site === '0x41e1a782'),
          postCallAdd: timerWalkAdd,
          deadlineStore: consumerOps[13],
          existingTimerReport: './generated/lidar-timer-eligibility.json',
          existingNodeLayout: {deadline: '0x0c', interval: '0x10', callback: '0x14'},
          interpretation: 'The raw call candidate is followed by r0=r0+r5 and a store to [r4,#0xc], matching the existing timer report deadline offset. Code membership and the containing timer-walk boundary remain subject to targeted control-flow disassembly.'
        },
        mtBootContext: {
          rawCall: inventory['0x41e10008'].find(c => c.site === '0x41e1c8f0'),
          addImmediate: addWideControls[2].got,
          addressMaterialization: materializationControls[9].got,
          store: consumerOps[14],
          resolvedStoreTarget: '0x41e3b320',
          periodicNodeDeadlineFromExistingReport: '0x41e47058',
          interpretation: 'The getter result is increased by 0x1380 then 8 and stored at 0x41e3b320. The target is not the existing report periodic-node deadline 0x41e47058; matching interval arithmetic alone does not conflate the objects.'
        },
        comparisonContext: {
          rawCall: inventory['0x41e10008'].find(c => c.site === '0x41e1ac2e'),
          memoryLoad: consumerOps[15],
          compareBytes: byteHex(0x41e1ac34, 2),
          itBytes: byteHex(0x41e1ac36, 2),
          conditionalReturnBytes: byteHex(0x41e1ac38, 8),
          interpretation: 'Raw bytes compare the getter result with a memory word before a conditional return. No higher-level predicate is claimed without control-flow-aware disassembly.'
        }
      }
    },
    rawCallers: inventory,
    rawPointerHits: pointerHits,
    pointerPositiveControl: {expected: '0x41e1c715 at 0x41e2f528', pass: true, hits: knownBootPointer},
    slotMaterializationCandidates: materializationHits,
    entryMaterializationCandidates: entryMaterializationHits,
    scope: 'Host-only raw isolated even-address Thumb decode plus exact cited-window checks. Fourteen BL/BLX controls, ten PC-relative materialization controls, and three add.w-immediate controls passed. Raw callers, pointer hits, and image-wide materialization candidates can be inline data and are not promoted to validated code/xrefs without targeted review. ARM-mode and register-indirect callers are not excluded. No runtime IRQ delivery, initial runtime slot value, attacker control, or physical execution is established.'
  };
  const content = JSON.stringify(result, null, 1) + '\n';
  const written = await tools.file_system.write_file({path: OUT, content});
  return {written, rawCallCount: callCount, callControlCount: callControls.length, materializationControlCount: materializationControls.length, addWideControlCount: addWideControls.length, rawCallers: Object.fromEntries(Object.entries(inventory).map(([k, v]) => [k, v.length])), rawPointerCounts: Object.fromEntries(Object.entries(pointerHits).map(([k, v]) => [k, v.length])), slotMaterializationCandidateCount: materializationHits.length, entryMaterializationCandidateCount: entryMaterializationHits.length, entryMaterializationCandidates: entryMaterializationHits, consumer: result.controllerConsumer, outputBytes: content.length};
}
