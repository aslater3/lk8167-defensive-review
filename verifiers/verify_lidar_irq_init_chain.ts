async function main() {
  const ROOT = '.';
  const LK = '../rea-analysis/lidar2022-lk-payload.bin';
  const SNAPSHOT = '../rea-analysis/lidar2022-lk-snapshot.json';
  const TIMER_REPORT = ROOT + '/generated/lidar-timer-eligibility.json';
  const GEOMETRY_REPORT = ROOT + '/generated/lidar-bootstrap-hole-sparse-placement.json';
  const DISAS = '<cache>/scratch/v13-dispatch-disassembly.txt';
  const INIT_DISAS = '<cache>/scratch/v27-g-writers-disas.txt';
  const OUT = ROOT + '/generated/lidar-irq-init-chain.json';
  const BASE = 0x41e00000;
  const IMAGE_SIZE = 0x33c90;
  const EXPECTED = {
    lk: '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01',
    snapshot: 'a356761204be97354e3dd7bc4f399c618a811eebb23121e28488bc585b146fa0',
    timerReport: '9fa7b6eb2c6e5dde610c76de2bc046ab860d14f24cdf05a254c600393b14c654',
    geometryReport: 'a521124745a475b026186dcc1a6f6a1b69b78392767fdb0e5d3aa3cd4360e9b0',
    disas: '27679d88b937df4fbff5a47364fc161b911bb1c29ead5a10faac259066eb15ea',
    initDisas: '219d8cc96221b51e774c9618f27d85487844eab220ad511b85c4eaf959a4847c'
  };
  const meta = await tools.file_system.bash({command: `sha256sum ${LK} ${SNAPSHOT} ${TIMER_REPORT} ${GEOMETRY_REPORT} ${DISAS} ${INIT_DISAS}`, timeout_seconds: 30, description: 'Verify init chain artifacts'});
  const metaText = meta.stdout || '';
  if (meta.returncode !== 0 || !Object.values(EXPECTED).every(h => metaText.includes(h))) throw new Error('ARTIFACT_HASH_GATE_FAIL ' + JSON.stringify(meta));
  const bytes = [];
  for (let off = 0; off < IMAGE_SIZE; off += 16384) {
    const n = Math.min(16384, IMAGE_SIZE - off);
    const res = await tools.file_system.bash({command: `od -An -tx1 -v -j ${off} -N ${n} ${LK}`, timeout_seconds: 30, description: 'Dump LK byte chunk'});
    if (res.returncode !== 0) throw new Error('OD_FAIL ' + off);
    const parts = res.stdout.trim().split(/\s+/).filter(Boolean);
    if (parts.length !== n) throw new Error('OD_LENGTH_FAIL ' + off + ' expected=' + n + ' actual=' + parts.length);
    for (const p of parts) bytes.push(parseInt(p, 16));
  }
  if (bytes.length !== IMAGE_SIZE) throw new Error('IMAGE_LENGTH_FAIL');
  function hword(off) { return bytes[off] | (bytes[off + 1] << 8); }
  function word(off) { return (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0; }
  function hex32(n) { return '0x' + (n >>> 0).toString(16).padStart(8, '0'); }
  function byteHex(addr, size) { const off = addr - BASE; return bytes.slice(off, off + size).map(b => b.toString(16).padStart(2, '0')).join(''); }
  function immediate25(h1, h2) {
    const S = (h1 >>> 10) & 1, imm10 = h1 & 0x3ff;
    const J1 = (h2 >>> 13) & 1, J2 = (h2 >>> 11) & 1, imm11 = h2 & 0x7ff;
    const I1 = (~(J1 ^ S)) & 1, I2 = (~(J2 ^ S)) & 1;
    let imm = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1);
    if (imm & 0x01000000) imm -= 0x02000000;
    return imm;
  }
  function decodeCall(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 4 > bytes.length) return null;
    const h1 = hword(off), h2 = hword(off + 2);
    if ((h1 & 0xf800) !== 0xf000 || (h2 & 0xc000) !== 0xc000) return null;
    const blx = (h2 & 0x1000) === 0;
    const pc = blx ? ((addr + 4) & ~3) : (addr + 4);
    let target = (pc + immediate25(h1, h2)) >>> 0;
    if (blx) target = (target & ~1) >>> 0;
    return {site: hex32(addr), target: hex32(target), targetValue: target, mnemonic: blx ? 'blx' : 'bl', bytes: byteHex(addr, 4)};
  }
  function decodeBranch(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 2 > bytes.length) return null;
    const h1 = hword(off);
    if ((h1 & 0xf000) === 0xd000 && ((h1 >>> 8) & 0xf) < 0xe) {
      let imm = h1 & 0xff;
      if (imm & 0x80) imm -= 0x100;
      const target = (addr + 4 + imm * 2) >>> 0;
      return {site: hex32(addr), target: hex32(target), targetValue: target, mnemonic: 'b.cond', cond: (h1 >>> 8) & 0xf, bytes: byteHex(addr, 2)};
    }
    if ((h1 & 0xf800) === 0xe000) {
      let imm = h1 & 0x7ff;
      if (imm & 0x400) imm -= 0x800;
      const target = (addr + 4 + imm * 2) >>> 0;
      return {site: hex32(addr), target: hex32(target), targetValue: target, mnemonic: 'b', bytes: byteHex(addr, 2)};
    }
    if (off + 4 <= bytes.length) {
      const h2 = hword(off + 2);
      if ((h1 & 0xf800) === 0xf000 && (h2 & 0xd000) === 0x9000) {
        const target = (addr + 4 + immediate25(h1, h2)) >>> 0;
        return {site: hex32(addr), target: hex32(target), targetValue: target, mnemonic: 'b.w', bytes: byteHex(addr, 4)};
      }
    }
    return null;
  }
  function decodeArmBranch(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 4 > bytes.length || (addr & 3)) return null;
    const w = word(off), cond = w >>> 28;
    let imm24 = w & 0xffffff;
    if (((w & 0xfe000000) >>> 0) === 0xfa000000) {
      const H = (w >>> 24) & 1;
      if (imm24 & 0x800000) imm24 -= 0x1000000;
      const target = (addr + 8 + imm24 * 4 + H * 2) >>> 0;
      return {site: hex32(addr), target: hex32(target), targetValue: target, mnemonic: 'blx', mode: 'ARM', bytes: byteHex(addr, 4), word: hex32(w)};
    }
    if ((w & 0x0e000000) !== 0x0a000000 || cond === 0xf) return null;
    if (imm24 & 0x800000) imm24 -= 0x1000000;
    const target = (addr + 8 + imm24 * 4) >>> 0;
    return {site: hex32(addr), target: hex32(target), targetValue: target, mnemonic: (w & 0x01000000) ? 'bl' : 'b', mode: 'ARM', cond, bytes: byteHex(addr, 4), word: hex32(w)};
  }
  function decodeLdrLiteral(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 2 > bytes.length) return null;
    const h1 = hword(off);
    let size, reg, imm;
    if ((h1 & 0xf800) === 0x4800) { size = 2; reg = (h1 >>> 8) & 7; imm = (h1 & 0xff) * 4; }
    else if (h1 === 0xf8df && off + 4 <= bytes.length) { const h2 = hword(off + 2); size = 4; reg = (h2 >>> 12) & 0xf; imm = h2 & 0xfff; }
    else return null;
    const literalAddr = (((addr + 4) & ~3) + imm) >>> 0;
    const literalOff = literalAddr - BASE;
    const value = literalOff >= 0 && literalOff + 4 <= bytes.length ? word(literalOff) : null;
    return {site: hex32(addr), size, reg, imm, literalAddr: hex32(literalAddr), literalValue: value === null ? null : hex32(value), value, bytes: byteHex(addr, size)};
  }
  function decodeAddReg(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 2 > bytes.length) return null;
    const h = hword(off);
    if ((h & 0xff00) !== 0x4400) return null;
    return {site: hex32(addr), size: 2, rd: (h & 7) | ((h >>> 4) & 8), rm: (h >>> 3) & 0xf, bytes: byteHex(addr, 2), h: hex32(h)};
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
    return {site: hex32(addr), size, wide, op: store ? 'str' : 'ldr', rt, rn, imm, bytes: byteHex(addr, size)};
  }
  function decodeBlxReg(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 2 > bytes.length) return null;
    const h = hword(off);
    if ((h & 0xff87) !== 0x4780) return null;
    return {site: hex32(addr), size: 2, op: 'blx', rm: (h >>> 3) & 0xf, bytes: byteHex(addr, 2)};
  }
  function materialize(ldrSite, addSite) {
    const ldr = decodeLdrLiteral(ldrSite), add = decodeAddReg(addSite);
    if (!ldr || !add || ldr.value === null) return {pass: false, ldr, add};
    const pc = (addSite + 4) >>> 0;
    const alignedPc = ((addSite + 4) & ~3) >>> 0;
    const target = (ldr.value + pc) >>> 0;
    const alignedTarget = (ldr.value + alignedPc) >>> 0;
    const pass = add.rm === 15 && add.rd === ldr.reg;
    return {pass, ldr, add, pc: hex32(pc), alignedPc: hex32(alignedPc), target: hex32(target), targetValue: target, alignedTarget: hex32(alignedTarget), alignedTargetValue: alignedTarget};
  }
  async function readJson(path) {
    const r = await tools.file_system.read_file({path});
    if (!('content' in r)) throw new Error('JSON_READ_FAIL ' + path);
    return JSON.parse(r.content);
  }
  const checks = [];
  function check(name, pass, evidence) { checks.push({name, pass: !!pass, evidence}); }
  function expectCall(name, site, expected, decoder) {
    const got = decoder(site);
    check(name, !!got && got.targetValue === expected, {expected: hex32(expected), got});
    return got;
  }
  function expectMaterialization(name, ldr, add, expected, reg) {
    const got = materialize(ldr, add);
    check(name, got.pass && got.targetValue === expected && (reg === undefined || got.ldr.reg === reg), {expected: hex32(expected), reg, got});
    return got;
  }
  function expectMem(name, site, op, rt, rn, imm, wide) {
    const got = decodeMemReg(site);
    check(name, !!got && got.op === op && got.rt === rt && got.rn === rn && got.imm === imm && got.wide === wide, {expected: {op, rt, rn, imm, wide}, got});
    return got;
  }
  const resetCall = expectCall('arm_reset_to_main', 0x41e00110, 0x41e19ef4, decodeArmBranch);
  const mainInitCall = expectCall('main_to_timer_init', 0x41e19f38, 0x41e1a870, decodeCall);
  const initTail = expectCall('timer_init_tail_to_bss_writer', 0x41e1a880, 0x41e0ff74, decodeBranch);
  check('timer_init_tail_mnemonic', !!initTail && initTail.mnemonic === 'b.w', initTail);
  const objectLiteral = decodeLdrLiteral(0x41e1a870);
  const callbackLiteral = decodeLdrLiteral(0x41e1a874);
  check('timer_object_literal', !!objectLiteral && objectLiteral.literalAddr === '0x41e1a884' && objectLiteral.value === 0x00020a94 && objectLiteral.reg === 3, objectLiteral);
  check('callback_literal', !!callbackLiteral && callbackLiteral.literalAddr === '0x41e1a888' && callbackLiteral.value === 0xfffffe6f && callbackLiteral.reg === 0, callbackLiteral);
  check('init_argument_r1_zero', hword(0x41e1a872 - BASE) === 0x2100, {site: '0x41e1a872', bytes: byteHex(0x41e1a872, 2)});
  check('init_step_r2_10', hword(0x41e1a876 - BASE) === 0x220a, {site: '0x41e1a876', bytes: byteHex(0x41e1a876, 2)});
  const initObject = expectMaterialization('init_timer_object', 0x41e1a870, 0x41e1a878, 0x41e3b310, 3);
  const initCallback = expectMaterialization('init_callback_timer_walk', 0x41e1a874, 0x41e1a87a, 0x41e1a6ed, 0);
  const sentinelStore0 = expectMem('sentinel_store_0', 0x41e1a87e, 'str', 3, 3, 0, false);
  const sentinelStore4 = expectMem('sentinel_store_4', 0x41e1a87c, 'str', 3, 3, 4, false);
  const writerCallbackAddress = expectMaterialization('writer_callback_slot', 0x41e0ff74, 0x41e0ff80, 0x41e3925c, 3);
  const writerStepAddress = expectMaterialization('writer_step_slot', 0x41e0ff84, 0x41e0ff8c, 0x41e39260, 0);
  const writerArgumentAddress = expectMaterialization('writer_argument_slot', 0x41e0ff92, 0x41e0ff94, 0x41e39264, 2);
  const writerCallbackStore = expectMem('writer_callback_store_r0', 0x41e0ff82, 'str', 0, 3, 0, false);
  const writerStepStore = expectMem('writer_step_store_r2', 0x41e0ff8e, 'str', 2, 0, 0, false);
  const writerArgumentStore = expectMem('writer_argument_store_r1', 0x41e0ff96, 'str', 1, 2, 0, false);
  const handlerCallbackAddress = expectMaterialization('handler_callback_slot', 0x41e0ff32, 0x41e0ff3a, 0x41e3925c, 0);
  const handlerStepAddress = expectMaterialization('handler_step_slot', 0x41e0ff18, 0x41e0ff22, 0x41e39260, 14);
  const handlerArgumentAddress = expectMaterialization('handler_argument_slot', 0x41e0ff40, 0x41e0ff46, 0x41e39264, 12);
  const handlerAccumulatorAddress = expectMaterialization('handler_accumulator_slot', 0x41e0ff10, 0x41e0ff1e, 0x41e39268, 12);
  check('writer_handler_callback_slot_match', writerCallbackAddress.target === handlerCallbackAddress.target, {writer: writerCallbackAddress.target, handler: handlerCallbackAddress.target});
  const handlerStepLoad = expectMem('handler_step_load', 0x41e0ff28, 'ldr', 2, 14, 0, true);
  const handlerAccumulatorLoad = expectMem('handler_accumulator_load', 0x41e0ff2e, 'ldr', 3, 12, 0, true);
  const handlerAccumulatorAdd = decodeAddReg(0x41e0ff34);
  check('handler_accumulator_add_step', !!handlerAccumulatorAdd && handlerAccumulatorAdd.rd === 2 && handlerAccumulatorAdd.rm === 3, handlerAccumulatorAdd);
  const handlerAccumulatorStore = expectMem('handler_accumulator_store', 0x41e0ff36, 'str', 2, 12, 0, true);
  const handlerUpdatedLoad = expectMem('handler_updated_accumulator_load', 0x41e0ff3c, 'ldr', 1, 12, 0, true);
  const handlerCallbackLoad = expectMem('handler_callback_load', 0x41e0ff44, 'ldr', 3, 0, 0, false);
  const handlerArgumentLoad = expectMem('handler_argument_load', 0x41e0ff48, 'ldr', 0, 12, 0, true);
  const handlerBlx = decodeBlxReg(0x41e0ff4c);
  check('handler_indirect_call_r3', !!handlerBlx && handlerBlx.rm === 3, handlerBlx);
  const getterAddress = expectMaterialization('getter_accumulator_slot', 0x41e10008, 0x41e1000a, 0x41e39268, 3);
  const getterLoad = expectMem('getter_load', 0x41e1000c, 'ldr', 0, 3, 0, false);
  check('getter_return', byteHex(0x41e1000e, 2) === '7047', {bytes: byteHex(0x41e1000e, 2)});
  const walkObject = expectMaterialization('timer_walk_object', 0x41e1a6f2, 0x41e1a6f8, 0x41e3b310, 6);
  check('timer_walk_current_time_r1_to_r8', hword(0x41e1a6f4 - BASE) === 0x4688, {site: '0x41e1a6f4', bytes: byteHex(0x41e1a6f4, 2)});
  const walkerCallbackLoad = expectMem('timer_walk_node_callback_load', 0x41e1a72a, 'ldr', 3, 4, 20, false);
  const walkerCallbackCall = decodeBlxReg(0x41e1a72c);
  check('timer_walk_node_callback_call', !!walkerCallbackCall && walkerCallbackCall.rm === 3, walkerCallbackCall);
  const timerInsertCall = expectCall('timer_insert_getter', 0x41e1a782, 0x41e10008, decodeCall);
  const timerInsertAdd = decodeAddReg(0x41e1a788);
  check('timer_insert_deadline_add', !!timerInsertAdd && timerInsertAdd.rd === 0 && timerInsertAdd.rm === 5, timerInsertAdd);
  const timerInsertStore = expectMem('timer_insert_deadline_store', 0x41e1a78a, 'str', 0, 4, 12, false);
  const snap = await tools.file_system.bash({command: `jq -r '.evidence_bundle.records[] | select(.operation == "search_procedures") | .normalized_result[] | .address' ${SNAPSHOT}`, timeout_seconds: 30, description: 'List snapshot procedures'});
  if (snap.returncode !== 0) throw new Error('SNAPSHOT_FAIL');
  const procedureSet = new Set(snap.stdout.trim().split(/\s+/).filter(Boolean));
  check('snapshot_timer_walk_entry', procedureSet.has('0x41e1a6ec'), {entry: '0x41e1a6ec', present: procedureSet.has('0x41e1a6ec')});
  check('snapshot_timer_init_entry', procedureSet.has('0x41e1a870'), {entry: '0x41e1a870', present: procedureSet.has('0x41e1a870')});
  const timerReport = await readJson(TIMER_REPORT);
  const geometryReport = await readJson(GEOMETRY_REPORT);
  const paintStart = parseInt(timerReport.paint_start, 16);
  const heapBase = parseInt(geometryReport.allocator.heap_base, 16);
  const callbackSlot = 0x41e3925c;
  check('existing_timer_eligibility_negative', timerReport.verdict.live_painted_timer_node_during_flash === false && timerReport.verdict.live_painted_wait_link_during_flash === false && timerReport.verdict.physical_probe_justified === false, timerReport.verdict);
  check('existing_periodic_timer_below_paint', timerReport.persistent_periodic_timer.painted === false, timerReport.persistent_periodic_timer);
  check('callback_slot_below_existing_heap_and_paint', callbackSlot < heapBase && callbackSlot < paintStart, {callbackSlot: hex32(callbackSlot), heapBase: hex32(heapBase), paintStart: hex32(paintStart), belowHeapBy: hex32(heapBase - callbackSlot), belowPaintBy: hex32(paintStart - callbackSlot)});
  const disas = await tools.file_system.bash({command: `grep -n -m 10 -E '41e1cdf0|41e1cea4' ${DISAS}`, timeout_seconds: 30, description: 'Cross-check fastboot disassembly'});
  const initDisas = await tools.file_system.bash({command: `grep -n -m 5 -E '41e19f38' ${INIT_DISAS}`, timeout_seconds: 30, description: 'Cross-check init disassembly'});
  check('existing_disassembly_cross_check', disas.returncode === 0 && initDisas.returncode === 0 && disas.stdout.includes('41e1cdf0') && disas.stdout.includes('41e1cea4') && initDisas.stdout.includes('41e19f38'), {fastboot: disas.stdout.trim().split('\n'), init: initDisas.stdout.trim().split('\n')});
  const censusTargets = [0x41e10008, 0x41e1aab0, 0x41e1ab38, 0x41e1abe4, 0x41e1ac18, 0x41e1ac2e, 0x41e0ff74];
  const rawCallers = Object.fromEntries(censusTargets.map(t => [hex32(t), []]));
  const rawBranches = Object.fromEntries(censusTargets.map(t => [hex32(t), []]));
  for (let addr = BASE; addr < BASE + bytes.length - 3; addr += 2) {
    const c = decodeCall(addr);
    if (c && rawCallers[c.target]) rawCallers[c.target].push(c);
    const b = decodeBranch(addr);
    if (b && rawBranches[b.target]) rawBranches[b.target].push(b);
  }
  check('raw_census_init_tail_control', rawBranches['0x41e0ff74'].some(b => b.site === '0x41e1a880'), rawBranches['0x41e0ff74']);
  check('raw_census_fastboot_controls', rawCallers['0x41e1aab0'].some(c => c.site === '0x41e1cdf0') && rawCallers['0x41e1aab0'].some(c => c.site === '0x41e1cea4'), rawCallers['0x41e1aab0']);
  const failed = checks.filter(c => !c.pass);
  if (failed.length) throw new Error('CHECK_FAIL ' + JSON.stringify(failed));
  const result = {
    evidenceClass: 'SHIPPED_LK_BYTES_PLUS_EXISTING_GHIDRA_SNAPSHOT_AND_EXACT_GEOMETRY_REPORTS',
    lkSha256: EXPECTED.lk,
    snapshotSha256: EXPECTED.snapshot,
    timerReportSha256: EXPECTED.timerReport,
    geometryReportSha256: EXPECTED.geometryReport,
    disassemblySha256: EXPECTED.disas,
    initDisassemblySha256: EXPECTED.initDisas,
    historicalRegisterPreSha256: '60e082a922234d9fdcc01b1087df2ec6d9df77543a1deb9c6467e121b6f56fa7',
    historicalStatusPreSha256: '7dbffafad6ec45c9e600443eb86f5c30f960be00a85a2f820ac0aecbd2185d58',
    positiveControlCount: checks.length,
    allPositiveControlsPass: true,
    checks,
    finding: {
      staticInitChain: {
        reset: resetCall,
        mainInitCall,
        timerInit: {
          entry: '0x41e1a870',
          callbackLiteral,
          objectLiteral,
          argument: '0x00000000',
          step: '0x0000000a',
          timerObject: initObject.target,
          callback: initCallback.target,
          callbackThumbEntry: hex32(initCallback.targetValue & ~1),
          alignedAlternativeCallback: initCallback.alignedTarget,
          sentinelStore0,
          sentinelStore4,
          tailBranch: initTail
        },
        writer: {
          entry: '0x41e0ff74',
          callbackSlot: writerCallbackAddress.target,
          stepSlot: writerStepAddress.target,
          argumentSlot: writerArgumentAddress.target,
          callbackStore: writerCallbackStore,
          stepStore: writerStepStore,
          argumentStore: writerArgumentStore,
          staticValues: {callback: initCallback.target, argument: '0x00000000', step: '0x0000000a'}
        }
      },
      staticIrqConsumerChain: {
        handler: '0x41e0ff0c',
        callbackSlot: handlerCallbackAddress.target,
        stepSlot: handlerStepAddress.target,
        argumentSlot: handlerArgumentAddress.target,
        accumulatorSlot: handlerAccumulatorAddress.target,
        handlerStepLoad,
        handlerAccumulatorLoad,
        handlerAccumulatorAdd,
        handlerAccumulatorStore,
        handlerUpdatedLoad,
        handlerCallbackLoad,
        handlerArgumentLoad,
        indirectCall: handlerBlx,
        getter: {entry: '0x41e10008', address: getterAddress, load: getterLoad},
        callbackConsumer: {name: 'timer_walk', entry: '0x41e1a6ec', object: walkObject.target, currentTimeMoveBytes: byteHex(0x41e1a6f4, 2), nodeCallbackLoad: walkerCallbackLoad, nodeCallbackCall: walkerCallbackCall},
        timerInsert: {call: timerInsertCall, add: timerInsertAdd, deadlineStore: timerInsertStore},
        interpretation: 'Static bytes establish init registration of timer_walk|1 with argument 0 and step 10, then IRQ 0xa4 accumulator update and indirect callback through the same BSS slot. This is a fixed stock callback chain, not evidence of attacker control or runtime IRQ delivery.'
      },
      controlledWriteAssessment: {
        attackerControlledWriteEstablished: false,
        directFillReachabilityUnderExistingModel: false,
        callbackSlot: hex32(callbackSlot),
        heapBase: hex32(heapBase),
        paintStart: hex32(paintStart),
        belowHeapBy: hex32(heapBase - callbackSlot),
        belowPaintBy: hex32(paintStart - callbackSlot),
        existingTimerVerdict: timerReport.verdict,
        interpretation: 'The callback slot is below the existing heap base and paint start, so the current forward FILL model does not reach it. No new controlled-write primitive or allocator-link route to the slot is established by this verifier.'
      },
      remainingRawCensus: {callers: rawCallers, branches: rawBranches, classification: 'Raw candidates only. The three additional getter sites and their containing routines are not exhaustively classified; TBB/TBH and register-indirect flow remain outside this census.'}
    },
    boundaries: {
      physical_execution_proved: false,
      control_transfer_proved: 'host-emulation-only',
      thisVerifierEmulatedExecution: false,
      runtimeInitExecutionOnHardware: 'unproved',
      runtimeIrqDeliveryDuringFill: 'unproved',
      cpuLevelMaskingDuringFill: 'unproved',
      attackerControlOfCallbackSlotOrTimerNode: 'unproved',
      independentReview: 'not performed',
      deviceOperations: 'none'
    },
    scope: 'Focused host-only static verification with positive controls and existing report cross-checks. It is not independent review, suite-green, runtime emulation, physical validation, or proof of an attacker-controlled write. Raw census candidates are not validated xrefs without targeted control-flow review.'
  };
  const content = JSON.stringify(result, null, 1) + '\n';
  const written = await tools.file_system.write_file({path: OUT, content});
  const hash = await tools.file_system.bash({command: `sha256sum ${OUT} ${ROOT}/verify_lidar_irq_init_chain.ts`, timeout_seconds: 30, description: 'Hash init chain verifier'});
  return {written, outputSha256: hash.stdout.trim(), positiveControlCount: checks.length, staticValues: result.finding.staticInitChain.writer.staticValues, callbackConsumer: result.finding.staticIrqConsumerChain.callbackConsumer, controlledWriteAssessment: result.finding.controlledWriteAssessment, rawCallerCounts: Object.fromEntries(Object.entries(rawCallers).map(([k, v]) => [k, v.length])), rawBranchCounts: Object.fromEntries(Object.entries(rawBranches).map(([k, v]) => [k, v.length])), outputBytes: content.length};
}
