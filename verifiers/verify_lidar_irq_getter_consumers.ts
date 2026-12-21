async function main() {
  const LK = '../rea-analysis/lidar2022-lk-payload.bin';
  const SNAPSHOT = '../rea-analysis/lidar2022-lk-snapshot.json';
  const REGISTER = './RESEARCH-REGISTER.md';
  const STATUS = './EXEC-PROOF-STATUS.md';
  const OUT = './generated/lidar-irq-getter-consumers.json';
  const BASE = 0x41e00000;
  const IMAGE_SIZE = 0x33c90;
  const EXPECTED = {
    lk: '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01',
    register: 'fcec6a35d1b89437924b59b9fff9030da7e684a559d109afe61c233781f10f45',
    status: '7dbffafad6ec45c9e600443eb86f5c30f960be00a85a2f820ac0aecbd2185d58',
    snapshot: 'a356761204be97354e3dd7bc4f399c618a811eebb23121e28488bc585b146fa0'
  };
  const meta = await tools.file_system.bash({command: `sha256sum ${LK} ${REGISTER} ${STATUS} ${SNAPSHOT}`, timeout_seconds: 30, description: 'Verify consumer probe state'});
  const metaText = meta.stdout || '';
  if (meta.returncode !== 0 || !Object.values(EXPECTED).every(h => metaText.includes(h))) throw new Error('PRE_STATE_GATE_FAIL ' + JSON.stringify(meta));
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
  function halfwords(addr, count) { const out = []; for (let i = 0; i < count; i++) out.push({address: hex32(addr + i * 2), hword: '0x' + hword(addr - BASE + i * 2).toString(16).padStart(4, '0')}); return out; }
  function decodeCall(addr) {
    const off = addr - BASE;
    if (off < 0 || off + 4 > bytes.length) return null;
    const h1 = hword(off), h2 = hword(off + 2);
    if ((h1 & 0xf800) !== 0xf000 || (h2 & 0xc000) !== 0xc000) return null;
    const S = (h1 >>> 10) & 1, imm10 = h1 & 0x3ff;
    const J1 = (h2 >>> 13) & 1, J2 = (h2 >>> 11) & 1, imm11 = h2 & 0x7ff;
    const I1 = (~(J1 ^ S)) & 1, I2 = (~(J2 ^ S)) & 1;
    let imm = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1);
    if (imm & 0x01000000) imm -= 0x02000000;
    const blx = (h2 & 0x1000) === 0;
    const pc = blx ? ((addr + 4) & ~3) : (addr + 4);
    let target = (pc + imm) >>> 0;
    if (blx) target = (target & ~1) >>> 0;
    return {site: hex32(addr), target: hex32(target), targetValue: target, mnemonic: blx ? 'blx' : 'bl', bytes: byteHex(addr, 4)};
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
    return {site: hex32(addr), size: 2, rd: (h & 7) | ((h >>> 4) & 8), rm: (h >>> 3) & 0xf, bytes: byteHex(addr, 2), h: '0x' + h.toString(16).padStart(4, '0')};
  }
  function materialize(ldrSite, addSite) {
    const ldr = decodeLdrLiteral(ldrSite), add = decodeAddReg(addSite);
    if (!ldr || !add || ldr.value === null) return {pass: false, ldr, add};
    const pc = (addSite + 4) >>> 0;
    const target = (ldr.value + pc) >>> 0;
    const pass = add.rm === 15 && add.rd === ldr.reg;
    return {pass, ldr, add, pc: hex32(pc), target: hex32(target), targetValue: target};
  }
  function cstr(addr) {
    const off = addr - BASE;
    if (off < 0 || off >= bytes.length) return null;
    const out = [];
    for (let i = off; i < Math.min(bytes.length, off + 160); i++) {
      const b = bytes[i];
      if (b === 0) break;
      if ((b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) || b > 0x7e) return null;
      out.push(b);
    }
    if (out.length < 3) return null;
    return String.fromCharCode(...out);
  }
  const callControls = [
    [0x41e0ffd4, 0x41e0fee4], [0x41e13286, 0x41e0fee4],
    [0x41e1cdda, 0x41e19e44], [0x41e0ffaa, 0x41e0fe82],
    [0x41e12f48, 0x41e0fe82], [0x41e17e1e, 0x41e0fe82],
    [0x41e0ffa2, 0x41e0feb4], [0x41e12f40, 0x41e0feb4],
    [0x41e17e16, 0x41e0feb4], [0x41e0fdde, 0x41e19280],
    [0x41e0fe5a, 0x41e0ff0c], [0x41e0fe64, 0x41e12f20],
    [0x41e0fe72, 0x41e17dc4], [0x41e1e34e, 0x41e13bfc],
    [0x41e1ab3c, 0x41e10008], [0x41e1abb8, 0x41e10008],
    [0x41e1ac2e, 0x41e10008], [0x41e1a782, 0x41e10008]
  ].map(([site, expected]) => {
    const got = decodeCall(site);
    return {site: hex32(site), expected: hex32(expected), got, pass: !!got && got.targetValue === expected};
  });
  const materializationControls = [
    {name: 'independent_B', ldr: 0x41e17d38, add: 0x41e17d40, expected: 0x41e3af48},
    {name: 'init_callback', ldr: 0x41e1a874, add: 0x41e1a87a, expected: 0x41e1a6ed},
    {name: 'init_object', ldr: 0x41e1a870, add: 0x41e1a878, expected: 0x41e3b310},
    {name: 'writer_callback', ldr: 0x41e0ff74, add: 0x41e0ff80, expected: 0x41e3925c},
    {name: 'handler_callback', ldr: 0x41e0ff32, add: 0x41e0ff3a, expected: 0x41e3925c},
    {name: 'getter_accumulator', ldr: 0x41e10008, add: 0x41e1000a, expected: 0x41e39268},
    {name: 'timer_walk_object', ldr: 0x41e1a6f2, add: 0x41e1a6f8, expected: 0x41e3b310},
    {name: 'mtboot_store', ldr: 0x41e1c8f4, add: 0x41e1c8fc, expected: 0x41e3b320}
  ].map(c => {
    const got = materialize(c.ldr, c.add);
    return {...c, ldr: hex32(c.ldr), add: hex32(c.add), expected: hex32(c.expected), got, pass: got.pass && got.targetValue === c.expected};
  });
  const failedControls = [...callControls, ...materializationControls].filter(c => !c.pass);
  if (failedControls.length) throw new Error('POSITIVE_CONTROL_FAIL ' + JSON.stringify(failedControls));
  const snap = await tools.file_system.bash({command: `jq -r '.evidence_bundle.records[] | select(.operation == "search_procedures") | .normalized_result[] | [.address, .value] | @tsv' ${SNAPSHOT}`, timeout_seconds: 30, description: 'List snapshot procedures'});
  if (snap.returncode !== 0) throw new Error('SNAPSHOT_FAIL ' + JSON.stringify(snap));
  const procedures = snap.stdout.trim().split('\n').filter(Boolean).map(line => {
    const [address, name] = line.split('\t');
    return {address, name, value: parseInt(address, 16)};
  }).sort((a, b) => a.value - b.value);
  const procedureNames = new Map(procedures.map(p => [p.address, p.name]));
  function container(site) {
    let index = -1;
    for (let i = 0; i < procedures.length; i++) if (procedures[i].value <= site) index = i; else break;
    if (index < 0) return null;
    return {entry: procedures[index].address, name: procedures[index].name, nextEntry: index + 1 < procedures.length ? procedures[index + 1].address : null, note: 'Nearest snapshot entry not exceeding the site; approximate containment, not a proved boundary.'};
  }
  const start = 0x41e1aab0, end = 0x41e1ac44;
  const rawCalls = [];
  for (let addr = start; addr < end - 3; addr += 2) {
    const call = decodeCall(addr);
    if (call) rawCalls.push({...call, targetProcedure: procedureNames.get(call.target) || null, container: container(addr)});
  }
  const references = [];
  for (let addr = start; addr < end - 2; addr += 2) {
    const ldr = decodeLdrLiteral(addr);
    if (!ldr || ldr.value === null) continue;
    for (let addAddr = addr + ldr.size; addAddr <= addr + ldr.size + 12 && addAddr < end; addAddr += 2) {
      const add = decodeAddReg(addAddr);
      if (!add || add.rm !== 15 || add.rd !== ldr.reg) continue;
      const target = (ldr.value + addAddr + 4) >>> 0;
      references.push({ldr, add, target: hex32(target), targetValue: target, string: cstr(target), targetProcedure: procedureNames.get(hex32(target)) || null, container: container(addr)});
    }
  }
  const getterSites = [0x41e1ab3c, 0x41e1abb8, 0x41e1ac2e, 0x41e1a782, 0x41e1c8f0].map(site => ({
    site: hex32(site), call: decodeCall(site), container: container(site),
    before: halfwords(site - 16, 8), after: halfwords(site, 12)
  }));
  const result = {
    lkSha256: EXPECTED.lk,
    registerPreSha256: EXPECTED.register,
    statusPreSha256: EXPECTED.status,
    snapshotSha256: EXPECTED.snapshot,
    positiveControlCount: callControls.length + materializationControls.length,
    callControlCount: callControls.length,
    materializationControlCount: materializationControls.length,
    allPositiveControlsPass: true,
    callControls,
    materializationControls,
    functionWindow: {start: hex32(start), endExclusive: hex32(end), container: container(start)},
    rawCalls,
    references,
    getterSites,
    scope: 'Host-only raw even-address Thumb decode with positive controls and snapshot-entry containment. Raw calls/references can be inline data and are not promoted to validated xrefs without control-flow review. No runtime reachability, attacker control, IRQ delivery, emulation, or physical execution is established.'
  };
  const content = JSON.stringify(result, null, 1) + '\n';
  const written = await tools.file_system.write_file({path: OUT, content});
  const hash = await tools.file_system.bash({command: `sha256sum ${OUT} ./verify_lidar_irq_getter_consumers.ts`, timeout_seconds: 30, description: 'Hash consumer probe output'});
  return {written, hash: hash.stdout, positiveControlCount: result.positiveControlCount, rawCallCount: rawCalls.length, referenceCount: references.length, strings: references.filter(r => r.string).map(r => ({site: r.ldr.site, target: r.target, string: r.string})), getterSites: getterSites.map(g => ({site: g.site, container: g.container})), outputBytes: content.length};
}
