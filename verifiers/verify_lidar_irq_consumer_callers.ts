async function main() {
  const LK = '../rea-analysis/lidar2022-lk-payload.bin';
  const SNAPSHOT = '../rea-analysis/lidar2022-lk-snapshot.json';
  const REGISTER = './RESEARCH-REGISTER.md';
  const STATUS = './EXEC-PROOF-STATUS.md';
  const OUT = './generated/lidar-irq-consumer-callers.json';
  const BASE = 0x41e00000, IMAGE_SIZE = 0x33c90;
  const EXPECTED = {
    lk: '6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01',
    register: 'fcec6a35d1b89437924b59b9fff9030da7e684a559d109afe61c233781f10f45',
    status: '7dbffafad6ec45c9e600443eb86f5c30f960be00a85a2f820ac0aecbd2185d58',
    snapshot: 'a356761204be97354e3dd7bc4f399c618a811eebb23121e28488bc585b146fa0'
  };
  const meta = await tools.file_system.bash({command: `sha256sum ${LK} ${REGISTER} ${STATUS} ${SNAPSHOT}`, timeout_seconds: 30, description: 'Verify caller census state'});
  const metaText = meta.stdout || '';
  if (meta.returncode !== 0 || !Object.values(EXPECTED).every(h => metaText.includes(h))) throw new Error('PRE_STATE_GATE_FAIL ' + JSON.stringify(meta));
  const bytes = [];
  for (let off = 0; off < IMAGE_SIZE; off += 16384) {
    const n = Math.min(16384, IMAGE_SIZE - off);
    const res = await tools.file_system.bash({command: `od -An -tx1 -v -j ${off} -N ${n} ${LK}`, timeout_seconds: 30, description: 'Dump LK byte chunk'});
    if (res.returncode !== 0) throw new Error('OD_FAIL ' + off);
    const parts = res.stdout.trim().split(/\s+/).filter(Boolean);
    if (parts.length !== n) throw new Error('OD_LENGTH_FAIL ' + off);
    for (const p of parts) bytes.push(parseInt(p, 16));
  }
  function hword(off) { return bytes[off] | (bytes[off + 1] << 8); }
  function hex32(n) { return '0x' + (n >>> 0).toString(16).padStart(8, '0'); }
  function byteHex(addr, size) { const off = addr - BASE; return bytes.slice(off, off + size).map(b => b.toString(16).padStart(2, '0')).join(''); }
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
    return {site: hex32(addr), siteValue: addr, target: hex32(target), targetValue: target, mnemonic: blx ? 'blx' : 'bl', bytes: byteHex(addr, 4)};
  }
  function halfwords(addr, count) {
    const out = [];
    for (let i = 0; i < count; i++) out.push({address: hex32(addr + i * 2), hword: '0x' + hword(addr - BASE + i * 2).toString(16).padStart(4, '0')});
    return out;
  }
  const controls = [
    [0x41e0ffd4, 0x41e0fee4], [0x41e13286, 0x41e0fee4],
    [0x41e1cdda, 0x41e19e44], [0x41e0ffaa, 0x41e0fe82],
    [0x41e12f48, 0x41e0fe82], [0x41e17e1e, 0x41e0fe82],
    [0x41e0ffa2, 0x41e0feb4], [0x41e0fdde, 0x41e19280],
    [0x41e0fe5a, 0x41e0ff0c], [0x41e1e34e, 0x41e13bfc],
    [0x41e1ab3c, 0x41e10008], [0x41e1abb8, 0x41e10008],
    [0x41e1ac2e, 0x41e10008], [0x41e1a782, 0x41e10008],
    [0x41e19f38, 0x41e1a870]
  ].map(([site, expected]) => {
    const got = decodeCall(site);
    return {site: hex32(site), expected: hex32(expected), got, pass: !!got && got.targetValue === expected};
  });
  if (!controls.every(c => c.pass)) throw new Error('CALL_CONTROL_FAIL ' + JSON.stringify(controls.filter(c => !c.pass)));
  const snap = await tools.file_system.bash({command: `jq -r '.evidence_bundle.records[] | select(.operation == "search_procedures") | .normalized_result[] | [.address, .value] | @tsv' ${SNAPSHOT}`, timeout_seconds: 30, description: 'List snapshot procedures'});
  if (snap.returncode !== 0) throw new Error('SNAPSHOT_FAIL');
  const procedures = snap.stdout.trim().split('\n').filter(Boolean).map(line => {
    const [address, name] = line.split('\t');
    return {address, name, value: parseInt(address, 16)};
  }).sort((a, b) => a.value - b.value);
  function container(site) {
    let index = -1;
    for (let i = 0; i < procedures.length; i++) if (procedures[i].value <= site) index = i; else break;
    if (index < 0) return null;
    return {entry: procedures[index].address, name: procedures[index].name, nextEntry: index + 1 < procedures.length ? procedures[index + 1].address : null, note: 'Nearest snapshot entry not exceeding the site; approximate containment, not a proved boundary.'};
  }
  const targets = [0x41e1aab0, 0x41e1a76c, 0x41e1a6ec, 0x41e10008, 0x41e1a870, 0x41e1e2e0];
  const callers = Object.fromEntries(targets.map(t => [hex32(t), []]));
  let rawCallCount = 0;
  for (let addr = BASE; addr < BASE + bytes.length - 3; addr += 2) {
    const call = decodeCall(addr);
    if (!call) continue;
    rawCallCount++;
    if (callers[call.target]) callers[call.target].push({...call, container: container(addr), inSparseFillHandlerWindow: addr >= 0x41e1e2e0 && addr < 0x41e1e480});
  }
  const censusControls = {
    getterKnownCaller: callers['0x41e10008'].some(c => c.site === '0x41e1a782'),
    initKnownCaller: callers['0x41e1a870'].some(c => c.site === '0x41e19f38')
  };
  if (!censusControls.getterKnownCaller || !censusControls.initKnownCaller) throw new Error('CENSUS_CONTROL_FAIL ' + JSON.stringify(censusControls));
  const contextSites = [...new Set([...callers['0x41e1aab0'], ...callers['0x41e1a76c']].map(c => c.siteValue))].sort((a, b) => a - b).map(site => ({
    site: hex32(site), container: container(site), before: halfwords(site - 16, 8), call: decodeCall(site), after: halfwords(site + 4, 8)
  }));
  const result = {
    lkSha256: EXPECTED.lk,
    registerPreSha256: EXPECTED.register,
    statusPreSha256: EXPECTED.status,
    snapshotSha256: EXPECTED.snapshot,
    positiveControlCount: controls.length + Object.keys(censusControls).length,
    decoderControls: controls,
    censusControls,
    allPositiveControlsPass: true,
    rawCallCount,
    targets: Object.fromEntries(targets.map(t => [hex32(t), {container: container(t), callers: callers[hex32(t)]}])),
    contextSites,
    scope: 'Host-only image-wide raw even-address Thumb BL/BLX census with 15 decoder controls and two census controls. Raw candidates can be inline data; snapshot containment is approximate. ARM-mode, tail-branch, table, and register-indirect callers are outside this census. No direct caller in a window is not a bounded absence claim for other call methods or runtime reachability. No attacker control, IRQ delivery, emulation, or physical execution is established.'
  };
  const content = JSON.stringify(result, null, 1) + '\n';
  const written = await tools.file_system.write_file({path: OUT, content});
  const hash = await tools.file_system.bash({command: `sha256sum ${OUT} ./verify_lidar_irq_consumer_callers.ts`, timeout_seconds: 30, description: 'Hash caller census output'});
  return {written, hash: hash.stdout, positiveControlCount: result.positiveControlCount, rawCallCount, callerCounts: Object.fromEntries(Object.entries(callers).map(([k, v]) => [k, v.length])), callers: Object.fromEntries(Object.entries(callers).map(([k, v]) => [k, v.map(c => ({site: c.site, container: c.container, inSparseFillHandlerWindow: c.inSparseFillHandlerWindow}))])), outputBytes: content.length};
}
