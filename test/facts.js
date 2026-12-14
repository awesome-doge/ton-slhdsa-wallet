// A4: the figures SPEC.md states for the wallet, computed again and compared with what is written.   node test/facts.js [n]
// Every line is one figure: what was computed, what SPEC says, and the tolerance when the text gives an approximate figure.
// A figure counts only if the text it is compared with stands in SPEC.md as quoted here (`says`): a figure changed in the
// text without this file fails, and so does one changed here without the text.
// n is the number of signatures for the gas line (default 100). Nothing here is drawn at random: the keys come from fixed
// seeds, signatures are made without a randomiser (FIPS 205's deterministic variant), and the clock is fixed. So a run repeats exactly;
// the plain-JS signer takes about 2.5 s a signature.
const fs = require('fs'); const path = require('path'); const crypto = require('crypto');
const { compile } = require('../src/compile'); const A = require('../src/account'); const { Account, seededKey, pack, gasFee, handoverValue } = A; const SLH = require('../src/slh');
const { Blockchain } = require('@ton/sandbox'); const { toNano, beginCell, Address } = require('@ton/core');
const N = Number(process.argv[2] || 100);
(async () => { const spec = fs.readFileSync(path.join(__dirname, '../SPEC.md'), 'utf8').replace(/\s+/g, ' '); let pass = 0, fail = 0;
  const fact = (name, ok, got, says) => { const there = says.every((t) => spec.includes(t)); const c = ok && there; c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${name}  | computed: ${got}${there ? '' : '  | NOT IN SPEC.md as quoted: ' + says.filter((t) => !spec.includes(t)).join(' // ')}`); };
  const code = await compile(fs.readFileSync(path.join(__dirname, '../contracts/wallet.tolk'), 'utf8'));
  // 1. the code
  { const h = code.hash().toString('base64'); fact('the code hash', h === 'QgNOoE0+fgre1sSJWf9spc9ey2+aEMD7r8Uxylu03TU=', h, ['code hash `QgNOoE0+fgre1sSJWf9spc9ey2+aEMD7r8Uxylu03TU=`']); }
  // 2. the prices the contract's floor is made of (the library's table: ConfigParam 20/21 as read on 2026-12-05)
  { const v0 = handoverValue(0), v1 = handoverValue(-1), g = gasFee(0, 1000000);
    fact('V, the fee of 500,000 gas: basechain and masterchain', v0 === 33333337n && v1 === 5000000000n, `${v0} and ${v1} nanograms`, ['about 0.033 on the basechain, 5 on the masterchain']);
    fact('GETGASFEE(1,000,000) on the basechain, in the library\'s table', g === 66666673n, `${g} nanograms`, ['`balance >= need + GETGASFEE(1,000,000)`']); }
  const bc = await Blockchain.create(); bc.now = 1800000000; /* a fixed clock: with the fixed keys below every signature, and so every figure, is the same on every run */ console.log('emulator: @ton/sandbox ' + require('@ton/sandbox/package.json').version); const t = await bc.treasury('t'); const dest = new Address(0, Buffer.alloc(32, 7));
  let made = 0; const mk = async (value = '100') => { made++; const k = SLH.keygen(Buffer.alloc(48, made)); /* a fixed key, signing with FIPS 205's deterministic variant (no randomiser): the library's own keys draw one */ const w = new Account(code, { publicKey: Buffer.from(k.publicKey), sign: (m) => Buffer.from(SLH.sign(k, m)) }, Buffer.alloc(32, 100 + made), { tag: Buffer.alloc(8, made) }); await t.send({ to: w.address, value: toNano(value), bounce: false }); w._n = 0; return w; };
  const ext = async (w, ord, sig) => { const k = w._n++; return bc.sendMessage({ info: { type: 'external-in', dest: w.address, importFee: 0n }, body: w.external(ord, w.tickets.ticket(k), sig), init: k === 0 ? w.init : undefined }); };
  const cp = (tx) => tx.description.computePhase; const fee = (tx) => Number(tx.totalFees.coins) / 1e9;
  // 3. That the contract computes the same fee as this table is held by boundary.js, to the nanogram ("v1 S3 entry 1, floor"):
  //    there the floor is 3 x GETGASFEE(1,000,000) above what the node takes for importing the message, which grows with the message.
  // 4. the second transaction: 3 messages and 255
  { const w = await mk('100'); const mc = new Address(-1, Buffer.alloc(32, 8)); const bodyA = beginCell().storeUint(0xabcdef, 32).storeRef(beginCell().storeUint(5, 8).endCell()).endCell();
    // the two lists of suite.js: three messages (one with a body and bounce, one to the masterchain, one of amount 0 with an empty body), and 255 of 0.001 with a 16-bit body
    const run = async (msgs) => { const ord = w.send(w._n, bc.now + 300, msgs); const r = await ext(w, ord, w.sign(ord)); const x = r.transactions[1]; return { exit1: cp(r.transactions[0]).exitCode, gas: Number(cp(x).gasUsed), exit: cp(x).exitCode, fee: fee(x), sent: x.outMessagesCount }; };
    const a = await run([{ to: dest, value: toNano('0.11'), bounce: true, body: bodyA }, { to: mc, value: toNano('0.22') }, { to: new Address(0, Buffer.alloc(32, 9)), value: 0n, body: beginCell().endCell() }]), b = await run(Array.from({ length: 255 }, (_, i) => ({ to: dest, value: toNano('0.001'), body: beginCell().storeUint(i, 16).endCell() })));
    fact('the second transaction for 3 messages: gas and fee', a.exit1 === 0 && a.exit === 0 && a.sent === 3 && a.gas === 5874 && a.fee.toFixed(4) === '0.0038', `gas ${a.gas}, fee ${a.fee.toFixed(4)}, sent ${a.sent}`, ['5,874 gas for three messages', 'fee 0.0038 and 0.0312, emulator']);
    fact('the second transaction for 255 messages: gas and fee, inside the 500,000 the hand-over buys', b.exit1 === 0 && b.exit === 0 && b.sent === 255 && b.gas === 383370 && b.fee.toFixed(4) === '0.0312' && b.gas < 500000, `gas ${b.gas}, fee ${b.fee.toFixed(4)}, sent ${b.sent}`, ['383,370 gas for 255', '255 actions need about 383,000']); }
  // 5. the gas of the first transaction against the number of chain steps, and what a failed verification costs
  { const w = await mk('1000'); const pts = []; let bad = 0;
    for (let i = 0; i < N; i++) { const ord = w.send(i, bc.now + 300, [{ to: dest, value: 1000n }]); const raw = w.raw(ord); const v = SLH.verify(w.key.publicKey, w.message(ord), raw); const r = await ext(w, ord, pack(raw)); const c = cp(r.transactions[0]); if (!(v.ok && c.exitCode === 0)) bad++; pts.push([v.steps, Number(c.gasUsed)]); }
    const n = pts.length, sx = pts.reduce((s, p) => s + p[0], 0), sy = pts.reduce((s, p) => s + p[1], 0), sxx = pts.reduce((s, p) => s + p[0] * p[0], 0), sxy = pts.reduce((s, p) => s + p[0] * p[1], 0); const slope = (n * sxy - sx * sy) / (n * sxx - sx * sx);
    const res = pts.map((p, i) => [Math.round(p[1] - (364650 + 247.1 * p[0])), i]); const dev = Math.max(...res.map((r) => Math.abs(r[0]))); { const ic = (sy - slope * sx) / n; const own = pts.map((p) => p[1] - (ic + slope * p[0])); console.log(`      (this run's own line: ${Math.round(ic)} + ${slope.toFixed(2)} x steps, points from ${Math.round(Math.min(...own))} to ${Math.round(Math.max(...own))} of it)`); } const mean = sx / n; const sd = Math.sqrt(pts.reduce((s, p) => s + (p[0] - mean) ** 2, 0) / (n - 1));
    fact(`the gas of the first transaction over ${n} signatures: every one within 500 of 364,650 + 247.1 x steps; the fitted price of a step`, bad === 0 && dev === 347 && Math.abs(slope - 247.1) < 1, `largest distance from the written line ${Math.round(dev)}; fitted ${slope.toFixed(2)} a step; steps ${Math.min(...pts.map((p) => p[0]))}..${Math.max(...pts.map((p) => p[0]))}`, ['gas of the first transaction = 364,650 + 247.1 x (chain steps), within 500', 'sandbox ' + require('@ton/sandbox/package.json').version]);
    // the mean of n draws of sd 80 lies within 4 standard errors of 1,870 but for one run in about 16,000
    fact(`honest signatures: the mean number of steps (within ${(4 * 80 / Math.sqrt(n)).toFixed(0)} of 1,870) and its standard deviation (about 80)`, Math.abs(mean - 1870) <= 4 * 80 / Math.sqrt(n) && Math.abs(sd - 80) <= 4 * 80 / Math.sqrt(2 * (n - 1)) + 5, `mean ${mean.toFixed(1)}, standard deviation ${sd.toFixed(1)}; gas at the mean ${Math.round(364650 + 247.1 * mean)}`, ['take 1,870 steps on average (standard deviation 80), so about 827,000 gas']);
    fact('the 1,000,000 gas limit in steps, by the written line', Math.abs((1000000 - 364650) / 247.1 - 2570) < 5, ((1000000 - 364650) / 247.1).toFixed(1), ['the 1,000,000 limit corresponds to about 2,570 steps']);
    // a failed verification: a valid ticket, an order, and a signature whose first value is changed
    const costs = []; for (let i = 0; i < 5; i++) { const ord = w.send(N, bc.now + 300, [{ to: dest, value: 1000n }]); const raw = Buffer.from(w.raw(ord)); raw[20] ^= 1; const b0 = (await bc.getContract(w.address)).balance; const r = await ext(w, ord, pack(raw)); const c = cp(r.transactions[0]); if (c.exitCode !== 123) bad++; costs.push(Number(b0 - (await bc.getContract(w.address)).balance) / 1e9); }
    fact('what one failed verification costs the wallet (exit 123 after acceptance): about 0.06', bad === 0 && Math.min(...costs) > 0.045 && Math.max(...costs) < 0.075, `${Math.min(...costs).toFixed(4)}..${Math.max(...costs).toFixed(4)} over ${costs.length}`, ['one failed verification (about 0.06)']); }
  console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch((e) => { console.log('ERROR', String(e.stack).slice(0, 800)); process.exit(1); });
