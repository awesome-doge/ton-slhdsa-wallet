// A2: mechanical mutants of wallet.tolk. Nothing is picked by hand: the operators below are applied at every place
// of the source they match, outside comments. A mutant's id is <operator>@<line>:<column>[/<variant>].
//   node test/mutants/mechmut.js --list            the ids, by region, and the sha256 of the list (no compiling, no test)
//   node test/mutants/mechmut.js --prepass         compiles every mutant: DOES NOT COMPILE, NO CHANGE (same code hash as the shipped
//                                        contract: equivalent by construction), DUPLICATE (same code as an earlier mutant)
//   node test/mutants/mechmut.js --run [SHARD=k/n] [ONLY=id,id]   judges each remaining mutant: the contract suite first (suite.js,
//                                        light), then, if it survives, the boundary suite. KILLED needs a NAMED failed check.
// Outcomes of --run: KILLED, SURVIVED, ERROR (a suite or a group of checks stopped and no named check failed), TIMEOUT.
// Exit status of --run: 0 when every judged mutant is KILLED or stands in SURVIVORS below with its reason; else 1; 2 when
// nothing was selected or the shipped contract does not pass.
//
// THE OPERATORS (fixed before the first run)
//   REL   a comparison is replaced: == by !=, != by ==, < by <=, <= by <, > by >=, >= by >
//   LIT   a whole-number literal (decimal or hexadecimal) is replaced by itself plus one, and by itself minus one (not below 0)
//   DEL   an assert statement is removed
//   ERR   the exit code named after `throw` is replaced by the next one in the list of the contract's codes
//   BIT   & is replaced by |, and | by &
//   NEG   the condition of an `if`, a `while` or an `assert` is negated
//   STM   a statement that changes state is removed: an assignment to a field of the storage, a call that saves, commits,
//         accepts, sets the code, sends a message or installs the action list, and an early `return;`
//   ADD   + is replaced by -, and - by + (binary, between spaces)
// REGIONS: `orders` is everything from the line "// ---- orders" on (the order logic, the action walk, the two entries, the
// get-methods) together with the constants and the storage layout; `verifier` is the SLH-DSA verification and its hashes.
const fs = require('fs'); const path = require('path'); const crypto = require('crypto');
const SRC = fs.readFileSync(path.join(__dirname, '../../contracts/wallet.tolk'), 'utf8');
// mutants that survive and are accepted: id -> the reason no validly signed order tells them from the shipped contract
const SURVIVORS = {
  // A listed survivor is NOT said to behave as the shipped code on every input. It is said that no input gives anyone more than the shipped
  // code gives: the inputs on which the two differ are named, with what differs (and its section on the stated survivors).
  'LIT@279:37/plus': 'a confirmation asks that a key is proposed (pendingKey != 0) AND that the proposal has not expired. The mutant (!= 1) differs on two inputs. (a) After the owner has proposed the key of value 1, a confirmation is refused with 127 before any verification, where the shipped code verifies and refuses with 123: no confirmation succeeds in either, since one would need a signature that verifies under public key 1. (b) A wallet DEPLOYED with pendingKey 0 and an expiry in the future (data no order of this contract can write: every order that sets the expiry sets a key, and withdrawing sets both to 0): the mutant goes on to verify against key 0 and refuses with 123, where the shipped code refuses with 127; a confirmation would need a signature that verifies under public key 0. In both the order is refused and nothing is sent',
  'STM@342:9': 'the `return` after running a handed-over list: without it the code goes on to the next line, which returns because the operation is not that of a carried order. The same state for every message; the cost differs: measured in D1 run 1, the second transaction takes 162 gas more (10,800 nanogram a transfer at the basechain price) and a deposit or a carried order 52 gas more. What is sent is the same but for that cost: a message sent with +64 or +128 carries 10,800 nanogram less, and a hand-over or a carrier that buys the gas the shipped code uses and fewer than 162 (or 52) more runs there and runs out of gas without the `return` (a hand-over of 255 payments would need the gas price to rise by 30.4 % between the two transactions). No input gives anyone more than the shipped code gives',
};

function generate(src = SRC) {
  const lines = src.split('\n'); const out = []; let off = 0; let region = 'orders'; const errs = [...src.matchAll(/^const (ERR_\w+) = /gm)].map((m) => m[1]);
  const put = (op, ln, col, variant, from, to, len) => { const at = off + col; if (src.slice(at, at + len) !== from) throw new Error(`generator fault at ${ln}:${col}`); out.push({ id: `${op}@${ln}:${col + 1}${variant ? '/' + variant : ''}`, op, region, line: ln, text: src.slice(0, at) + to + src.slice(at + len), what: `${from.trim().slice(0, 50)} -> ${to.trim().slice(0, 50) || '(removed)'}` }); };
  for (let i = 0; i < lines.length; i++) { const full = lines[i]; const ln = i + 1;
    if (/^\/\/ ---- SHA-256 over several pieces/.test(full)) region = 'verifier'; if (/^\/\/ ---- orders/.test(full)) region = 'orders';
    const cut = full.indexOf('//'); const code = cut < 0 ? full : full.slice(0, cut); const isAsm = /^\s*asm\b/.test(code) || /^\s*(import|tolk)\b/.test(code);
    if (code.trim() && !isAsm) { let m;
      const REL = /(?<![<>=!&|+\-*/])(==|!=|<=|>=|<|>)(?![<>=])/g; const swap = { '==': '!=', '!=': '==', '<': '<=', '<=': '<', '>': '>=', '>=': '>' };
      while ((m = REL.exec(code))) { if (!/\s/.test(code[m.index - 1] || '') || !/\s/.test(code[m.index + m[1].length] || '')) continue; /* a comparison stands between spaces: not a type's bracket, not an arrow */ put('REL', ln, m.index, '', m[1], swap[m[1]], m[1].length); }
      const LIT = /(?<![\w.])(0x[0-9a-fA-F]+|\d+)(?![\w.])/g;
      while ((m = LIT.exec(code))) { const v = BigInt(m[1]); const fmt = (x) => m[1].startsWith('0x') ? '0x' + x.toString(16) : x.toString(); put('LIT', ln, m.index, 'plus', m[1], fmt(v + 1n), m[1].length); if (v > 0n) put('LIT', ln, m.index, 'minus', m[1], fmt(v - 1n), m[1].length); }
      const DEL = /assert \(.*?\) throw \w+;/g; while ((m = DEL.exec(code))) put('DEL', ln, m.index, '', m[0], '', m[0].length);
      const ERR = /throw (ERR_\w+)/g; while ((m = ERR.exec(code))) { const k = errs.indexOf(m[1]); if (k >= 0) put('ERR', ln, m.index + 6, '', m[1], errs[(k + 1) % errs.length], m[1].length); }
      const BIT = /(?<![&|])([&|])(?![&|=])/g; while ((m = BIT.exec(code))) put('BIT', ln, m.index, '', m[1], m[1] === '&' ? '|' : '&', 1);
      const NEG = /\b(if|while|assert) \(/g; while ((m = NEG.exec(code))) { let d = 0, j = m.index + m[0].length - 1; for (; j < code.length; j++) { if (code[j] === '(') d++; else if (code[j] === ')' && --d === 0) break; } if (j < code.length) { const a = m.index + m[0].length, c = code.slice(a, j); put('NEG', ln, a, '', c, '!(' + c + ')', c.length); } }
      const STM = /(\b(?:st|rest)\.\w+ (?:\+|-)?= [^;]*;|\b(?:st|rest)\.save\(\);|\bcommitContractDataAndActions\(\);|\bacceptExternalMessage\(\);|\bcontract\.setCodePostponed\([^;]*\);|\bsetTvmRegisterC5\([^;]*\);|\b\w+\.send\([^;]*\);|\breturn;)/g; while ((m = STM.exec(code))) put('STM', ln, m.index, '', m[0], '', m[0].length);
      const ADD = / ([+-]) (?!=)/g; while ((m = ADD.exec(code))) put('ADD', ln, m.index + 1, '', m[1], m[1] === '+' ? '-' : '+', 1); }
    off += full.length + 1; }
  return out; }
const listHash = (ms) => crypto.createHash('sha256').update(ms.map((m) => m.id + '\t' + crypto.createHash('sha256').update(m.text).digest('hex')).join('\n')).digest('hex');
module.exports = { generate, listHash, SURVIVORS };

if (require.main === module) (async () => { const mode = process.argv[2]; const all = generate(); const cache = path.join(__dirname, 'mechmut.prepass.json');
  const byRegion = (ms) => { const t = {}; for (const m of ms) { t[m.region] = t[m.region] || {}; t[m.region][m.op] = (t[m.region][m.op] || 0) + 1; } return Object.entries(t).map(([r, o]) => `${r}: ${Object.values(o).reduce((a, b) => a + b, 0)} (${Object.entries(o).map(([k, v]) => k + ' ' + v).join(', ')})`).join('\n'); };
  if (mode === '--list') { if (process.argv[3] === 'ids') for (const m of all) console.log(`${m.id}\t${m.region}\t${m.what}`); console.log(byRegion(all)); console.log(`${all.length} mutants; sha256 of the list ${listHash(all)}`); return; }
  const { compile } = require('../../src/compile'); const shipped = await compile(SRC);
  if (mode === '--prepass') { const seen = new Map(); const res = {}; const tally = {}; let n = 0;
    for (const m of all) { let o; try { const c = await compile(m.text); const h = c.hash().toString('hex'); if (c.hash().equals(shipped.hash())) o = 'NO CHANGE'; else if (seen.has(h)) o = 'DUPLICATE of ' + seen.get(h); else { seen.set(h, m.id); o = 'RUN'; } } catch (e) { o = 'DOES NOT COMPILE'; } res[m.id] = o; const k = m.region + ' ' + o.split(' of ')[0]; tally[k] = (tally[k] || 0) + 1; if (++n % 200 === 0) console.error(n + ' compiled'); }
    fs.writeFileSync(cache, JSON.stringify({ list: listHash(all), shipped: shipped.hash().toString('hex'), res }, null, 0)); console.log(Object.entries(tally).sort().map(([k, v]) => `${v}  ${k}`).join('\n')); console.log(`${all.length} mutants; sha256 of the list ${listHash(all)}`); return; }
  if (mode === '--run') { if (!fs.existsSync(cache)) { console.log('run --prepass first'); process.exit(2); } const pre = JSON.parse(fs.readFileSync(cache, 'utf8')); if (pre.list !== listHash(all) || pre.shipped !== shipped.hash().toString('hex')) { console.log('the prepass is of another list or another contract: run --prepass again'); process.exit(2); }
    const regions = (process.env.REGION || 'orders').split(','); const only = process.env.ONLY ? process.env.ONLY.split(',') : null; const [k, n] = (process.env.SHARD || '0/1').split('/').map(Number);
    const sel = all.filter((m) => pre.res[m.id] === 'RUN' && regions.includes(m.region)).filter((m) => !only || only.includes(m.id)).filter((_, i) => i % n === k); if (!sel.length) { console.log('no mutant selected'); process.exit(2); }
    const suite = require('../suite').run; const boundary = require('../boundary').run; const STOP = '(the suite stopped'; const t0 = Date.now(); const LIMIT = Number(process.env.LIMIT || 1500) * 1000;
    if (!process.env.NOBASE) { const b1 = await suite(shipped, { heavy: false }); const b2 = await boundary(shipped); if (b1.failed.length || b2.failed.length || b2.errors.length) { console.log('the shipped contract does not pass: ' + [...b1.failed, ...b2.failed, ...b2.errors].slice(0, 3).join(' || ')); process.exit(2); } console.log(`shipped contract: suite ${b1.pass} pass, boundary ${b2.pass} pass  (${((Date.now() - t0) / 1000).toFixed(0)} s)`); }
    const tally = {}; const within = (p) => { let timer; return Promise.race([p.finally(() => clearTimeout(timer)), new Promise((res) => { timer = setTimeout(() => res('TIMEOUT'), LIMIT); })]); };
    for (const m of sel) { const t1 = Date.now(); let o, why = ''; const code = await compile(m.text);
      try { let r = await within(suite(code, { heavy: false })); if (r === 'TIMEOUT') { o = 'TIMEOUT'; why = 'suite'; } else { const named = r.failed.filter((f) => !f.startsWith(STOP)); if (named.length) { o = 'KILLED'; why = 'suite: ' + named[0].slice(0, 110); }
          else { const stopped = r.failed.length ? 'the suite stopped: ' + r.failed[0].slice(0, 80) : ''; r = await within(boundary(code, { stopOnFail: true })); if (r === 'TIMEOUT') { o = 'TIMEOUT'; why = 'boundary'; } else if (r.failed.length) { o = 'KILLED'; why = 'boundary: ' + r.failed[0].slice(0, 110); } else if (r.errors.length || stopped) { o = 'ERROR'; why = stopped || 'boundary groups stopped: ' + r.errors.join(', ').slice(0, 120); } else { o = 'SURVIVED'; why = `${r.pass} boundary checks pass`; } } } }
      catch (e) { o = 'ERROR'; why = String(e.message).split('\n')[0].slice(0, 160); }
      if (o === 'SURVIVED' && SURVIVORS[m.id]) { o = 'SURVIVED (listed)'; why = SURVIVORS[m.id]; }
      tally[o] = (tally[o] || 0) + 1; console.log(`${o}  ${m.id}  ${m.what}${why ? '  <- ' + why : ''}  (${((Date.now() - t1) / 1000).toFixed(0)} s)`); if (o === 'TIMEOUT') { console.log('a run that timed out cannot be cancelled: stopping this shard'); break; } }
    console.log(`\n${Object.entries(tally).map(([a, b]) => `${b} ${a}`).join(', ')} of ${sel.length}  (${((Date.now() - t0) / 1000).toFixed(0)} s)`); process.exit(Object.keys(tally).every((x) => x === 'KILLED' || x === 'SURVIVED (listed)') ? 0 : 1); }
  console.log('usage: node test/mutants/mechmut.js --list [ids] | --prepass | --run'); process.exit(2);
})().catch((e) => { console.log('ERROR', String(e.stack || e).split('\n').slice(0, 6).join('\n')); process.exit(1); });
