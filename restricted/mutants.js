// Mutation tests for the Tolk source. Each mutant removes or breaks one protection; the suite (./suite.js)
// must fail on every one of them, and for the right reason: a mutant under which an honest signature no longer deploys
// the wallet says nothing about the protection it targets, so it is reported as BROKEN and not counted. Where a mutant
// changes what is signed, the signer is changed to match.
// Not here, because no behavioural test can tell it apart from the real code (a check does assert the invariant):
//  - 'confirmation allowed when nothing is pending but the expiry is checked': the expiry is zero whenever nothing is pending.
const fs = require('fs'); const { compile } = require('../src/compile'); const { run } = require('./suite');
const DEPLOY = 'the first external message deploys the wallet';
const SIG = 'return beginCell().storeInt(globalId(), 32).storeAddress(contract.getAddress()).storeRef(order).endCell().hash();';
const VCALL = 'slhVerify(signer >> 128, signer & ((1 << 128) - 1), signedMessage(order), sigCell.beginParse())';
const VERIFY = 'assert (' + VCALL + ') throw ERR_SIGNATURE;';
const MODE = 'assert ((mode == 3) | ((mode == 130) & (os.remainingRefsCount() == 0))) throw ERR_SEND;';
const CONFA = 'assert ((rest.pendingKey != 0) & (blockchain.now() <= rest.pendingUntil)) throw ERR_NO_PENDING;';
const CONFS = '        signer = rest.pendingKey;\n    }\n';
const VALID = 'assert ((validUntil >= blockchain.now()) & (validUntil <= blockchain.now() + MAX_VALIDITY)) throw ERR_VALIDITY;';
const SEQ = 'assert (os.loadUint(32) == rest.seqno) throw ERR_SEQNO;';
const NEED = 'assert (contract.getOriginalBalance() >= os.loadCoins() + floorFee()) throw ERR_NEED;';
const FLOOR = 'assert (contract.getOriginalBalance() >= 3 * floorFee()) throw ERR_FLOOR;';
const TICKET = 'assert (sha1(beginCell().storeUint(ticket, 256)) == st.ticketHead) throw ERR_TICKET;';
const PV = 'slhVerify(rest.pendingKey >> 128, rest.pendingKey & ((1 << 128) - 1), signedMessage(order), sigCell.beginParse())';
const M = [
  ['signed message does not include the address', SIG, SIG.replace('.storeAddress(contract.getAddress())', ''), { variant: { noAddress: true } }],
  ['signed message does not include the network', SIG, SIG.replace('.storeInt(globalId(), 32)', ''), { variant: { noNet: true } }],
  ['network id is a constant, not read from the chain', SIG, SIG.replace('globalId()', '-239')],
  ['sequence number not checked', SEQ, 'os.loadUint(32);'],
  ...[[1, 'a new key'], [2, 'a confirmation'], [5, 'a new ticket chain'], [6, 'new code']].map(([k, n]) => ['sequence number not checked for ' + n, SEQ, `assert ((os.loadUint(32) == rest.seqno) | (kind == ${k})) throw ERR_SEQNO;`]),
  ['sequence number never advances', '    rest.seqno += 1;\n', ''],
  ['expired orders accepted', VALID, 'assert (validUntil <= blockchain.now() + MAX_VALIDITY) throw ERR_VALIDITY;'],
  ['no cap on validity', VALID, 'assert (validUntil >= blockchain.now()) throw ERR_VALIDITY;'],
  ['an order expiring this second refused', VALID, VALID.replace('validUntil >= blockchain.now()', 'validUntil > blockchain.now()')],
  ['validity checked for transfers only', VALID, 'assert ((kind != 0) | ((validUntil >= blockchain.now()) & (validUntil <= blockchain.now() + MAX_VALIDITY))) throw ERR_VALIDITY;'],
  ['signature not verified', VERIFY, 'val unusedResult = ' + VCALL + ';'],
  ['a new key proposed without a signature', VERIFY, 'if (kind != 1) { ' + VERIFY + ' }'],
  ['a new ticket chain installed without a signature', VERIFY, 'if (kind != 5) { ' + VERIFY + ' }'],
  ['new code installed without a signature', VERIFY, 'if (kind != 6) { ' + VERIFY + ' }'],
  ['order used up before its effect (early commit)', VERIFY, VERIFY + '\n    rest.seqno += 1; st.rest = rest.toCell(); st.save(); commitContractDataAndActions(); rest.seqno -= 1;'],
  ['confirmation verified with the current key', CONFS, '    }\n'],
  ['a proposed key never expires', CONFA, 'assert (rest.pendingKey != 0) throw ERR_NO_PENDING;'],
  ['a proposed key can sign a new ticket chain', CONFS, CONFS + '    if ((kind == 5) & (rest.pendingKey != 0)) { signer = rest.pendingKey; }\n'],
  ['a proposed key can sign anything', CONFS, CONFS + '    if (rest.pendingKey != 0) { if (' + PV + ') { signer = rest.pendingKey; } }\n'],
  ['key replaced at the proposal', '        rest.pendingKey = newKey;\n', '        rest.key = newKey;\n'],
  ['a new proposal does not replace an existing one', '        rest.pendingKey = newKey;\n', '        if ((rest.pendingKey == 0) | (newKey == 0)) { rest.pendingKey = newKey; }\n'],
  ['a withdrawal leaves the expiry in place', 'rest.pendingUntil = newKey != 0 ? blockchain.now() + PENDING_LIFE : 0;', 'rest.pendingUntil = blockchain.now() + PENDING_LIFE;'],
  ['proposing the current key allowed', '        assert (newKey != rest.key) throw ERR_KEY_SAME;\n', ''],
  ['a confirmation leaves the expiry in place', '        rest.pendingKey = 0;\n        rest.pendingUntil = 0;\n    } else if (kind == 5)', '        rest.pendingKey = 0;\n    } else if (kind == 5)'],
  ['any mode with +2 and without +32 allowed (the rule of draft 3)', MODE, 'assert (((mode & 2) != 0) & ((mode & 32) == 0)) throw ERR_SEND;'],
  ...[1, 2, 0, 128, 34].map((n) => [`mode ${n} allowed`, MODE, MODE.replace('(mode == 3)', `(mode == ${n}) | (mode == 3)`)]),
  ['a mode needs only +1 and +2', MODE, 'assert (((mode & 3) == 3) | ((mode == 130) & (os.remainingRefsCount() == 0))) throw ERR_SEND;'],
  ['send mode checked on the last message only', MODE, 'assert ((os.remainingRefsCount() > 0) | (mode == 3) | (mode == 130)) throw ERR_SEND;'],
  ['mode 130 allowed on any entry', MODE, 'assert ((mode == 3) | (mode == 130)) throw ERR_SEND;'],
  ['a special cell allowed as the body', '                assert (!special) throw ERR_SEND;\n', ''],
  ['bounce flag ignored', 'storeUint(bounce != 0 ? 0x18 : 0x10, 6)', 'storeUint(0x10, 6)'],
  ['destination workchain written as 0', '.storeInt(wc, 8).storeUint(dest, 256)', '.storeInt(0, 8).storeUint(dest, 256)'],
  ['body never attached', 'm = m.storeUint(1, 1).storeRef(body);', 'm = m.storeUint(0, 1);'],
  ['destination form not checked', 'assert (a.loadUint(3) == 4) throw ERR_SEND;', 'a.loadUint(3);'],
  ['destination workchain not checked', '            assert ((wc == 0) | (wc == -1)) throw ERR_SEND;\n', ''],
  ['workchain 1 allowed', '(wc == 0) | (wc == -1)', '(wc == 0) | (wc == -1) | (wc == 1)'],
  ['the declared need is not checked', NEED, 'os.loadCoins();'],
  ['the declared need is checked without room for gas', NEED, NEED.replace(' + floorFee()', '')],
  ['the declared need is checked on the external entry only', NEED, 'val need = os.loadCoins(); assert (!byExternal | (contract.getOriginalBalance() >= need + floorFee())) throw ERR_NEED;'],
  ['new code allowed by external message', '        assert (!byExternal) throw ERR_CODE_BY_EXTERNAL;\n', ''],
  ['ticket not checked', TICKET, ''],
  ['ticket not committed before acceptance', '    commitContractDataAndActions();          // the ticket stays spent whatever happens next\n', ''],
  ['no balance floor on the external entry', FLOOR, ''],
  ['balance floor at 0.8 of one verification', FLOOR, FLOOR.replace('3 * floorFee()', 'floorFee() * 4 / 5')],
  ['balance floor at 2.5 verifications', FLOOR, FLOOR.replace('3 * floorFee()', '5 * floorFee() / 2')],
  ['the balance floor always uses the basechain price', FLOOR, FLOOR.replace('3 * floorFee()', '3 * calculateGasFee(0, GAS_VERIFY)')],
  ['bounced messages processed', '// bounced messages are filtered out by the compiler (the default policy)\nfun onInternalMessage', '@on_bounced_policy("manual")\nfun onInternalMessage'],
  ['any internal message with 32 bits is run as an order', 'if (body.loadUint(32) != OP_CARRIED) { return; }', 'body.loadUint(32);'],
  ['a deposit with no body throws', 'if (body.remainingBitsCount() < 32) { return; }             // a plain deposit', ''],
  ['new ticket chain keeps the old count', '        st.ticketsUsed = 0;\n', ''],
  ['new ticket chain keeps the old tag', 'st.ticketTag = os.loadUint(64);', 'os.loadUint(64);'],
  ['hypertree: final root not compared', 'return node == pkRoot;', 'return true;'],
  ['hypertree: root compared on its upper half only', 'return node == pkRoot;', 'return (node >> 64) == (pkRoot >> 64);'],
  ['hypertree: root compared on its lower half only', 'return node == pkRoot;', 'return (node & ((1 << 64) - 1)) == (pkRoot & ((1 << 64) - 1));'],
  ['sequence number not checked on the external entry', SEQ, 'assert ((os.loadUint(32) == rest.seqno) | byExternal) throw ERR_SEQNO;'],
  ['a new ticket chain by external message not verified', VERIFY, 'if (!(byExternal & (kind == 5))) { ' + VERIFY + ' }'],
  ['a new key by external message not verified', VERIFY, 'if (!(byExternal & (kind == 1))) { ' + VERIFY + ' }'],
  ['balance floor checked on the first ticket only', FLOOR, 'if (st.ticketsUsed == 0) { ' + FLOOR + ' }'],
  ['the declared need uses the basechain gas price', NEED, NEED.replace('floorFee()', 'calculateGasFee(0, GAS_VERIFY)')],
  ['validity not checked for other kinds by external message', VALID, 'if (!byExternal | (kind == 0)) { ' + VALID + ' }'],
  ['validity not checked for transfers by internal message', VALID, 'if (byExternal | (kind != 0)) { ' + VALID + ' }'],
  ['kind 7 installs code', '    } else {\n        throw ERR_KIND;', '    } else if (kind == 7) {\n        contract.setCodePostponed(os.loadRef());\n    } else {\n        throw ERR_KIND;'],
  ['the expiry read as a signed number', 'val validUntil = os.loadUint(32);', 'val validUntil = os.loadInt(32);'],
  ['two storage fields swapped', '    seqno: uint32\n    pendingKey: uint256\n    pendingUntil: uint32', '    pendingUntil: uint32\n    pendingKey: uint256\n    seqno: uint32'],
  ['the ticket tag stored as a signed number', 'ticketTag: uint64', 'ticketTag: int64'],
  ['get_public_key returns 1', 'get fun get_public_key(): int { return 0; }', 'get fun get_public_key(): int { return 1; }'],
  // --- mutants that also apply to the current wallet (through test/mutants/mutants.js)
  ['A18 W04: the ticket after the next one is accepted too (two steps along the chain)', TICKET, 'val th = sha1(beginCell().storeUint(ticket, 256)); assert ((th == st.ticketHead) | (sha1(beginCell().storeUint(th, 256)) == st.ticketHead)) throw ERR_TICKET;'],
  ['A18 W23: an order that replaces the code leaves the sequence number as it was', '        contract.setCodePostponed(os.loadRef());', '        contract.setCodePostponed(os.loadRef());\n        rest.seqno -= 1;'],
  ['PROBE: 12,000 gas burnt before acceptance (the sandbox must refuse the message)', '    st.ticketsUsed += 1;\n    st.save();', '    st.ticketsUsed += 1;\n    var z = ticket; repeat (300) { z = sha1(beginCell().storeUint(z, 256)); }\n    assert (z != 1) throw 999;\n    st.save();', { probe: true }],
  // --- A18, claims area ---
  ["A18 C03: the balance floor is compared with > (a balance of exactly three verifications is refused)", "assert (contract.getOriginalBalance() >= 3 * floorFee()) throw ERR_FLOOR;", "assert (contract.getOriginalBalance() > 3 * floorFee()) throw ERR_FLOOR;"],
  ["A18 C05: the kind of an order is read modulo 16 (kind 16 is a transfer, 17 a key proposal)", "    val kind = os.loadUint(8);\n", "    val kind = os.loadUint(8) & 15;\n"],
  ["A18 C07: 40 more hashes before the message is accepted", "    st.ticketHead = ticket;\n    st.ticketsUsed += 1;\n", "    var zz = ticket; repeat (40) { zz = sha1(beginCell().storeUint(zz, 256)); }\n    assert (zz != 1) throw 999;\n    st.ticketHead = ticket;\n    st.ticketsUsed += 1;\n"],
  ["A18 C08: the balance floor is 2.9 verifications, not 3", "assert (contract.getOriginalBalance() >= 3 * floorFee()) throw ERR_FLOOR;", "assert (contract.getOriginalBalance() >= 29 * floorFee() / 10) throw ERR_FLOOR;"],
  ["A18 C09: a confirmation may be valid for longer than ten minutes", "(validUntil <= blockchain.now() + MAX_VALIDITY)) throw ERR_VALIDITY;", "((kind == 2) | (validUntil <= blockchain.now() + MAX_VALIDITY))) throw ERR_VALIDITY;"],
  ["A18 C10: the expiry of a confirmation is not checked on the external entry", "    assert ((validUntil >= blockchain.now()) & (validUntil <= blockchain.now() + MAX_VALIDITY)) throw ERR_VALIDITY;\n", "    assert ((byExternal & (kind == 2)) | ((validUntil >= blockchain.now()) & (validUntil <= blockchain.now() + MAX_VALIDITY))) throw ERR_VALIDITY;\n"],
  ["A18 C11: the sequence number of a confirmation is not checked on the external entry", "    assert (os.loadUint(32) == rest.seqno) throw ERR_SEQNO;\n", "    assert ((os.loadUint(32) == rest.seqno) | (byExternal & (kind == 2))) throw ERR_SEQNO;\n"],
  ["A18 C13: withdrawing a proposed key takes no signature", "    assert (slhVerify(signer >> 128, signer & ((1 << 128) - 1), signedMessage(order), sigCell.beginParse())) throw ERR_SIGNATURE;\n", "    var sigOk = slhVerify(signer >> 128, signer & ((1 << 128) - 1), signedMessage(order), sigCell.beginParse());\n    if (kind == 1) { if (os.remainingBitsCount() == 256) { if (os.preloadUint(256) == 0) { sigOk = true; } } }\n    assert (sigOk) throw ERR_SIGNATURE;\n"],
];
// ---- the driver, shared by this runner and test/mutants/mutants.js -----------------------------------------------------------------
// OUTCOMES, one per mutant. Only the first two let a run end with status 0.
//   CAUGHT            at least one NAMED check failed (and honest deployment still worked)
//   PROBE OK          (the probe only) it compiled, and the suite's first check failed: its deploying message was not accepted
//   MISSED            every check passed
//   STOPPED           the suite stopped on an error and no named check had failed: a difference, but no check named it
//   DOES NOT COMPILE  the mutated source did not compile: nothing was tested (also for a DESIGN mutant and for the probe)
//   PATTERN           the text to replace is not in the source exactly once
//   BROKEN            the first check failed (honest deployment): the mutant says nothing about the protection it targets
//   PROBE FAILED      the probe compiled and its deploying message was accepted (the emulator did not enforce the gas credit)
// WHAT A MUTANT IS RUN AGAINST: the suite with `heavy: false`. That switch only shortens three loops
// (2 transfers for 12; 2 altered positions of a signature for 8; 14 deliveries with too little gas for 40); it leaves no
// check out. Before the mutants, the unmutated source is run both ways and the two lists of checks are compared: the
// summary line says how many checks the mutants were run against and names any check the plain suite has and they had not.
// Five further checks cost, together, about 6.5 s a mutant in the v2 suite and 5 s in this one, measured
// (two refused lists, 0.4 s each; a key and a signature made by the plain-JS signer, 4.1 s; the two multisig checks, 1.5 s).
const STOP = '(the suite stopped';
async function judge(src, [name, find, repl, opt = {}], { compile, run, extra = {} }) {
  if (src.split(find).length !== 2) return ['PATTERN', `found ${src.split(find).length - 1} times`];
  let code, code2; const mutated = src.replace(find, repl);
  try { code = await compile(mutated); code2 = await compile(mutated + '\nget fun version(): int { return 2; }\n'); } catch (e) { return ['DOES NOT COMPILE', String(e.message).replace(/\s+/g, ' ').slice(0, 100)]; }
  let res; try { res = await run(code, { heavy: false, variant: opt.variant, code2, ...extra }); } catch (e) { return ['STOPPED', 'the suite threw: ' + String(e.message).slice(0, 80)]; }
  const named = res.failed.filter((f) => !f.startsWith(STOP)), stops = res.failed.filter((f) => f.startsWith(STOP)); const deploy = named.some((f) => f.startsWith(DEPLOY));
  const then = stops.length ? '  (and the suite then stopped: ' + stops[0].slice(STOP.length + 2, 80) + ')' : '';
  if (opt.probe) return deploy ? ['PROBE OK', ''] : ['PROBE FAILED', named.length ? 'the first check passed; failing: ' + named[0].slice(0, 70) : 'no check failed'];
  if (opt.design) return named.length ? ['CAUGHT', `${named.length} checks fail, the first: ${named[0].slice(0, 70)}${then}`] : stops.length ? ['STOPPED', stops[0].slice(0, 100)] : ['MISSED', ''];
  if (deploy) return ['BROKEN', 'honest deployment failed' + then];
  if (named.length) return ['CAUGHT', named.map((f) => f.slice(0, 70)).join(' || ') + then];
  return stops.length ? ['STOPPED', stops[0].slice(0, 100)] : ['MISSED', ''];
}
async function drive(src, M, { compile, run, title = '' }) { const filter = process.argv[2]; const [k, n] = (process.env.SHARD || '0/1').split('/').map(Number);   // SHARD=k/n: every n-th mutant, to run a full pass as n processes
  const sel = M.filter((m) => !filter || m[0].includes(filter)).filter((_, i) => i % n === k);
  if (!sel.length) { console.log(`no mutant matches ${JSON.stringify(filter)} (shard ${k}/${n}) of ${M.length}: nothing was run`); process.exit(2); }
  // the unmutated source first, as the mutants will be run and as the plain suite runs
  const code = await compile(src), code2 = await compile(src + '\nget fun version(): int { return 2; }\n'); const names = (heavy) => { const got = []; return run(code, { heavy, code2, log: (l) => { if (/^(PASS|FAIL)  /.test(l)) got.push(l.slice(6).split('  | ')[0].replace(/^\d+ more transfers/, 'N more transfers')); } }).then((r) => ({ r, got })); };
  const light = await names(false), full = process.env.BASELINE === 'light' ? light : await names(true);
  if (light.r.failed.length || full.r.failed.length) { console.log('the unmutated source fails its own checks: ' + [...light.r.failed, ...full.r.failed].slice(0, 3).join(' || ')); process.exit(2); }
  const left = full.got.filter((x) => !light.got.includes(x)); const against = `each mutant was run against ${light.got.length} checks; the plain suite has ${full.got.length}${process.env.BASELINE === 'light' ? ' (not counted in this run: BASELINE=light)' : ''}; left out under mutation: ${left.length ? left.map((x) => x.slice(0, 60)).join(' | ') : 'none'}`;
  const tally = {}; const lists = {};
  for (const m of sel) { const [what, why] = await judge(src, m, { compile, run }); tally[what] = (tally[what] || 0) + 1; (lists[what] ||= []).push(m[0]); console.log(`${what}  ${m[0]}${why ? '  <- ' + why : ''}`); }
  const order = ['CAUGHT', 'PROBE OK', 'MISSED', 'STOPPED', 'DOES NOT COMPILE', 'PATTERN', 'BROKEN', 'PROBE FAILED']; const t = (x) => tally[x] || 0;
  console.log(`\n${title}${t('CAUGHT')} caught by a named check, ${t('PROBE OK')} probe(s) ok, ${t('MISSED')} missed, ${t('STOPPED')} stopped the suite, ${t('DOES NOT COMPILE')} do not compile, ${t('PATTERN')} pattern not found once, ${t('BROKEN')} broken, ${t('PROBE FAILED')} probe(s) failed, of ${sel.length}; ${against}`);
  for (const x of order.slice(2)) if (t(x)) console.log(x.toLowerCase() + ': ' + lists[x].join('; '));
  process.exit(order.slice(2).some((x) => t(x)) ? 1 : 0); }
module.exports = { M, SIG, VERIFY, VALID, SEQ, FLOOR, CONFS, CONFA, DEPLOY, judge, drive };
if (require.main === module) (async () => { const src = fs.readFileSync(__dirname + '/wallet.tolk', 'utf8');
  if (process.argv[2] === '--check') { let bad = 0; for (const [name, find] of M) if (src.split(find).length !== 2) { bad++; console.log(`pattern found ${src.split(find).length - 1} times: ${name}`); } for (const [name, find, repl] of M) { try { await compile(src.replace(find, repl)); } catch (e) { bad++; console.log(`does not compile: ${name}: ${String(e.message).slice(0, 160)}`); } } console.log(`${M.length} mutants, ${bad} problems`); process.exit(bad ? 1 : 0); }
  await drive(src, M, { compile, run }); })();
