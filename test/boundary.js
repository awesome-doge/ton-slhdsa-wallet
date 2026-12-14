// Boundary checks for wallet v2 (A1 and A3).
//
// This file talks to the CONTRACT, never to the signer library's checked path: every order, action list and message is
// built here as raw cells and signed with a plain key. From the library it takes only three building blocks that check
// nothing about an order: `nativeKey` (an OpenSSL SLH-DSA key), `pack` (signature bytes -> cells) and `Tickets` (the hash
// chain). The contract is judged by any order that carries a valid signature, whoever built it.
//
// Every expected value is derived from the text of SPEC.md (sections 2 and 3 hold what the two wallets share), not from
// wallet.tolk. Every refusal names its exact exit code (compute phase) or action-phase result code and the transaction
// it happens in. Labels start with the SPEC section or claim they hold: "S2" is section 2 of SPEC.md, "C9" its claim C9,
// "S7" what the testnet runs showed (docs/TESTNET.md), not section 7; "v1 S3" marks what this wallet shares with the restricted one: validation,
// the two entries and the table of kinds. What the NODE does with a list the wallet let through
// (result codes 34 to 37, what +2 skips) is held as SPEC.md section 2 records it for the emulator at global version 14.
//
//   node test/boundary.js            compiles wallet.tolk, prints one PASS/FAIL line per check, exits non-zero on a failure
//   run(code, opts)                -> { pass, failed: [labels], errors: [groups that threw], ... } for a mutant runner
//     opts.log          line printer
//     opts.stopOnFail   stop at the first failing check whose label is not in opts.ignore (a Set); for mutant runs
//     opts.chain        options for Blockchain.create
//     opts.code2        other code for the kind-6 check (default: the shipped source with one more get-method)
// PQ_TEST_SEED / PQ_TEST_NOW make the draws and the clock repeatable (testrand.js); keys and signatures are OpenSSL's.
const fs = require('fs');
const { Cell, Address, beginCell, contractAddress, toNano, Dictionary } = require('@ton/core');
const { Blockchain, internal } = require('@ton/sandbox');
const { testRandom } = require('./testrand');
const { nativeKey, pack, Tickets } = require('../src/account');

const NET = -239;                    // the emulator's global id (mainnet's)
const OP_CARRIED = 0x70717734, OP_RUN = 0x70717735, SEND_MSG = 0x0ec3c86d;
const SIG_BYTES = 7856;
// Exit codes SPEC names. SPEC.md section 3, the table of exit codes: 130, 131, 132, and 9 when a message cell
// cannot be read; 119 is the restricted wallet's alone. Shared with the restricted wallet: 118, 120, 121, 122, 123, 124, 125, 126, 127, 129, and 9 for a truncated signature.
const SPEC_COMPUTE = { 9: 'a cell that cannot be read', 118: 'the proposed key is the current key', 120: 'wrong ticket', 121: 'wrong sequence number', 122: 'expired or valid too long', 123: 'bad signature', 124: 'unknown kind', 125: 'below the balance floor', 126: 'below the declared need', 127: 'nothing to confirm', 129: 'new code by external message', 130: 'not a list of at most 255 send-message actions', 131: 'a mode with +32', 132: 'a message to the wallet itself' };
// Action-phase result codes section 2 records for the second transaction (emulator, global version 14).
const SPEC_ACTION = { 34: 'a message in a form the node does not send', 35: 'a source that is another account\'s address', 36: 'a destination in a workchain other than 0 and -1', 37: 'want of balance' };

class Stop extends Error {}

async function run(code, { log = () => {}, chain = undefined, stopOnFail = false, ignore = new Set(), code2 = null } = {}) {
  const failed = [], errors = [], labels = new Set(); let pass = 0, ntx = 0, nsig = 0;
  const producedC = new Map(), producedA = new Map(), seenActionFail = new Set(), seenExit = new Set();
  // check(label, condition, detail, { c: [compute exit codes this check produced], a: [action result codes] })
  const check = (label, cond, extra = '', codes = {}) => {
    if (labels.has(label)) throw new Error('duplicate label: ' + label); labels.add(label);
    if (cond) { pass++; for (const c of codes.c ?? []) producedC.set(c, (producedC.get(c) ?? 0) + 1); for (const a of codes.a ?? []) producedA.set(a, (producedA.get(a) ?? 0) + 1); } else failed.push(label);
    log(`${cond ? 'PASS' : 'FAIL'}  ${label}${extra ? '  | ' + extra : ''}`);
    if (!cond && stopOnFail && !ignore.has(label)) throw new Stop(label);
  };
  const R = testRandom('v2 boundary'); log('SEED  ' + R.describe);
  const bc = await Blockchain.create(chain); const T0 = R.now; bc.now = T0;

  // ---- the chain's own figures, read from its configuration (not from the contract, not from the library) ------------
  const cfg = Dictionary.loadDirect(Dictionary.Keys.Int(32), Dictionary.Values.Cell(), bc.config);
  const globalVersion = (() => { const p = cfg.get(8).beginParse(); p.loadUint(8); return p.loadUint(32); })();
  const gasFee = (() => { const p = cfg.get(21).beginParse(); if (p.loadUint(8) !== 0xd1) throw new Error('ConfigParam 21: unexpected form'); const flatLimit = p.loadUintBig(64), flatPrice = p.loadUintBig(64); const tag = p.loadUint(8); if (tag !== 0xde && tag !== 0xdd) throw new Error('ConfigParam 21: unexpected form'); const price = p.loadUintBig(64);
    return (gas) => { const g = BigInt(gas); return g <= flatLimit ? flatPrice : flatPrice + ((g - flatLimit) * price + 65535n) / 65536n; }; })();
  const V = gasFee(500000);          // SPEC section 2: "V is the fee of 500,000 gas at the wallet's own chain's price"
  const F = gasFee(1000000);         // GETGASFEE(1,000,000)
  log(`INFO  emulator global version ${globalVersion}; V = ${V}; GETGASFEE(1,000,000) = ${F}`);

  // ---- raw building blocks -------------------------------------------------------------------------------------------
  const EMPTY = beginCell().endCell();
  const addr = (wc = 0) => new Address(wc, R.bytes(32));
  const carrier = addr();          // a stranger: carries orders, makes deposits
  // an internal message, bit by bit: 0 | ihr_disabled bounce bounced | src | dest | amount | 107 zero bits (no extra
  // currencies, fees 0, lt 0, at 0, no StateInit) | body
  const stdAddr = (a) => (b) => b.storeUint(4, 3).storeInt(a.workChain, 8).storeBuffer(a.hash);
  const noSrc = (b) => b.storeUint(0, 2);
  const rawMsg = ({ flags = 4, src = noSrc, dest, value = toNano('0.01'), body = null, init = null }) => { const b = beginCell().storeUint(0, 1).storeUint(flags, 3); src(b); dest(b); b.storeCoins(value).storeUint(0, 1 + 4 + 4 + 64 + 32);
    if (init) b.storeUint(3, 2).storeRef(init); else b.storeUint(0, 1); if (body) b.storeUint(1, 1).storeRef(body); else b.storeUint(0, 1); return b.endCell(); };
  const imsg = (to, value, extra = {}) => rawMsg({ flags: extra.bounce ? 6 : 4, dest: stdAddr(to), value: toNano(value), body: extra.body, init: extra.init });
  // a log message (ext_out_msg_info): 11 | src addr_none | dest addr_none | lt 0 | at 0 | no StateInit | body in place
  const logMsg = (n = 7) => beginCell().storeUint(3, 2).storeUint(0, 2).storeUint(0, 2).storeUint(0, 64 + 32).storeUint(0, 1).storeUint(0, 1).storeUint(n, 32).endCell();
  const action = (prev, mode, msg, tag = SEND_MSG) => beginCell().storeRef(prev).storeUint(tag, 32).storeUint(mode, 8).storeRef(msg).endCell();
  const alist = (items) => { let l = EMPTY; for (const [mode, msg] of items) l = action(l, mode, msg); return l; };
  const handover = (actions) => beginCell().storeUint(OP_RUN, 32).storeRef(actions).endCell();
  const order = (kind, seqno, validUntil, fill = () => {}) => { const b = beginCell().storeUint(kind, 8).storeUint(seqno, 32).storeUint(validUntil, 32); fill(b); return b.endCell(); };
  const transfer = (seqno, validUntil, need, actions) => order(0, seqno, validUntil, (b) => b.storeCoins(need).storeRef(actions));
  const NEED = V + toNano('0.02');   // a need that is not understated, for the checks that are not about the need
  const until = () => bc.now + 300;
  const signRaw = (w, ord, key = w.key) => { nsig++; return key.sign(beginCell().storeInt(NET, 32).storeAddress(w.address).storeRef(ord).endCell().hash()); };
  const sign = (w, ord, key) => pack(signRaw(w, ord, key));
  const junk = () => pack(R.bytes(SIG_BYTES));
  const extBody = (ticket, ord, sig) => beginCell().storeBuffer(ticket).storeRef(ord).storeRef(sig).endCell();
  const carriedBody = (ord, sig) => beginCell().storeUint(OP_CARRIED, 32).storeRef(ord).storeRef(sig).endCell();

  // ---- wallets: deployed with hand-built data (root: head used tag ^[key seqno pendingKey pendingUntil])
  const mkWallet = async ({ balance = '5', seqno = 0, at = 0, pendingKey = 0n, pendingUntil = 0 } = {}) => {
    const key = nativeKey(), tag = R.bytes(8), tickets = new Tickets(R.bytes(32), tag);
    const rest = beginCell().storeBuffer(key.publicKey).storeUint(seqno, 32).storeUint(pendingKey, 256).storeUint(pendingUntil, 32).endCell();
    const data = beginCell().storeBuffer(tickets.ticket(at)).storeUint(at, 32).storeBuffer(tag).storeRef(rest).endCell();
    const address = contractAddress(0, { code, data });
    // Deployed the ordinary way, by a deposit that carries the StateInit, so that the emulator holds the account as a node
    // would (an account written in by hand carries no storage statistics, and the emulator then cannot serialise a
    // transaction that leaves it with a balance of 0: error -669). The balance is then set to the figure asked for.
    ntx += (await bc.sendMessage(internal({ from: carrier, to: address, value: toNano('1'), bounce: false, stateInit: { code, data }, body: EMPTY }))).transactions.length;
    const a = await bc.getContract(address); if (a.accountState?.type !== 'active' || !a.accountState.state.data.equals(data)) throw new Error('the wallet did not deploy with the data given'); a.balance = toNano(balance);
    return { key, tickets, address };
  };
  const account = (w) => bc.getContract(w.address);
  const bal = async (w) => (await account(w)).balance;
  const setBal = async (w, x) => { (await account(w)).balance = x; };
  // the wallet's state, read from its data cell (not through its get-methods)
  const st = async (w) => { const a = (await account(w)).accountState; if (a?.type !== 'active') return { type: a?.type ?? 'none' }; const d = a.state.data, s = d.beginParse(); const head = s.loadBuffer(32), used = s.loadUint(32); s.loadBuffer(8); const r = s.loadRef().beginParse(); const key = r.loadBuffer(32), seqno = r.loadUint(32), pendingKey = r.loadUintBig(256), pendingUntil = r.loadUint(32);
    return { type: 'active', head, used, seqno, key, pendingKey, pendingUntil, dataHash: d.hash().toString('hex'), codeHash: a.state.code.hash().toString('hex') }; };
  const nextTicket = async (w) => w.tickets.next((await st(w)).head);

  // ---- sending, and reading what happened ----------------------------------------------------------------------------
  const describeTx = (t) => { const cp = t.description.computePhase, ap = t.description.actionPhase; if (ap && ap.resultCode !== 0) seenActionFail.add(ap.resultCode); if (cp?.type === 'vm') seenExit.add(cp.exitCode);
    return { exit: cp?.type === 'vm' ? cp.exitCode : 'no compute (' + (cp?.reason ?? '?') + ')', action: ap ? ap.resultCode : null, skipped: ap ? ap.skippedActions : null, sent: t.outMessagesCount, aborted: t.description.aborted, fromSelf: t.inMessage?.info.type === 'internal' && t.inMessage.info.src.equals(t.inMessage.info.dest),
      before: t.totalFees.coins - (cp?.gasFees ?? 0n) - (ap?.totalActionFees ?? 0n),   // what is taken before the code runs: storage and import
      msgs: t.outMessages.values().map((m) => ({ type: m.info.type, src: m.info.src?.toRawString?.() ?? null, dest: m.info.dest?.toRawString?.() ?? null, bounce: m.info.bounce ?? null, value: m.info.value?.coins ?? null, body: m.body.hash().toString('hex'), init: !!m.init })) }; };
  // t1: the first transaction at the wallet; t2: the one started by the wallet's message to itself, if there is one
  const result = (out, w) => { ntx += out.transactions.length; const mine = out.transactions.filter((x) => x.inMessage?.info.dest?.equals?.(w.address)).map(describeTx); return { accepted: true, t1: mine[0], t2: mine.slice(1).find((x) => x.fromSelf) ?? null, selfTx: mine.filter((x) => x.fromSelf).length, n: mine.length }; };
  const sendExt = async (w, body) => { let out; try { out = await bc.sendMessage({ info: { type: 'external-in', dest: w.address, importFee: 0n }, body }); } catch (e) { if (typeof e.exitCode !== 'number') throw e; seenExit.add(e.exitCode); return { accepted: false, why: e.exitCode }; } return result(out, w); };
  const sendInt = async (w, body, { from = carrier, value = toNano('0.3'), bounce = false, bounced = false } = {}) => result(await bc.sendMessage(internal({ from, to: w.address, value, bounce, bounced, body })), w);
  const sendCarried = (w, ord, sig, o) => sendInt(w, carriedBody(ord, sig), o);
  // the second transaction alone: the very message the first transaction sends (same source, destination, value, flag
  // and body: the check "S2 hand-over" below holds that), put in by hand. The emulator lets a test name any source.
  const forge = (w, actions) => sendInt(w, handover(actions), { from: w.address, value: V });
  const enter = (entry, w, ticket, ord, sig, o) => entry === 'external' ? sendExt(w, extBody(ticket, ord, sig)) : sendCarried(w, ord, sig, o);
  const show = (r) => !r.accepted ? `not accepted (${r.why})` : `tx1 exit ${r.t1.exit}` + (r.t1.action !== null ? ` action ${r.t1.action}` : '') + (r.t2 ? `; tx2 exit ${r.t2.exit} action ${r.t2.action} skipped ${r.t2.skipped} sent ${r.t2.sent}` : '; no tx2');
  const show1 = (t) => `exit ${t.exit} action ${t.action} skipped ${t.skipped} sent ${t.sent}`;
  // a first transaction that refuses the order after accepting the message / on the internal entry: exact code, nothing sent
  const refused1 = (r, codeN) => r.accepted && r.t1.exit === codeN && r.t1.sent === 0 && r.t2 === null && r.n === 1;
  // a first transaction that uses the order up: runs to the end and sends exactly the hand-over
  const handedOver = (r, w, actions) => r.accepted && r.t1.exit === 0 && r.t1.action === 0 && r.t1.sent === 1 && r.t1.msgs[0].dest === w.address.toRawString() && r.t1.msgs[0].src === w.address.toRawString() && r.t1.msgs[0].value === V && r.t1.msgs[0].bounce === false && !r.t1.msgs[0].init && (!actions || r.t1.msgs[0].body === handover(actions).hash().toString('hex')) && r.selfTx === 1;
  const group = async (name, fn) => { try { await fn(); } catch (e) { if (e instanceof Stop) throw e; errors.push(name); log(`ERROR  ${name}: ${String(e.stack || e).split('\n').slice(0, 4).join(' / ').slice(0, 600)}`); bc.now = T0; } };

  const dX = addr(), d1 = addr(), d2 = addr();   // destinations with no contract: nothing but the wallet pays
  const AMT = toNano('0.01'), A1 = toNano('0.02'), A2 = toNano('0.03'), START = toNano('5');
  const one = alist([[3, imsg(dX, '0.01')]]);

  try {
  // ====================================================================================================================
  // S2. The first transaction hands over exactly one message in one fixed form; the rest of this file may then run the
  //     second transaction alone by putting that same message in.
  // ====================================================================================================================
  await group('hand-over', async () => {
    const w = await mkWallet(); const body3 = beginCell().storeUint(0xabcdef, 32).storeRef(beginCell().storeUint(5, 8).endCell()).endCell();
    const actions = alist([[3, imsg(dX, '0.01', { body: body3 })], [3, imsg(d1, '0.02')], [3, imsg(d2, '0.03')]]);
    const s = await st(w); const ord = transfer(0, until(), NEED, actions); const sig = sign(w, ord);
    const snap = bc.snapshot(); const r = await sendExt(w, extBody(await nextTicket(w), ord, sig)); const s2 = await st(w);
    check('S2 hand-over (external entry): tx1 exits 0 and sends ONE message: from the wallet to the wallet, not bounceable, value V (the fee of 500,000 gas from ConfigParam 21), no StateInit, body = [0x70717735 ^actions]; the sequence number and the ticket are used; tx2 comes from the wallet itself and sends the three messages asked for',
      handedOver(r, w, actions) && s2.seqno === s.seqno + 1 && s2.used === s.used + 1 && s2.head.equals(w.tickets.ticket(1)) && !!r.t2 && r.t2.exit === 0 && r.t2.action === 0 && r.t2.skipped === 0 && r.t2.sent === 3 && r.t2.msgs.map((m) => `${m.dest}/${m.value}`).join() === [[dX, AMT], [d1, A1], [d2, A2]].map(([a, v]) => `${a.toRawString()}/${v}`).join() && r.t2.msgs[0].body === body3.hash().toString('hex'), show(r));
    check('S2/C10 the second transaction writes nothing to storage (the data cell after tx2 is the one tx1 saved: seqno + 1, the ticket, nothing else)', s2.dataHash === beginCell().storeBuffer(w.tickets.ticket(1)).storeUint(1, 32).storeBuffer(w.tickets.tag).storeRef(beginCell().storeBuffer(w.key.publicKey).storeUint(1, 32).storeUint(0, 256).storeUint(0, 32).endCell()).endCell().hash().toString('hex'));
    await bc.loadFrom(snap); bc.now = T0; const c = await sendCarried(w, ord, sig); const s3 = await st(w);
    check('S2 hand-over (internal entry): the same signed order carried by a stranger: tx1 exits 0 and sends the same one message; the sequence number is used and no ticket; tx2 sends the three messages', handedOver(c, w, actions) && s3.seqno === 1 && s3.used === 0 && !!c.t2 && c.t2.exit === 0 && c.t2.action === 0 && c.t2.sent === 3, show(c));
    // what stands after the two references of an entry is not read. SPEC section 3
    // said so "by reading only"; these two lines hold it for a third reference of an external message and for a byte after the
    // references of a carried one.
    await bc.loadFrom(snap); bc.now = T0; const x3 = await sendExt(w, beginCell().storeBuffer(await nextTicket(w)).storeRef(ord).storeRef(sig).storeRef(body3).endCell()); const sx = await st(w);
    check('S3 an external message with a THIRD reference after the order and the signature is run as without it: tx1 exits 0, hands the list over, the sequence number and the ticket are used, tx2 sends the three messages', handedOver(x3, w, actions) && sx.seqno === 1 && sx.used === 1 && !!x3.t2 && x3.t2.exit === 0 && x3.t2.sent === 3, show(x3));
    await bc.loadFrom(snap); bc.now = T0; const c8 = await sendInt(w, beginCell().storeUint(OP_CARRIED, 32).storeRef(ord).storeRef(sig).storeUint(0xa5, 8).endCell()); const sc8 = await st(w);
    check('S3 a carried order with a byte after its two references is run as without it: tx1 exits 0, hands the list over, the sequence number is used and no ticket, tx2 sends the three messages', handedOver(c8, w, actions) && sc8.seqno === 1 && sc8.used === 0 && !!c8.t2 && c8.t2.exit === 0 && c8.t2.sent === 3, show(c8));
    await bc.loadFrom(snap); bc.now = T0;
    const f = await forge(w, actions);
    check('S2 the second transaction run alone (the same message put in by hand) does what the real second transaction did: exit 0, three messages, same destinations and amounts', f.t1.exit === 0 && f.t1.action === 0 && f.t1.sent === 3 && f.t1.msgs.map((m) => `${m.dest}/${m.value}/${m.body}`).join() === r.t2.msgs.map((m) => `${m.dest}/${m.value}/${m.body}`).join(), show1(f.t1));
  });

  // ====================================================================================================================
  // S2 (second transaction). Who may hand over; what a list may hold. Run alone, on one wallet whose data must never change.
  // ====================================================================================================================
  const wT = await mkWallet(); const dataT = (await st(wT)).dataHash;
  // a list the wallet refuses: exact compute exit code, no action phase, nothing sent, storage untouched, account alive
  const refuses = async (label, actions, codeN) => { await setBal(wT, START); const r = await forge(wT, actions); const s = await st(wT);
    check(label, r.t1.exit === codeN && r.t1.action === null && r.t1.sent === 0 && r.n === 1 && s.type === 'active' && s.dataHash === dataT, show1(r.t1), { c: [codeN] }); };
  // a list the wallet lets through (compute exit 0); `node` says what the node then does with it
  const passes = async (label, actions, node, codes) => { await setBal(wT, START); const r = await forge(wT, actions); const s = await st(wT);
    check(label, r.t1.exit === 0 && node(r.t1) && s.type === 'active' && s.dataHash === dataT, show1(r.t1), codes); return r; };
  const sentAll = (n) => (t) => t.action === 0 && t.skipped === 0 && t.sent === n;
  const skippedOne = (t) => t.action === 0 && t.skipped === 1 && t.sent === 0;

  await group('who may hand over', async () => {
    const sweep = alist([[128, imsg(dX, '0')]]);   // a list that would send everything
    const dep = async (label, body, o) => { await setBal(wT, START); const r = await sendInt(wT, body, o); const s = await st(wT); const b = await bal(wT);
      check(label, r.t1.exit === 0 && r.t1.sent === 0 && (r.t1.action === null || (r.t1.action === 0 && r.t1.skipped === 0)) && r.n === 1 && s.dataHash === dataT && b > START, show1(r.t1) + `; balance ${b}`); };
    await dep('S2/C9 a hand-over [0x70717735 ^actions] from another address is a deposit: exit 0, nothing sent, the value stays', handover(sweep), { from: carrier, value: V });
    await dep('S2/C9 a hand-over from the same account id on the other workchain is a deposit: exit 0, nothing sent', handover(sweep), { from: new Address(-1, wT.address.hash), value: V });
    await dep('S2/C9 a bounced message from the wallet itself carrying a hand-over is a deposit: exit 0, nothing sent', handover(sweep), { from: wT.address, value: V, bounced: true });
    await dep('S2/C9 a message from the wallet itself with the op one off (0x70717736) is a deposit: exit 0, nothing sent', beginCell().storeUint(OP_RUN + 1, 32).storeRef(sweep).endCell(), { from: wT.address, value: V });
    await dep('S2/C9 a message from the wallet itself with a body of 31 bits is a deposit: exit 0, nothing sent', beginCell().storeUint(OP_RUN >>> 1, 31).storeRef(sweep).endCell(), { from: wT.address, value: V });
    await dep('S2/C9 a message from the wallet itself with an empty body is a deposit: exit 0, nothing sent', EMPTY, { from: wT.address, value: V });
  });

  await group('the list', async () => {
    const self = wT.address, other = dX;
    // ---- to the wallet itself: 132 ----
    await refuses('S2 132 a message to the wallet itself, not bounceable, as the only action: tx2 refuses the list (132)', alist([[3, imsg(self, '0.1')]]), 132);
    await refuses('S2 132 a bounceable message to the wallet itself: (132)', alist([[3, imsg(self, '0.1', { bounce: true })]]), 132);
    await refuses('S2 132 a message to the wallet itself carrying another hand-over: (132)', alist([[3, imsg(self, '0.1', { body: handover(alist([[128, imsg(other, '0')]])) })]]), 132);
    await refuses('S2 132 a message to the wallet itself as the FIRST of three actions: (132), nothing of the list is sent', alist([[3, imsg(self, '0.1')], [3, imsg(d1, '0.02')], [3, imsg(d2, '0.03')]]), 132);
    await refuses('S2 132 a message to the wallet itself as the LAST of three actions: (132), nothing of the list is sent', alist([[3, imsg(d1, '0.02')], [3, imsg(d2, '0.03')], [3, imsg(self, '0.1')]]), 132);
    for (let f = 0; f < 8; f++) await refuses(`S2 132 a message to the wallet itself with the three flag bits (ihr_disabled, bounce, bounced) = ${f}: (132)`, alist([[3, rawMsg({ flags: f, dest: stdAddr(self) })]]), 132);
    // (mutants 11 and 29): the rule has no exception for an amount or for a mode. Every one of the 256 modes, with an
    // amount of zero and with one that is not: 132, or 131 when the mode has +32 (the mode is judged before the message is opened).
    { const bad = []; for (let mode = 0; mode < 256; mode++) for (const amt of ['0', '0.05']) { await setBal(wT, START); const r = await forge(wT, alist([[mode, imsg(self, amt)]])); const want = mode & 32 ? 131 : 132; if (!(r.t1.exit === want && r.t1.action === null && r.t1.sent === 0 && r.n === 1)) bad.push(`${mode}/${amt}:${show1(r.t1)}`); }
      check('D1 S2 132 a message to the wallet itself is refused whatever its amount and its mode: each of the 256 modes, with an amount of 0 and of 0.05: tx2 refuses the list (132; 131 when the mode has +32), nothing is sent', bad.length === 0 && (await st(wT)).dataHash === dataT, bad.slice(0, 4).join(' '), { c: [132, 131] }); }
    { const bad = []; for (const mode of [0, 1, 2, 3, 64, 65, 66, 67, 128, 130]) for (const amt of ['0', '0.05']) { await setBal(wT, START); const before = await bal({ address: other }); const r = await forge(wT, alist([[3, imsg(d1, '0.01')], [mode, imsg(self, amt, { body: handover(alist([[3, imsg(other, '4')]])) })]])); if (!(r.t1.exit === 132 && r.t1.sent === 0 && r.n === 1 && (await bal({ address: other })) === before)) bad.push(`${mode}/${amt}:${show1(r.t1)} n=${r.n}`); }
      check('D1 S2 132/C9 a message to the wallet itself that carries another hand-over, with an amount of 0 or 0.05 and with modes 0 to 3, 64 to 67, 128 and 130: (132), the nested list is not run (the address it names receives nothing) and the payment beside it is not sent', bad.length === 0 && (await st(wT)).dataHash === dataT, bad.slice(0, 4).join(' '), { c: [132] }); }
    // "the destination is not this wallet": the wallet is its workchain AND its account id, nothing less
    { const bad = []; for (let wc = -128; wc <= 127; wc++) { await setBal(wT, START); const r = await forge(wT, alist([[3, rawMsg({ dest: stdAddr(new Address(wc, self.hash)) })]])); const want = wc === 0 ? '132/null/0' : wc === -1 ? '0/0/1' : '0/0/0'; const got = `${r.t1.exit}/${r.t1.action}/${r.t1.sent}`; if (got !== want) bad.push(`${wc}:${got}`); }
      check('S2 132 the wallet\'s own account id in each of the 256 workchains a standard address can name, mode 3: only workchain 0 (the wallet\'s own) is the wallet itself (132); every other passes the walk (exit 0), and the node sends the one to the masterchain', bad.length === 0 && (await st(wT)).dataHash === dataT, bad.slice(0, 8).join(' '), { c: [132] }); }
    { const bad = []; for (const bit of [0, 1, 128, 254, 255]) { const h = Buffer.from(self.hash); h[bit >> 3] ^= 0x80 >> (bit & 7); await setBal(wT, START); const r = await forge(wT, alist([[3, rawMsg({ dest: stdAddr(new Address(0, h)) })]])); if (!(r.t1.exit === 0 && r.t1.action === 0 && r.t1.sent === 1 && r.t1.msgs[0].dest === new Address(0, h).toRawString())) bad.push(`${bit}:${show1(r.t1)}`); }
      check('S2 132 an account id that differs from the wallet\'s in one bit (bits 0, 1, 128, 254, 255 tried) is not the wallet: exit 0, the message is sent there', bad.length === 0, bad.join(' ')); }
    // ---- the walk judges the source and the destination of an internal message and nothing else of it ----
    { const bad = []; for (let f = 0; f < 8; f++) { await setBal(wT, START); const r = await forge(wT, alist([[3, rawMsg({ flags: f, dest: stdAddr(other) })]])); if (!(r.t1.exit === 0 && r.t1.action === 0 && r.t1.sent === 1 && r.t1.msgs[0].bounce === ((f & 2) !== 0) && r.t1.msgs[0].dest === other.toRawString() && r.t1.msgs[0].value === AMT)) bad.push(`${f}:${show1(r.t1)}`); }
      check('S2 the walk does not judge the three flag bits (ihr_disabled, bounce, bounced): all 8 values pass (exit 0) and the message leaves with the bounce flag as written', bad.length === 0, bad.join(' ')); }
    { const bad = []; const fails = new Set(); for (let wc = -128; wc <= 127; wc++) { const to = new Address(wc, other.hash); await setBal(wT, START); const r = await forge(wT, alist([[3, rawMsg({ dest: stdAddr(to) })]])); const ok = r.t1.exit === 0 && r.t1.action === 0 && (wc === 0 || wc === -1 ? r.t1.sent === 1 && r.t1.skipped === 0 && r.t1.msgs[0].dest === to.toRawString() : r.t1.sent === 0 && r.t1.skipped === 1); if (!ok) bad.push(`${wc}:${show1(r.t1)}`); }
      check('S2 a standard destination in any of the 256 workchains passes the walk (exit 0), mode 3: the node sends to workchains 0 and -1 with the workchain as written, and skips every other under +2', bad.length === 0 && (await st(wT)).dataHash === dataT, bad.slice(0, 8).join(' '));
      const bad2 = []; for (let wc = -128; wc <= 127; wc++) { if (wc === 0 || wc === -1) continue; await setBal(wT, START); const r = await forge(wT, alist([[1, rawMsg({ dest: stdAddr(new Address(wc, other.hash)) })]])); if (r.t1.exit !== 0 || r.t1.sent !== 0) bad2.push(`${wc}:${show1(r.t1)}`); else fails.add(r.t1.action); }
      check('S2 a standard destination in a workchain other than 0 and -1, mode 1 (no +2), in all 254: passes the walk (exit 0); the node sends nothing and fails the action phase with 36', bad2.length === 0 && [...fails].join() === '36', `action results seen: ${[...fails].join(', ')}` + (bad2.length ? '; ' + bad2.slice(0, 5).join(' ') : ''), { a: [36] }); }
    // ---- a source written in: 130 ----
    const srcStd = (a) => (b) => b.storeUint(4, 3).storeInt(a.workChain, 8).storeBuffer(a.hash);
    await refuses('S2 130 an internal message with the wallet written in as its source (addr_std): (130)', alist([[3, rawMsg({ src: srcStd(self), dest: stdAddr(other) })]]), 130);
    await refuses('S2 130 an internal message with another address written in as its source (addr_std): (130)', alist([[3, rawMsg({ src: srcStd(d1), dest: stdAddr(other) })]]), 130);
    await refuses('S2 130 an internal message with an empty external address as its source (addr_extern): (130)', alist([[3, rawMsg({ src: (b) => b.storeUint(1, 2).storeUint(0, 9), dest: stdAddr(other) })]]), 130);
    await refuses('S2 130 an internal message with a variable-length address as its source (addr_var): (130)', alist([[3, rawMsg({ src: (b) => b.storeUint(3, 2).storeUint(0, 1).storeUint(256, 9).storeInt(0, 32).storeBuffer(self.hash), dest: stdAddr(other) })]]), 130);
    { const bad = []; for (let tag = 0; tag < 4; tag++) { await setBal(wT, START); const r = await forge(wT, alist([[3, rawMsg({ src: (b) => b.storeUint(tag, 2), dest: stdAddr(other) })]])); const got = `${r.t1.exit}/${r.t1.action}/${r.t1.sent}`; if (got !== (tag === 0 ? '0/0/1' : '130/null/0')) bad.push(`${tag}:${got}`); }
      check('S2 130 the two bits that say what the source is, all four values, each followed at once by a well-formed standard destination: only 00 (addr_none) passes (exit 0, sent); 01, 10 and 11 are refused (130) whatever follows them', bad.length === 0 && (await st(wT)).dataHash === dataT, bad.join(' '), { c: [130] }); }
    // ---- a destination that is not a standard address without anycast: 130 ----
    { const bad = []; for (let f = 0; f < 8; f++) { await setBal(wT, START); const r = await forge(wT, alist([[3, rawMsg({ dest: (b) => b.storeUint(f, 3).storeInt(0, 8).storeBuffer(other.hash) })]])); const got = `${r.t1.exit}/${r.t1.action}/${r.t1.sent}`; if (got !== (f === 4 ? '0/0/1' : '130/null/0')) bad.push(`${f}:${got}`); }
      check('S2 130 the three bits that open the destination (two for its kind, one for anycast), all eight values, each followed by a workchain and an account id: only 100 (addr_std, no anycast) passes (exit 0, sent); the seven others are refused (130)', bad.length === 0 && (await st(wT)).dataHash === dataT, bad.join(' '), { c: [130] }); }
    const pad = (b) => b.storeUint(0, 300);   // enough bits after the destination for the walk to read to its end in any form
    await refuses('S2 130 a destination addr_none: (130)', alist([[3, rawMsg({ dest: (b) => pad(b.storeUint(0, 2)) })]]), 130);
    await refuses('S2 130 a destination addr_extern: (130)', alist([[3, rawMsg({ dest: (b) => pad(b.storeUint(1, 2).storeUint(8, 9).storeUint(0xaa, 8)) })]]), 130);
    await refuses('S2 130 a destination addr_var holding the bytes of a standard address: (130)', alist([[3, rawMsg({ dest: (b) => b.storeUint(3, 2).storeUint(0, 1).storeUint(256, 9).storeInt(0, 32).storeBuffer(other.hash) })]]), 130);
    await refuses('S2 130 a standard destination with an anycast prefix: (130)', alist([[3, rawMsg({ dest: (b) => b.storeUint(2, 2).storeUint(1, 1).storeUint(1, 5).storeUint(1, 1).storeInt(0, 8).storeBuffer(other.hash) })]]), 130);
    // ---- not a send-message action; not a list: 130 ----
    const good = imsg(other, '0.01');
    await refuses('S2 130 an action with another tag: set_code (0xad4de08e) after a payment: (130), the payment is not made', beginCell().storeRef(one).storeUint(0xad4de08e, 32).storeRef(code).endCell(), 130);
    await refuses('S2 130 a reserve action (0x36e6b809): (130)', beginCell().storeRef(one).storeUint(0x36e6b809, 32).storeUint(0, 8).storeCoins(1).storeBit(false).endCell(), 130);
    await refuses('S2 130 a library action (0x26fa1dd4): (130)', beginCell().storeRef(one).storeUint(0x26fa1dd4, 32).storeUint(2, 7).storeRef(code).endCell(), 130);
    await refuses('S2 130 a send-message tag one bit off (0x0ec3c86c) with the form of a send-message action: (130)', action(EMPTY, 3, good, SEND_MSG ^ 1), 130);
    await refuses('S2 130 a send-message action of 41 bits (one bit after the mode): (130)', beginCell().storeRef(EMPTY).storeUint(SEND_MSG, 32).storeUint(3, 8).storeUint(0, 1).storeRef(good).endCell(), 130);
    await refuses('S2 130 a send-message action of 39 bits (a 7-bit mode): (130)', beginCell().storeRef(EMPTY).storeUint(SEND_MSG, 32).storeUint(1, 7).storeRef(good).endCell(), 130);
    await refuses('S2 130 a send-message action with a third reference: (130)', beginCell().storeRef(EMPTY).storeUint(SEND_MSG, 32).storeUint(3, 8).storeRef(good).storeRef(EMPTY).endCell(), 130);
    await refuses('S2 130 a send-message action with one reference (no previous action): (130)', beginCell().storeUint(SEND_MSG, 32).storeUint(3, 8).storeRef(good).endCell(), 130);
    await refuses('S2 130 a list that ends in a cell with one bit instead of the empty cell: (130)', action(beginCell().storeUint(0, 1).endCell(), 3, good), 130);
    await refuses('S2 130 a list that ends in a cell with a reference instead of the empty cell: (130)', action(beginCell().storeRef(EMPTY).endCell(), 3, good), 130);
    await refuses('S2 130 something that is not a list (a cell of 8 bits): (130)', beginCell().storeUint(1, 8).endCell(), 130);
    await refuses('S2 130 a list that is an unpublished library cell: (130)', beginCell().storeUint(2, 8).storeBuffer(R.bytes(32)).endCell({ exotic: true }), 130);
    // ---- the empty list ----
    await passes('S2 the empty list passes (exit 0) and sends nothing', EMPTY, (t) => t.action === 0 && t.sent === 0 && t.skipped === 0);
    // ---- at most 255 ----
    const many = (n, mk) => alist(Array.from({ length: n }, (_, i) => [3, mk(i)]));
    const small = (i) => rawMsg({ dest: stdAddr(other), value: 1000000n, body: beginCell().storeUint(i, 16).endCell() });
    await passes('S2 255 actions, all internal messages: exit 0, all 255 sent', many(255, small), sentAll(255));
    await passes('S2 255 actions, all log messages: exit 0, all 255 sent', many(255, logMsg), sentAll(255));
    await passes('S2 255 actions, log messages at both ends and internal ones between: exit 0, all 255 sent', many(255, (i) => i === 0 || i === 254 ? logMsg(i) : small(i)), sentAll(255));
    await refuses('S2 130 256 actions, all internal messages: (130), nothing sent', many(256, small), 130);
    await refuses('S2 130 256 actions, all log messages: (130), nothing sent', many(256, logMsg), 130);
    await refuses('S2 130 256 actions, log messages at both ends: (130), nothing sent', many(256, (i) => i === 0 || i === 255 ? logMsg(i) : small(i)), 130);
    await refuses('S2 130 300 actions: (130), nothing sent', many(300, small), 130);
    // ---- a message cell that cannot be read: 9 ----
    await refuses('S2 9 a message that is the empty cell: the walk fails (9)', alist([[3, EMPTY]]), 9);
    await refuses('S2 9 an internal message cut off after its source (6 bits): (9)', alist([[3, beginCell().storeUint(0b010000, 6).endCell()]]), 9);
    { const full = rawMsg({ dest: stdAddr(other) }).beginParse(); const cut = (n) => beginCell().storeBits(full.clone().loadBits(n)).endCell();   // 1 + 3 + 2 + 3 + 8 + 256 = 273 bits to the end of the destination
      await refuses('S2 9 an internal message cut off one bit before the end of its destination (272 bits): (9)', alist([[3, cut(272)]]), 9);
      await passes('S2 an internal message cut off exactly at the end of its destination (273 bits) passes the walk (exit 0); the node skips it under +2', alist([[3, cut(273)]]), skippedOne);
      await passes('S2 the same cut-off message with mode 1 (no +2) passes the walk (exit 0); the node fails the action phase (34) and sends nothing', alist([[1, cut(273)]]), (t) => t.action === 34 && t.sent === 0, { a: [34] }); }
    await refuses('S2 9 a message that is an unpublished library cell: (9)', alist([[3, beginCell().storeUint(2, 8).storeBuffer(R.bytes(32)).endCell({ exotic: true })]]), 9);
    // ---- everything after the destination is the node's to judge ----
    await passes('S2 a log message (first bit 1) passes the walk whatever follows; mode 3: exit 0, sent', alist([[3, logMsg()]]), sentAll(1));
    await passes('S2/S7 a log message with mode 66: exit 0; the action phase fails (34), nothing sent', alist([[66, logMsg()]]), (t) => t.action === 34 && t.sent === 0, { a: [34] });
    await passes('S2 a message whose first bit is 1 and that is nothing else (one bit), mode 3: passes the walk (exit 0); the node skips it', alist([[3, beginCell().storeUint(1, 1).endCell()]]), skippedOne);
    await passes('S2/S7 a payment larger than the balance, mode 1 (no +2): exit 0; the action phase fails (37), nothing sent', alist([[1, imsg(other, '100000')]]), (t) => t.action === 37 && t.sent === 0, { a: [37] });
    await passes('S2/S4 a payment larger than the balance, mode 3: exit 0; the node skips it', alist([[3, imsg(other, '100000')]]), skippedOne);
    await passes('S2 a log message with a source written in (addr_extern), mode 1: passes the walk (exit 0); the node does not send it and the action phase fails (35)', alist([[1, beginCell().storeUint(3, 2).storeUint(1, 2).storeUint(8, 9).storeUint(0xaa, 8).storeUint(0, 2).storeUint(0, 64 + 32 + 2).endCell()]]), (t) => t.action === 35 && t.sent === 0, { a: [35] });
    await passes('S2 a log message with the standard address of another account written in as its source, mode 1: passes the walk (exit 0); the action phase fails with 35', alist([[1, beginCell().storeUint(3, 2).storeUint(4, 3).storeInt(0, 8).storeBuffer(d1.hash).storeUint(0, 2).storeUint(0, 64 + 32 + 2).endCell()]]), (t) => t.action === 35 && t.sent === 0, { a: [35] });
    // ---- S1: "any messages (with StateInit, any body)" ----
    { const init = beginCell().storeUint(0, 2).storeUint(3, 2).storeUint(0, 1).storeRef(beginCell().storeUint(0xff00f800, 32).endCell()).storeRef(beginCell().storeUint(7, 32).storeBuffer(R.bytes(8)).endCell()).endCell();   // StateInit: no split depth, no special, code, data, no library
      const to = new Address(0, init.hash()); const r = await passes('S1 a message with a StateInit (in a reference) passes (exit 0) and is sent', alist([[3, rawMsg({ dest: stdAddr(to), value: toNano('0.1'), init })]]), sentAll(1));
      check('S1 the StateInit sent deploys the contract it describes', (await bc.getContract(to)).accountState?.type === 'active' && r.t1.msgs[0].init === true); }
  });

  // ====================================================================================================================
  // S2 (second transaction). The ORDER of the checks, "action by action", as section 2 lists them:
  //   send-message form and count (130)  <  +32 (131)  <  source / destination form (130)  <  to the wallet itself (132)
  // Each pair: both conditions at once, the earlier one's code wins. The later one alone gives its own code in the group above.
  // ====================================================================================================================
  await group('order of the checks, tx2', async () => {
    const self = wT.address, other = dX; const srcStd = (a) => (b) => b.storeUint(4, 3).storeInt(a.workChain, 8).storeBuffer(a.hash);
    await refuses('S2 order: an action with a wrong tag AND a mode with +32: the form is judged first (130, not 131)', action(EMPTY, 35, imsg(other, '0.01'), 0x36e6b809), 130);
    await refuses('S2 order: an action of 41 bits AND a mode with +32: (130, not 131)', beginCell().storeRef(EMPTY).storeUint(SEND_MSG, 32).storeUint(35, 8).storeUint(0, 1).storeRef(imsg(other, '0.01')).endCell(), 130);
    await refuses('S2 order: a mode with +32 AND a source written in: the mode is judged first (131, not 130)', alist([[35, rawMsg({ src: srcStd(d1), dest: stdAddr(other) })]]), 131);
    await refuses('S2 order: a mode with +32 AND a destination that is not a standard address: (131, not 130)', alist([[35, rawMsg({ dest: (b) => b.storeUint(3, 2).storeUint(0, 1).storeUint(256, 9).storeInt(0, 32).storeBuffer(other.hash) })]]), 131);
    await refuses('S2 order: a mode with +32 AND the wallet itself as destination: (131, not 132)', alist([[35, imsg(self, '0.1')]]), 131);
    await refuses('S2 order: a source written in AND the wallet itself as destination: the source is judged first (130, not 132)', alist([[3, rawMsg({ src: srcStd(self), dest: stdAddr(self) })]]), 130);
    await refuses('S2 order: a mode with +32 on a log message (nothing else to judge): (131)', alist([[34, logMsg()]]), 131);
    const many = (n, mk) => alist(Array.from({ length: n }, (_, i) => mk(i)));
    const small = () => rawMsg({ dest: stdAddr(other), value: 1000000n });
    await refuses('S2 order: 256 actions AND the 256th one reached (the first of the list) has a mode with +32: the count is judged last, so the action\'s own fault decides (131, not 130)', many(256, (i) => [i === 0 ? 35 : 3, small()]), 131);
    await refuses('S2 order: 256 actions AND the 256th one reached is addressed to the wallet itself: (132, not 130)', many(256, (i) => [3, i === 0 ? imsg(self, '0.1') : small()]), 132);
    await refuses('S2 order: 256 actions AND the 256th one reached has a source written in: (130)', many(256, (i) => [3, i === 0 ? rawMsg({ src: srcStd(d1), dest: stdAddr(other) }) : small()]), 130);
    await refuses('S2 order: 256 actions AND the LAST one (the first reached) is addressed to the wallet itself: (132, not 130)', many(256, (i) => [3, i === 255 ? imsg(self, '0.1') : small()]), 132);
    await refuses('S2 order: a mode with +32 AND a message cell that cannot be read (empty): the mode is judged before the message is opened (131, not 9)', alist([[35, EMPTY]]), 131);
    // (mutant 21): an empty cell opens without error and fails only when its first bit is read, so the line above
    // did not hold the order. A special cell fails when it is OPENED: an unpublished library cell and a Merkle proof.
    { const libU = beginCell().storeUint(2, 8).storeBuffer(R.bytes(32)).endCell({ exotic: true }); const inner = imsg(d1, '0.02'); const proof = beginCell().storeUint(3, 8).storeBuffer(inner.hash()).storeUint(inner.depth(), 16).storeRef(inner).endCell({ exotic: true });
      await refuses('S2 order: a mode with +32 AND a message cell that is an unpublished library cell: the mode is judged before the message is opened (131, not 9)', alist([[35, libU]]), 131);
      await refuses('S2 order: a mode with +32 AND a message cell that is a Merkle proof: (131, not 9)', alist([[35, proof]]), 131);
      await refuses('S2 order: a good payment, then a mode with +32 on an unpublished library cell: (131, not 9), nothing of the list is sent', alist([[3, imsg(d1, '0.02')], [35, libU]]), 131);
      await refuses('S2 order: the same library cell with a mode WITHOUT +32: the cell cannot be read (9)', alist([[3, libU]]), 9); }
    await refuses('S2 order: two faulty actions in one list, the first with +32 and the last addressed to the wallet: the list is walked from its last action back, so the fault nearer the end decides (132)', alist([[35, imsg(other, '0.01')], [3, imsg(self, '0.1')]]), 132);
    await refuses('S2 order: the same two faults the other way round (first to the wallet, last with +32): (131)', alist([[3, imsg(self, '0.1')], [35, imsg(other, '0.01')]]), 131);
    await refuses('S2 order: the first action has a wrong tag and the last a mode with +32: (131)', action(action(EMPTY, 3, imsg(other, '0.01'), 0x36e6b809), 35, imsg(other, '0.01')), 131);
  });

  // ====================================================================================================================
  // S1, S2, S4, C10. Send modes, exhaustively.
  // What SPEC states, and nothing else, decides the expectation:
  //   the wallet:  a mode with +32 -> the whole list is refused in tx2 with 131 and nothing is sent (S2, S4, C10);
  //                every other mode passes the walk: tx2's compute phase exits 0 (S1 "any send mode except delete the account").
  //   the node:    "sends a message only if it finds it valid; otherwise it skips the action under +2, or fails the action
  //                phase without it, and then nothing of the list is sent" (S2). Which modes the node does not send is in
  //                the list S2 points to (header of `describe`, account.js): +4 or +8, or both +64 and +128.
  //   amounts:     +128 sends the whole balance and the account stays (S7); +64 adds what is left of the hand-over's value
  //                (S4); otherwise the amount written, with +1 exactly and without +1 less the forwarding fee.
  // The message under test pays 0.01 to an address with no contract; its companions (mode 3) pay 0.02 and 0.03.
  // ====================================================================================================================
  const bits = (m) => m === 0 ? '0' : [128, 64, 32, 16, 8, 4, 2, 1].filter((b) => m & b).map((b) => '+' + b).join('');
  const model = (m, pos) => {   // pos: 'only' | 'last' | 'first'
    const comp = pos === 'only' ? [] : ['c1', 'c2'];
    if (m & 32) return { exit: 131, action: null, skipped: null, dests: [], amount: null, emptied: false, text: 'the wallet refuses the whole list (131) and nothing is sent' };
    const invalid = (m & 12) !== 0 || (m & 192) === 192;
    if (invalid && !(m & 2)) return { exit: 0, action: 34, skipped: 0, dests: [], amount: null, emptied: false, text: 'the wallet lets the list through (exit 0); the node does not know the mode and fails the action phase (34): nothing of the list is sent' };
    if (invalid) return { exit: 0, action: 0, skipped: 1, dests: comp, amount: null, emptied: false, text: 'the wallet lets the list through (exit 0); the node does not know the mode and skips the action under +2' + (comp.length ? ', the other two are sent' : '') };
    const amount = m & 128 ? 'all' : m & 64 ? 'carry' : m & 1 ? 'exact' : 'less the fee';
    const what = m & 128 ? 'the whole balance leaves and the account stays' : m & 64 ? '0.01 and what is left of the hand-over\'s value leave' : m & 1 ? 'exactly 0.01 leaves' : '0.01 less the forwarding fee leaves';
    if (pos === 'first' && (m & 128)) return { exit: 0, action: 0, skipped: 2, dests: ['X'], amount, emptied: true, text: 'exit 0; the whole balance leaves and the account stays; the two after it find nothing left and are skipped under +2' };
    return { exit: 0, action: 0, skipped: 0, dests: pos === 'first' ? ['X', ...comp] : [...comp, 'X'], amount, emptied: (m & 128) !== 0, text: `exit 0; sent: ${what}` + (comp.length ? '; the other two are sent' : '') };
  };
  const names = new Map([[dX.toRawString(), 'X'], [d1.toRawString(), 'c1'], [d2.toRawString(), 'c2']]);
  // what tx2 did, in the model's terms
  const seen = (t, balanceAfter, startBalance) => { const dests = t.msgs.map((x) => names.get(x.dest) ?? '?'); const x = t.msgs.find((q) => names.get(q.dest) === 'X'); const v = x ? x.value : null;
    const amount = v === null ? null : v === AMT ? 'exact' : v < AMT && v > AMT - 1000000n ? 'less the fee' : v > AMT && v <= AMT + V ? 'carry' : v > startBalance - toNano('0.2') ? 'all' : 'other (' + v + ')';
    const compOk = t.msgs.every((q) => names.get(q.dest) === 'X' || (names.get(q.dest) === 'c1' && q.value === A1) || (names.get(q.dest) === 'c2' && q.value === A2)) && t.msgs.every((q) => q.bounce === false);
    return { exit: t.exit, action: t.action, skipped: t.skipped, dests, amount, emptied: balanceAfter === 0n, compOk }; };
  const same = (got, want) => got.exit === want.exit && got.action === want.action && got.skipped === want.skipped && got.dests.join() === want.dests.join() && got.amount === want.amount && got.emptied === want.emptied && got.compOk;
  const tell = (g) => `exit ${g.exit} action ${g.action} skipped ${g.skipped} sent [${g.dests.join(' ')}] amount ${g.amount}${g.emptied ? ' balance 0' : ''}`;
  const codesOf = (want) => ({ c: want.exit === 131 ? [131] : [], a: want.action === 34 ? [34] : [] });

  await group('send modes in a longer list', async () => {
    const wM = await mkWallet(); const dataM = (await st(wM)).dataHash;
    for (const pos of ['last', 'first']) for (let m = 0; m < 256; m++) {
      const X = [m, imsg(dX, '0.01')], c1 = [3, imsg(d1, '0.02')], c2 = [3, imsg(d2, '0.03')];
      await setBal(wM, START); const r = await forge(wM, alist(pos === 'last' ? [c1, c2, X] : [X, c1, c2])); const s = await st(wM); const want = model(m, pos), got = seen(r.t1, await bal(wM), START + V);
      check(`S1/S2/C10 mode ${m} (${bits(m)}) as the ${pos === 'last' ? 'LAST' : 'FIRST (not last)'} of three actions, tx2: ${want.text}`, same(got, want) && r.n === 1 && s.type === 'active' && s.dataHash === dataM, tell(got), codesOf(want));
    }
  });

  // The same for a LOG message (ext_out_msg_info) as the only action. The wallet's part is the same; of the node the list S2
  // points to says: "for a log message any mode with a bit other than +1, +2, +16" is not sent.
  await group('send modes on a log message', async () => {
    const NOT_SKIPPED = [66, 67, 82, 83, 130, 131, 146, 147];   // S2: "+2 does not skip everything: a log message with +64 or +128 fails the action phase with 34 under +2 as well"
    const wL = await mkWallet(); const dataL = (await st(wL)).dataHash; const badW = [], badN = [];
    for (let m = 0; m < 256; m++) { await setBal(wL, START); const r = await forge(wL, alist([[m, logMsg(m)]])); const t = r.t1; const s = await st(wL);
      if (!(t.exit === (m & 32 ? 131 : 0) && (m & 32 ? t.action === null && t.sent === 0 : true) && s.type === 'active' && s.dataHash === dataL && (await bal(wL)) > START - toNano('0.1'))) badW.push(`${m}:${show1(t)}`);
      if (!(m & 32)) { const invalid = (m & ~0x13) !== 0; const want = !invalid ? '0/0/1' : (m & 2) && !NOT_SKIPPED.includes(m) ? '0/1/0' : '34/0/0'; const got = `${t.action}/${t.skipped}/${t.sent}`; if (got !== want) badN.push(`${m}:${got}`); } }
    check('S1/S2/C10 every mode 0..255 on a LOG message as the only action, tx2: with +32 the wallet refuses the list (131) and nothing is sent; every other mode passes the walk (exit 0); the account and its data stay', badW.length === 0, badW.slice(0, 8).join(' '), { c: [131] });
    check('S2 every mode without +32 on a LOG message: the node sends it when the mode has no bit other than +1, +2, +16; otherwise it fails the action phase (34) without +2 and skips the action under +2, except modes 66, 67, 82, 83, 130, 131, 146, 147 (+64 or +128), which fail with 34 under +2 as well', badN.length === 0, badN.length ? 'mode:action/skipped/sent that differ: ' + badN.slice(0, 12).join(' ') : '', { a: [34] });
  });

  // ====================================================================================================================
  // S3. `need >= V` and `balance >= need + GETGASFEE(1,000,000)`, else 126 and the order stays valid. Basechain.
  // "balance" is what the account holds when the code starts: after the storage fee (and, by external message, the import
  // fee), and on the internal entry with the value the carrier brought. Those deductions are read from a rehearsal.
  // ====================================================================================================================
  await group('balance rule', async () => {
    for (const entry of ['external', 'internal']) {
      const w = await mkWallet(); const need = entry === 'external' ? 2n * F + 12345n : toNano('1');   // by external message the boundary must lie above the floor of 3 x GETGASFEE (125)
      const value = toNano('0.3'); const ord = transfer(0, until(), need, one); const sig = sign(w, ord); const ticket = await nextTicket(w); const snap = bc.snapshot();
      const reh = await enter(entry, w, ticket, ord, sig, { value }); if (!(reh.accepted && reh.t1.exit === 0)) throw new Error('rehearsal: ' + show(reh)); const before = reh.t1.before;
      for (const d of [-1n, 0n, 1n]) { await bc.loadFrom(snap); bc.now = T0; await setBal(w, need + F + d + before - (entry === 'internal' ? value : 0n)); const r = await enter(entry, w, ticket, ord, sig, { value }); const s = await st(w);
        const name = `S3 balance rule, ${entry} entry: the balance the code sees is ${d < 0n ? 'need + GETGASFEE(1,000,000) - 1 nanogram' : d > 0n ? 'need + GETGASFEE(1,000,000) + 1 nanogram' : 'exactly need + GETGASFEE(1,000,000)'}`;
        if (d < 0n) { check(`${name}: tx1 refuses (126), sends nothing, the sequence number stays${entry === 'external' ? ' (the ticket is spent)' : ''}`, refused1(r, 126) && s.seqno === 0 && s.used === (entry === 'external' ? 1 : 0), show(r), { c: [126] });
          await setBal(w, START); const again = await sendCarried(w, ord, sig); check(`S3 balance rule, ${entry} entry: "the order stays valid": after the 126 the same signed order, carried once the balance is there, runs (tx1 exit 0, hand-over sent, tx2 pays)`, handedOver(again, w, one) && again.t2?.exit === 0 && again.t2.sent === 1 && (await st(w)).seqno === 1, show(again)); }
        else check(`${name}: tx1 runs (exit 0) and hands over; the sequence number is used; tx2 pays`, handedOver(r, w, one) && s.seqno === 1 && r.t2?.exit === 0 && r.t2.action === 0 && r.t2.sent === 1, show(r)); }
      await bc.loadFrom(snap); bc.now = T0;
    }
    // need against the hand-over value V: the same on both entries
    const w = await mkWallet(); const snap = bc.snapshot(); const ticket = await nextTicket(w);
    for (const [what, need, ok] of [['V - 1', V - 1n, false], ['V exactly', V, true], ['0', 0n, false]]) { const ord = transfer(0, until(), need, one); const sig = sign(w, ord);
      for (const entry of ['external', 'internal']) { await bc.loadFrom(snap); bc.now = T0; const r = await enter(entry, w, ticket, ord, sig); const s = await st(w);
        if (ok) check(`S3 need = ${what}, ${entry} entry, balance 5: accepted: tx1 exit 0, hand-over of value V sent, tx2 pays`, handedOver(r, w, one) && s.seqno === 1 && r.t2?.exit === 0 && r.t2.sent === 1, show(r));
        else check(`S3 need = ${what} (below the hand-over value), ${entry} entry, balance 5: tx1 refuses (126), sends nothing, the sequence number stays`, refused1(r, 126) && s.seqno === 0, show(r), { c: [126] }); } }
    await bc.loadFrom(snap); bc.now = T0;
  });

  // ====================================================================================================================
  // v1 S3, runOrder step 2: `now <= valid_until <= now + 600`, else 122. One signed order; the clock is moved around it.
  // ====================================================================================================================
  await group('validity', async () => {
    const w = await mkWallet(); const U = T0 + 2000; const ord = transfer(0, U, NEED, one); const sig = sign(w, ord); const ticket = await nextTicket(w); const snap = bc.snapshot();
    for (const entry of ['external', 'internal']) for (const [k, ok, what] of [[601, false, 'valid for 601 s from now'], [600, true, 'valid for exactly 600 s'], [599, true, 'valid for 599 s'], [1, true, 'expiring in 1 s'], [0, true, 'expiring exactly now'], [-1, false, 'expired by 1 s']]) {
      await bc.loadFrom(snap); bc.now = U - k; const r = await enter(entry, w, ticket, ord, sig); const s = await st(w);
      if (ok) check(`v1 S3 runOrder 2, validity, ${entry} entry: an order ${what} is accepted (tx1 exit 0, hand-over sent, sequence number used)`, handedOver(r, w, one) && s.seqno === 1, show(r));
      else check(`v1 S3 runOrder 2, validity, ${entry} entry: an order ${what} is refused by tx1 (122); nothing sent, the sequence number stays`, refused1(r, 122) && s.seqno === 0 && s.used === (entry === 'external' ? 1 : 0), show(r), { c: [122] }); }
    await bc.loadFrom(snap); bc.now = T0;
  });

  // ====================================================================================================================
  // v1 S3, runOrder step 1: `order.seqno == seqno`, else 121.   v1 S3, entry 1: `SHA-256(ticket) == ticket_head`, else 120.
  // ====================================================================================================================
  await group('sequence number', async () => {
    const w = await mkWallet({ seqno: 7, at: 3 }); const ticket = await nextTicket(w); const snap = bc.snapshot();
    for (const [n, ok] of [[6, false], [7, true], [8, false], [0, false]]) { const ord = transfer(n, until(), NEED, one); const sig = sign(w, ord);
      for (const entry of ['external', 'internal']) { await bc.loadFrom(snap); bc.now = T0; const r = await enter(entry, w, ticket, ord, sig); const s = await st(w);
        if (ok) check(`v1 S3 runOrder 1, ${entry} entry: a wallet at sequence number 7 runs the order numbered 7 (tx1 exit 0, hand-over sent) and stands at 8`, handedOver(r, w, one) && s.seqno === 8, show(r));
        else check(`v1 S3 runOrder 1, ${entry} entry: a wallet at sequence number 7 refuses the validly signed order numbered ${n} (121); nothing sent, it stays at 7${entry === 'external' ? ', the ticket is spent' : ''}`, refused1(r, 121) && s.seqno === 7 && s.used === (entry === 'external' ? 4 : 3), show(r), { c: [121] }); } }
    await bc.loadFrom(snap); bc.now = T0;
  });

  await group('tickets', async () => {
    const w = await mkWallet({ at: 5 }); const ord = transfer(0, until(), NEED, one); const sig = sign(w, ord); const s0 = await st(w), b0 = await bal(w);
    const no = async (what, t) => { const r = await sendExt(w, extBody(t, ord, sig)); const s = await st(w); check(`v1 S3 entry 1, tickets: at head number 5, ${what} is refused before acceptance (120): no transaction, data and balance untouched`, !r.accepted && r.why === 120 && s.dataHash === s0.dataHash && (await bal(w)) === b0, show(r), { c: [120] }); };
    await no('the head itself (the ticket shown last, number 5)', w.tickets.ticket(5));
    await no('the ticket before it (number 4)', w.tickets.ticket(4));
    await no('the ticket two ahead (number 7)', w.tickets.ticket(7));
    await no('the first ticket of the chain (number 1)', w.tickets.ticket(1));
    await no('32 random bytes', R.bytes(32));
    await no('the right ticket with its last bit flipped', (() => { const t = w.tickets.ticket(6); t[31] ^= 1; return t; })());
    const r = await sendExt(w, extBody(w.tickets.ticket(6), ord, sig)); const s = await st(w);
    check('v1 S3 entry 1, tickets: at head number 5, the next ticket (number 6) is accepted: tx1 exit 0; the head becomes that ticket and tickets_used 6', handedOver(r, w, one) && s.used === 6 && s.head.equals(w.tickets.ticket(6)) && s.seqno === 1, show(r));
    const again = await sendExt(w, extBody(w.tickets.ticket(6), ord, sig)); check('C3\' the same external message again is refused before acceptance (120)', !again.accepted && again.why === 120, show(again), { c: [120] });
    const c = await sendCarried(w, ord, sig); check('C3\' the same signed order carried in an internal message is refused (121), nothing sent', refused1(c, 121) && (await st(w)).seqno === 1, show(c), { c: [121] });
    // the last ticket of a chain of 4,096, reached by writing the head into the data (no 4,095 transactions needed)
    const z = await mkWallet({ at: 4095 }); const o1 = transfer(0, until(), NEED, one); const g1 = sign(z, o1); const rz = await sendExt(z, extBody(z.tickets.ticket(4096), o1, g1)); const sz = await st(z);
    check('v1 S3 entry 1, tickets: the LAST ticket of a chain (number 4,096; the contract keeps none back) is accepted: tx1 exit 0, tickets_used 4,096', handedOver(rz, z, one) && sz.used === 4096 && sz.head.equals(z.tickets.ticket(4096)) && sz.seqno === 1, show(rz));
    const o2 = transfer(1, until(), NEED, one); const g2 = sign(z, o2); const zb = await bal(z); const tries = []; for (const t of [z.tickets.ticket(4096), z.tickets.ticket(4095), z.tickets.ticket(1), R.bytes(32)]) { const q = await sendExt(z, extBody(t, o2, g2)); tries.push(q.accepted ? 'accepted' : q.why); }
    check('v1 S3 entry 1, tickets: after the last ticket no external message is accepted (the head, the ticket before it, the first one, random bytes: 120 each), at no cost', tries.join() === '120,120,120,120' && (await bal(z)) === zb && (await st(z)).used === 4096, tries.join(' '), { c: [120] });
    const cz = await sendCarried(z, o2, g2); check('C4 with its chain used up the wallet still runs a carried order (tx1 exit 0, hand-over sent)', handedOver(cz, z, one) && (await st(z)).seqno === 2, show(cz));
  });

  // ====================================================================================================================
  // The ORDER of the checks of the first transaction. v2 S2: "ticket (external only), balance floor, COMMIT, ACCEPT,
  // sequence number, expiry, signature". v1 runOrder: 1 seqno (121), 2 expiry (122), 3 kind 2 needs a pending key (127)
  // and then the signature (123; truncated: 9), 4 the kind's effect (124, 126, 118; 129 for kind 6 by external message).
  // Each pair: both conditions at once and the earlier code wins; then the later condition alone gives its own code.
  // ====================================================================================================================
  await group('order of the checks, tx1', async () => {
    const w = await mkWallet(); const ticket = await nextTicket(w); const good = transfer(0, until(), NEED, one); const goodSig = sign(w, good); const snap = bc.snapshot();
    const reh = await sendExt(w, extBody(ticket, good, goodSig)); if (!(reh.accepted && reh.t1.exit === 0)) throw new Error('rehearsal: ' + show(reh)); const before = reh.t1.before; await bc.loadFrom(snap); bc.now = T0;
    const s0 = await st(w); const untouched = async (b) => (await st(w)).dataHash === s0.dataHash && (await bal(w)) === b;
    // ticket < floor
    await setBal(w, 3n * F + before - 1n); let r = await sendExt(w, extBody(R.bytes(32), good, goodSig));
    check('S2 order, tx1: a wrong ticket AND a balance one nanogram below the floor: the ticket is judged first (120, not 125)', !r.accepted && r.why === 120 && await untouched(3n * F + before - 1n), show(r), { c: [120] });
    r = await sendExt(w, extBody(ticket, good, goodSig));
    check('v1 S3 entry 1, floor: the right ticket and a balance one nanogram below 3 x GETGASFEE(1,000,000): refused before acceptance (125), data and balance untouched', !r.accepted && r.why === 125 && await untouched(3n * F + before - 1n), show(r), { c: [125] });
    // floor < seqno (and everything after)
    const wrongSeq = transfer(5, until(), NEED, one); r = await sendExt(w, extBody(ticket, wrongSeq, junk()));
    check('S2 order, tx1: a balance below the floor AND a wrong sequence number: the floor is judged first, before acceptance (125, not 121)', !r.accepted && r.why === 125 && await untouched(3n * F + before - 1n), show(r), { c: [125] });
    await setBal(w, 3n * F + before); r = await sendExt(w, extBody(ticket, wrongSeq, junk()));
    check('v1 S3 entry 1, floor: with exactly 3 x GETGASFEE(1,000,000) the message is accepted (here it then fails on its sequence number, 121; the ticket is spent)', refused1(r, 121) && (await st(w)).used === 1 && (await st(w)).seqno === 0, show(r), { c: [121] });
    await bc.loadFrom(snap); bc.now = T0;
    const both = async (label, ord, sig, codeN, entries = ['external', 'internal']) => { for (const entry of entries) { await bc.loadFrom(snap); bc.now = T0; const q = await enter(entry, w, ticket, ord, sig); const s = await st(w); check(`${label} [${entry} entry]`, refused1(q, codeN) && s.seqno === 0 && s.pendingKey === 0n && s.key.equals(w.key.publicKey) && s.codeHash === s0.codeHash, show(q), { c: [codeN] }); } };
    // seqno < expiry < signature
    await both('S2 order, tx1: a wrong sequence number AND expired AND a forged signature: the sequence number is judged first (121)', transfer(5, T0 - 1, NEED, one), junk(), 121);
    await both('S2 order, tx1: a wrong sequence number AND a forged signature: (121, not 123)', wrongSeq, junk(), 121);
    await both('S2 order, tx1: expired AND a forged signature: the expiry is judged first (122, not 123)', transfer(0, T0 - 1, NEED, one), junk(), 122);
    await both('S2 order, tx1: valid too long (601 s) AND a forged signature: (122, not 123)', transfer(0, T0 + 601, NEED, one), junk(), 122);
    await both('v1 S3 runOrder 3: the right sequence number and expiry with a forged signature (random bytes): (123)', good, junk(), 123);
    { const raw = signRaw(w, good); const flipped = Buffer.from(raw); flipped[SIG_BYTES - 1] ^= 1; await both('v1 S3 runOrder 3: an honest signature with its last bit flipped: (123)', good, pack(flipped), 123);
      await both('v1 S3 runOrder 3: an honest signature of ANOTHER order of this wallet: (123)', transfer(0, until(), NEED + 1n, one), goodSig, 123);
      await both('v1 S3 runOrder 3: an honest signature cut short by its last 16 bytes: (9)', good, pack(raw.subarray(0, SIG_BYTES - 16)), 9); }
    // expiry < 127 < signature (kind 2)
    await both('S2 order, tx1: a confirmation (kind 2) with nothing pending AND expired: the expiry is judged first (122, not 127)', order(2, 0, T0 - 1), junk(), 122);
    await both('v1 S3 runOrder 3: a confirmation with nothing pending AND a forged signature: (127, not 123)', order(2, 0, until()), junk(), 127);
    { const c2 = order(2, 0, until()); await both('v1 S3 runOrder 3: a confirmation with nothing pending, validly signed by the current key: (127)', c2, sign(w, c2), 127); }
    // signature < the kind's effect
    await both('S2 order, tx1: an unknown kind (9) AND a forged signature: the signature is judged first (123, not 124)', order(9, 0, until()), junk(), 123);
    await both('S2 order, tx1: an unknown kind (3) AND a forged signature: (123, not 124)', order(3, 0, until()), junk(), 123);
    await both('S2 order, tx1: a proposal of the current key (kind 1) AND a forged signature: (123, not 118)', order(1, 0, until(), (b) => b.storeBuffer(w.key.publicKey)), junk(), 123);
    await both('S2 order, tx1: new code (kind 6) by external message AND a forged signature: (123, not 129)', order(6, 0, until(), (b) => b.storeRef(code)), junk(), 123, ['external']);
    await both('S2 order, tx1: a transfer with need below V AND a forged signature: (123, not 126)', transfer(0, until(), V - 1n, one), junk(), 123);
    await both('S2 order, tx1: a transfer with a need far above the balance AND a forged signature: (123, not 126)', transfer(0, until(), toNano('1000000'), one), junk(), 123);
    { const o = order(9, 0, until()); await both('v1 S3 runOrder 4: an unknown kind (9), validly signed: (124); nothing changes', o, sign(w, o), 124); }
    { const o = order(1, 0, until(), (b) => b.storeBuffer(w.key.publicKey)); await both('v1 S3 runOrder 4: a proposal of the current key, validly signed: (118); nothing changes', o, sign(w, o), 118); }
    { const o = order(6, 0, until(), (b) => b.storeRef(code)); await both('v1 S3 kind 6: new code by external message, validly signed: (129); the code stays', o, sign(w, o), 129, ['external']); }
    { const o = transfer(0, until(), toNano('1000000'), one); await both('S3: a transfer with a need far above the balance, validly signed: (126)', o, sign(w, o), 126); }
    await bc.loadFrom(snap); bc.now = T0;
    // kind 2 with a key pending: the pending key's last second, and the signature after it
    const other = nativeKey(); const P = BigInt('0x' + other.publicKey.toString('hex')); const p = await mkWallet({ pendingKey: P, pendingUntil: T0 + 100 }); const conf = order(2, 0, T0 + 150); const snapP = bc.snapshot();
    const at = async (label, now, sig, codeN) => { await bc.loadFrom(snapP); bc.now = now; const q = await sendCarried(p, conf, sig); const s = await st(p); check(label, refused1(q, codeN) && s.seqno === 0 && s.pendingKey === P && s.key.equals(p.key.publicKey), show(q), { c: [codeN] }); };
    await at('v1 S3 runOrder 3: a confirmation in the last second of the proposal (now = pending_until) with a forged signature gets as far as the signature: (123)', T0 + 100, junk(), 123);
    await at('v1 S3 runOrder 3: a confirmation one second after the proposal ended (now = pending_until + 1): (127), whatever the signature', T0 + 101, junk(), 127);
    await at('v1 S3 runOrder 3: a confirmation signed by the CURRENT key while another key is pending: (123)', T0 + 100, sign(p, conf), 123);
    await bc.loadFrom(snapP); bc.now = T0 + 100; const okc = await sendCarried(p, conf, sign(p, conf, other)); const sp = await st(p);
    check('v1 S3 runOrder 3: a confirmation signed by the pending key in the last second of the proposal runs (exit 0): the key is replaced, the proposal cleared, the sequence number used', okc.t1.exit === 0 && okc.t1.sent === 0 && sp.key.equals(other.publicKey) && sp.pendingKey === 0n && sp.pendingUntil === 0 && sp.seqno === 1, show(okc));
    await bc.loadFrom(snapP); bc.now = T0;
  });

  // ====================================================================================================================
  // Refusals of the second transaction, through the real two transactions: the code is tx2's, tx1 stands, the order is spent.
  // ====================================================================================================================
  await group('refusals in two transactions', async () => {
    const w = await mkWallet();
    const two = async (label, actions, t2ok, codes) => { const s = await st(w); const ord = transfer(s.seqno, until(), NEED, actions); const sig = sign(w, ord); const body = extBody(await nextTicket(w), ord, sig); const r = await sendExt(w, body); const s2 = await st(w); const again = await sendExt(w, body); const c = await sendCarried(w, ord, sig);
      check(label, handedOver(r, w, actions) && !!r.t2 && t2ok(r.t2) && s2.seqno === s.seqno + 1 && s2.used === s.used + 1 && s2.codeHash === s.codeHash && !again.accepted && again.why === 120 && refused1(c, 121), show(r) + `; replay: ${show(again)}; carried replay: ${show(c)}`, codes); };
    const ref = (n) => (t) => t.exit === n && t.action === null && t.sent === 0;
    await two('S2/C3\'/C7\' a list with a set_code action after a payment: tx1 exit 0 and hands over; tx2 refuses (130), nothing sent; the order and the ticket are spent (replay 120, carried replay 121), the code stays', beginCell().storeRef(one).storeUint(0xad4de08e, 32).storeRef(code).endCell(), ref(130), { c: [130] });
    await two('S2/C3\'/C9 a list with a message to the wallet itself carrying another hand-over: tx1 exit 0; tx2 refuses (132); spent; exactly one message from the wallet to itself', alist([[3, imsg(dX, '0.01')], [3, imsg(w.address, '0.1', { body: handover(alist([[128, imsg(dX, '0')]])) })]]), ref(132), { c: [132] });
    await two('S2/C3\' a list whose message is the empty cell: tx1 exit 0; tx2 fails (9); spent', alist([[3, EMPTY]]), ref(9), { c: [9] });
    await two('S2/C3\' 256 actions: tx1 exit 0; tx2 refuses (130); spent', alist(Array.from({ length: 256 }, () => [3, rawMsg({ dest: stdAddr(dX), value: 1000000n })])), ref(130), { c: [130] });
    await two('S2/S4/C3\' a payment larger than the balance with mode 1: tx1 exit 0; tx2 exit 0 and its action phase fails (37), nothing sent; the order is spent all the same', alist([[1, imsg(dX, '100000')]]), (t) => t.exit === 0 && t.action === 37 && t.sent === 0, { a: [37] });
    await two('S2 255 messages in one order, through both transactions: tx2 exit 0, all 255 sent', alist(Array.from({ length: 255 }, (_, i) => [3, rawMsg({ dest: stdAddr(dX), value: 1000000n, body: beginCell().storeUint(i, 16).endCell() })])), (t) => t.exit === 0 && t.action === 0 && t.skipped === 0 && t.sent === 255);
    // the bounce flag and the destination's workchain leave as written
    const mc = addr(-1), mc2 = addr(-1), b1 = beginCell().storeUint(1, 32).endCell(), b2 = beginCell().storeUint(2, 32).storeRef(beginCell().storeUint(22, 8).endCell()).endCell();
    const asked = [[dX, true, '0.011', b1], [d1, false, '0.012', null], [mc, true, '0.013', b2], [mc2, false, '0.014', null]];
    const want = asked.map(([to, bounce, v, body]) => `${to.toRawString()}/${bounce}/${toNano(v)}/${(body ?? EMPTY).hash().toString('hex')}`).join();
    await two('S2/S7 four messages, bounceable and not, to the basechain and to the masterchain, mode 3: each leaves tx2 with the bounce flag, the workchain, the amount and the body as written (a bounceable message to the masterchain leaves bounceable)', alist(asked.map(([to, bounce, v, body]) => [3, imsg(to, v, { bounce, body })])), (t) => t.exit === 0 && t.action === 0 && t.skipped === 0 && t.sent === 4 && t.msgs.map((m) => `${m.dest}/${m.bounce}/${m.value}/${m.body}`).join() === want);
  });

  // ====================================================================================================================
  // S3. "Data after `^actions` in the order, and bits after the ticket in an external message, are not judged by the
  // contract": with them everything happens exactly as without them.
  // ====================================================================================================================
  await group('data that is not judged', async () => {
    const w = await mkWallet(); const ticket = await nextTicket(w); const snap = bc.snapshot(); const three = alist([[3, imsg(dX, '0.01')], [1, imsg(d1, '0.02', { bounce: true })], [3, imsg(d2, '0.03')]]);
    const tx = (t) => t ? `${t.exit}/${t.action}/${t.skipped}/` + t.msgs.map((m) => `${m.dest}:${m.value}:${m.bounce}:${m.body}`).join(',') : 'none';
    const outcome = async (r) => { const s = await st(w); return `${r.accepted ? 'accepted' : 'refused ' + r.why} | tx1 ${r.accepted ? tx(r.t1) : ''} | tx2 ${r.accepted ? tx(r.t2) : ''} | seqno ${s.seqno} used ${s.used} head ${s.head.toString('hex')} key ${s.key.toString('hex')} pending ${s.pendingKey}/${s.pendingUntil} code ${s.codeHash}`; };
    const plain = transfer(0, until(), NEED, three), plainSig = sign(w, plain);
    const ref = {}; for (const entry of ['external', 'internal']) { await bc.loadFrom(snap); bc.now = T0; const r = await enter(entry, w, ticket, plain, plainSig); ref[entry] = await outcome(r); check(`S3 the plain order, ${entry} entry (what the next checks compare with): tx1 hands over, tx2 sends the three messages`, handedOver(r, w, three) && r.t2?.exit === 0 && r.t2.action === 0 && r.t2.sent === 3, show(r)); }
    const tails = [['32 bits', (b) => b.storeUint(0xdeadbeef, 32)], ['one bit', (b) => b.storeUint(1, 1)], ['a reference holding another action list (send everything)', (b) => b.storeRef(alist([[128, imsg(d1, '0')]]))], ['bits and two references', (b) => b.storeUint(0xff, 8).storeRef(EMPTY).storeRef(alist([[128, imsg(d1, '0')]]))]];
    for (const [what, tail] of tails) { const ord = order(0, 0, until(), (b) => tail(b.storeCoins(NEED).storeRef(three))); const sig = sign(w, ord);
      for (const entry of ['external', 'internal']) { await bc.loadFrom(snap); bc.now = T0; const r = await enter(entry, w, ticket, ord, sig); const got = await outcome(r);
        check(`S3 a transfer order with ${what} after ^actions, ${entry} entry: everything as without it (accepted, the same hand-over, the same three messages, the same state)`, got === ref[entry] && handedOver(r, w, three), got === ref[entry] ? '' : `with: ${got.slice(0, 300)} | without: ${ref[entry].slice(0, 300)}`); } }
    for (const [what, tail] of [['one bit', (b) => b.storeUint(1, 1)], ['8 bits', (b) => b.storeUint(0xff, 8)], ['767 bits (the cell full)', (b) => b.storeUint(1, 255).storeUint(1, 256).storeUint(1, 256)]]) { await bc.loadFrom(snap); bc.now = T0; const r = await sendExt(w, tail(beginCell().storeBuffer(ticket)).storeRef(plain).storeRef(plainSig).endCell()); const got = await outcome(r); const dh = (await st(w)).dataHash;
      await bc.loadFrom(snap); bc.now = T0; await enter('external', w, ticket, plain, plainSig); const dh0 = (await st(w)).dataHash;
      check(`S3 an external message with ${what} after the ticket: everything as without them (accepted, the same hand-over, the same three messages, the same data cell)`, got === ref.external && dh === dh0, got === ref.external ? '' : `with: ${got.slice(0, 300)} | without: ${ref.external.slice(0, 300)}`); }
    await bc.loadFrom(snap); bc.now = T0;
  });

  // ====================================================================================================================
  // v1 S3, the table of kinds ("Kinds 1, 2, 5, 6 are unchanged"): what each kind DOES, read through the contract's
  // get-methods and shown by the next order.
  //   1  pending_key = new_key, pending_until = now + 7 days; zero withdraws a proposal        (signed by the current key)
  //   2  key = pending_key; the proposal is cleared                                            (signed by the pending key)
  //   5  new ticket chain, tickets_used = 0
  //   6  SETCODE, internal entry only (129 by external message)
  // ====================================================================================================================
  const getm = async (w, m) => (await bc.runGetMethod(w.address, m, [])).stackReader.readBigNumber();
  const big = (buf) => BigInt('0x' + buf.toString('hex'));
  await group('edges found by D1 run 2', async () => {
    // the two operation numbers are 32 bits each, and every bit counts
    { const w = await mkWallet(); const data0 = (await st(w)).dataHash; const o = transfer(0, until(), NEED, alist([[3, imsg(dX, '0.01')]])); const g = sign(w, o); const bad = [];
      for (let bit = 0; bit < 32; bit++) { const op = (OP_CARRIED ^ (1 << bit)) >>> 0; if (op === OP_RUN) continue;
        for (const [what, body, bounce] of [['signed order', beginCell().storeUint(op, 32).storeRef(o).storeRef(g).endCell(), false], ['no references, bounceable', beginCell().storeUint(op, 32).endCell(), true]]) { const b0 = await bal(w); const r = await sendInt(w, body, { bounce }); const s = await st(w); if (!(r.t1.exit === 0 && r.t1.sent === 0 && r.n === 1 && s.dataHash === data0 && (await bal(w)) > b0)) bad.push(`bit ${bit} ${what}:${show1(r.t1)}`); } }
      for (let bit = 0; bit < 32; bit++) { const op = (OP_RUN ^ (1 << bit)) >>> 0; if (op === OP_CARRIED) continue; const b0 = await bal(w); const before = await bal({ address: dX }); const r = await sendInt(w, beginCell().storeUint(op, 32).storeRef(alist([[3, imsg(dX, '1')]])).endCell(), { from: w.address, value: V }); if (!(r.t1.exit === 0 && r.t1.sent === 0 && r.n === 1 && (await st(w)).dataHash === data0 && (await bal({ address: dX })) === before)) bad.push(`run bit ${bit}:${show1(r.t1)}`); }
      check('D1 S2/C9 an operation number that differs from "carried order" or from "hand-over" in any ONE of its 32 bits is a deposit: a validly signed order under it is not run (the sequence number stays), a bounceable body under it with no references is taken (exit 0, nothing sent back), and a list under it from the wallet itself is not run', bad.length === 0 && (await getm(w, 'seqno')) === 0n, bad.slice(0, 4).join(' ')); }
    // a tag is 8 bytes of any value
    { const bad = []; for (const tagN of [Buffer.alloc(8), Buffer.alloc(8, 0xff), Buffer.from('0000000000000001', 'hex'), Buffer.from('8000000000000000', 'hex')]) { const w = await mkWallet({ at: 2 }); const chainN = new Tickets(R.bytes(32), tagN); const o = order(5, 0, until(), (b) => b.storeBuffer(chainN.head).storeBuffer(tagN)); const r = await sendCarried(w, o, sign(w, o)); if (!(r.t1.exit === 0 && (await getm(w, 'ticket_tag')) === big(tagN) && (await getm(w, 'ticket_head')) === big(chainN.head) && (await getm(w, 'tickets_used')) === 0n)) bad.push(tagN.toString('hex') + ':' + show1(r.t1) + ' tag ' + (await getm(w, 'ticket_tag')).toString(16)); }
      check('D1 S3 kind 5: the tag of the order is installed whatever its value: all zero bytes, all ones, 1 and 2^63 each become the wallet\'s ticket_tag, with the new head and tickets_used 0', bad.length === 0, bad.join(' ')); }
    // the last sequence number. KNOWN LIMIT, stated in SPEC: the wallet does not wrap.
    { const MAXSEQ = 0xffffffff; const w = await mkWallet({ seqno: MAXSEQ }); const data0 = (await st(w)).dataHash; const o = transfer(MAXSEQ, until(), NEED, alist([[3, imsg(dX, '0.01')]])); const r1 = await sendCarried(w, o, sign(w, o)); const o0 = transfer(0, until(), NEED, alist([[3, imsg(dX, '0.01')]])); const r2 = await sendCarried(w, o0, sign(w, o0));
      check('D1 S3 the sequence number does not wrap (known limit): at 4,294,967,295 an order with that number is verified and then fails (exit 5: the next number cannot be stored), nothing is sent and the data stay; an order numbered 0 is refused (121)', r1.t1.exit === 5 && r1.t1.sent === 0 && r2.t1.exit === 121 && (await st(w)).dataHash === data0 && (await getm(w, 'seqno')) === BigInt(MAXSEQ), show1(r1.t1) + ' | ' + show1(r2.t1), { c: [121] }); }
    // a transfer order with no action list
    { const w = await mkWallet(); const data0 = (await st(w)).dataHash; const o = order(0, 0, until(), (b) => b.storeCoins(NEED)); const g = sign(w, o); const r1 = await sendCarried(w, o, g); const mid = (await st(w)).dataHash; const r2 = await sendExt(w, extBody(w.tickets.ticket(1), o, g));
      check('D1 S3/C7\' a validly signed transfer order that has no action-list reference is not used up: carried, tx1 fails (exit 9), nothing is sent and the data stay; by external message the ticket is spent, tx1 exits 9, nothing is sent and the sequence number is still 0', r1.t1.exit === 9 && r1.t1.sent === 0 && mid === data0 && r2.accepted && r2.t1.exit === 9 && r2.t1.sent === 0 && (await getm(w, 'seqno')) === 0n && (await getm(w, 'tickets_used')) === 1n, show1(r1.t1) + ' | ' + show(r2), { c: [9] }); }
    // what the get-methods answer about a proposal that has expired
    { const pk = big(R.bytes(32)); const w = await mkWallet({ pendingKey: pk, pendingUntil: bc.now - 1 }); const w2 = await mkWallet({ pendingKey: pk, pendingUntil: bc.now });
      check('D1 S3 the get-methods answer what is stored: pending_key and pending_until of a proposal that expired one second ago are still the proposed key and its expiry (a reader compares pending_until with the time), as in its last second', (await getm(w, 'pending_key')) === pk && (await getm(w, 'pending_until')) === BigInt(bc.now - 1) && (await getm(w2, 'pending_key')) === pk && (await getm(w2, 'pending_until')) === BigInt(bc.now)); }
  });
  await group('kind 5', async () => {
    const w = await mkWallet({ at: 3 }); const tag2 = R.bytes(8); const chain2 = new Tickets(R.bytes(32), tag2);
    const o5 = order(5, 0, until(), (b) => b.storeBuffer(chain2.head).storeBuffer(tag2)); const r = await sendExt(w, extBody(w.tickets.ticket(4), o5, sign(w, o5)));
    check('v1 S3 kind 5, by external message at ticket number 3 of the old chain: tx1 exits 0 and sends nothing; the get-methods answer the new head, the new tag, tickets_used 0 and seqno 1; the key and the proposal are untouched',
      r.accepted && r.t1.exit === 0 && r.t1.sent === 0 && r.n === 1 && (await getm(w, 'ticket_head')) === big(chain2.head) && (await getm(w, 'ticket_tag')) === big(tag2) && (await getm(w, 'tickets_used')) === 0n && (await getm(w, 'seqno')) === 1n && (await getm(w, 'pq_public_key')) === big(w.key.publicKey) && (await getm(w, 'pending_key')) === 0n && (await getm(w, 'pending_until')) === 0n, show(r));
    const o = transfer(1, until(), NEED, one), g = sign(w, o); const b0 = await bal(w); const tries = []; for (const t of [w.tickets.ticket(5), w.tickets.ticket(4), w.tickets.ticket(3), chain2.ticket(2), chain2.head]) { const q = await sendExt(w, extBody(t, o, g)); tries.push(q.accepted ? 'accepted' : q.why); }
    check('v1 S3 kind 5: after it the old chain is dead and the new one starts at its first ticket: the old chain\'s next ticket, the one just shown and the old head, and the new chain\'s second ticket and its head itself, are each refused before acceptance (120) at no cost', tries.join() === '120,120,120,120,120' && (await bal(w)) === b0, tries.join(' '), { c: [120] });
    const ok = await sendExt(w, extBody(chain2.ticket(1), o, g));
    check('v1 S3 kind 5: the new chain\'s first ticket is accepted: tx1 exit 0, hand-over sent; tickets_used 1, the head is that ticket', handedOver(ok, w, one) && (await getm(w, 'tickets_used')) === 1n && (await getm(w, 'ticket_head')) === big(chain2.ticket(1)) && (await getm(w, 'seqno')) === 2n, show(ok));
    // by carried order: no ticket is spent on the way
    const z = await mkWallet({ at: 3 }); const tag3 = R.bytes(8); const chain3 = new Tickets(R.bytes(32), tag3); const z5 = order(5, 0, until(), (b) => b.storeBuffer(chain3.head).storeBuffer(tag3)); const cz = await sendCarried(z, z5, sign(z, z5));
    check('v1 S3 kind 5, carried: tx1 exits 0 and sends nothing; new head, new tag, tickets_used 0 (it was 3), seqno 1', cz.t1.exit === 0 && cz.t1.sent === 0 && (await getm(z, 'ticket_head')) === big(chain3.head) && (await getm(z, 'ticket_tag')) === big(tag3) && (await getm(z, 'tickets_used')) === 0n && (await getm(z, 'seqno')) === 1n, show(cz));
    // SPEC section 3 (known limit): the contract does not judge the head a kind-5 order names. Naming the present head is accepted,
    // and by external message it moves the head back, so that a ticket already shown is accepted once more.
    { const y = await mkWallet({ at: 3 }); const tagY = R.bytes(8); const o5y = order(5, 0, until(), (b) => b.storeBuffer(y.tickets.ticket(3)).storeBuffer(tagY)); const ry = await sendCarried(y, o5y, sign(y, o5y)); const sy = await st(y);
      const o5e = order(5, 1, until(), (b) => b.storeBuffer(y.tickets.ticket(3)).storeBuffer(tagY)); const re = await sendExt(y, extBody(y.tickets.ticket(4), o5e, sign(y, o5e))); const se = await st(y); const oy = transfer(2, until(), NEED, one); const again = await sendExt(y, extBody(y.tickets.ticket(4), oy, sign(y, oy)));
      check('S3 kind 5 naming the PRESENT head is accepted (known limit): carried, tx1 exits 0, the head stays and tickets_used goes to 0; by external message showing ticket 4 and naming head 3 again, tx1 exits 0 and the head is back at number 3 with tickets_used 0; ticket 4, shown once already, is then accepted again with a new order', ry.t1.exit === 0 && sy.head.equals(y.tickets.ticket(3)) && sy.used === 0 && re.accepted && re.t1.exit === 0 && se.head.equals(y.tickets.ticket(3)) && se.used === 0 && again.accepted && again.t1.exit === 0, `carried ${ry.t1.exit} used ${sy.used}; external ${re.accepted ? re.t1.exit : re.why} used ${se.used}; again ${again.accepted ? again.t1.exit : again.why}`); }
    // SPEC C3', the exception stated there: after an owner-signed kind 5 that names a head already used, the SAME external
    // message is accepted a second time; its order is then refused (121), nothing is sent and nothing but the fee and the ticket changes.
    { const y = await mkWallet({ at: 3 }); const tagY = R.bytes(8); const o5 = order(5, 0, until(), (b) => b.storeBuffer(y.tickets.ticket(3)).storeBuffer(tagY)); const msg = extBody(y.tickets.ticket(4), o5, sign(y, o5));
      const b0 = await bal(y); const r1 = await sendExt(y, msg); const s1 = await st(y); const b1 = await bal(y); const r2 = await sendExt(y, msg); const s2 = await st(y); const b2 = await bal(y); const r3 = await sendExt(y, msg);
      check("C3' exception (kind 5 naming a used head, signed by the owner): the same external message is accepted a second time, exits 121 and sends nothing; the sequence number stays, the ticket is used once more (the head moves to it), and the fee is that of a run that verifies nothing (under a quarter of the first); a third time it is not accepted", r1.accepted && r1.t1.exit === 0 && r2.accepted && r2.t1.exit === 121 && r2.t1.sent === 0 && s2.seqno === s1.seqno && s1.head.equals(y.tickets.ticket(3)) && s2.head.equals(y.tickets.ticket(4)) && s1.used === 0 && s2.used === 1 && b2 < b1 && (b1 - b2) * 4n < b0 - b1 && !r3.accepted, `first ${r1.accepted ? r1.t1.exit : r1.why}; second ${r2.accepted ? r2.t1.exit + ' sent ' + r2.t1.sent : r2.why}; seqno ${s1.seqno} -> ${s2.seqno}; used ${s1.used} -> ${s2.used}; paid ${b0 - b1} then ${b1 - b2}; third ${r3.accepted ? 'ACCEPTED ' + r3.t1.exit : 'not accepted'}`); }
  });

  await group('kinds 1 and 2', async () => {
    const snapK = bc.snapshot();   // the clock is moved in this group: everything is put back at its end
    const k = await mkWallet(); const K2 = nativeKey(), K3 = nativeKey(); const WEEK = 604800; let seq = 0;
    const carry = async (ord, key) => sendCarried(k, ord, sign(k, ord, key));
    const quiet = (r) => r.t1.exit === 0 && r.t1.sent === 0 && r.n === 1;
    const state = async () => `${await getm(k, 'pq_public_key') === big(k.key.publicKey) ? 'K1' : await getm(k, 'pq_public_key') === big(K2.publicKey) ? 'K2' : '?'} pending ${((p) => p === 0n ? 'none' : p === big(K2.publicKey) ? 'K2' : p === big(K3.publicKey) ? 'K3' : '?')(await getm(k, 'pending_key'))} until ${Number(await getm(k, 'pending_until')) - bc.now} seqno ${await getm(k, 'seqno')}`;
    let r = await carry(order(1, seq, until(), (b) => b.storeBuffer(K2.publicKey)));
    check('v1 S3 kind 1: a proposal signed by the current key: tx1 exits 0, sends nothing; pending_key is the new key, pending_until is now + 604,800 s exactly, the key in force is still the old one, seqno 1', quiet(r) && (await state()) === `K1 pending K2 until ${WEEK} seqno 1`, await state()); seq = 1;
    const t1 = transfer(seq, until(), NEED, one); r = await carry(t1, K2);
    check('v1 S3 kind 1/C8: while it is only proposed the new key signs no transfer: (123), nothing sent, nothing changes', refused1(r, 123) && (await state()) === `K1 pending K2 until ${WEEK} seqno 1`, show(r), { c: [123] });
    r = await carry(t1); check('v1 S3 kind 1: the old key still signs while another is proposed: the transfer runs (tx1 exit 0, hand-over sent)', handedOver(r, k, one) && (await state()) === `K1 pending K2 until ${WEEK} seqno 2`, show(r)); seq = 2;
    bc.now = T0 + 50; r = await carry(order(1, seq, until(), (b) => b.storeBuffer(K3.publicKey)));
    check('v1 S3 kind 1/C8: a second proposal 50 s later overwrites the first: pending_key is the newer key and its seven days start again', quiet(r) && (await state()) === `K1 pending K3 until ${WEEK} seqno 3`, await state()); seq = 3;
    r = await carry(order(2, seq, until()), K2); check('v1 S3 kind 2/C8: a confirmation signed by the OVERWRITTEN key: (123); nothing changes', refused1(r, 123) && (await state()) === `K1 pending K3 until ${WEEK} seqno 3`, show(r), { c: [123] });
    r = await carry(order(1, seq, until(), (b) => b.storeUint(0, 256)));
    check('v1 S3 kind 1: "zero withdraws a proposal": pending_key 0 and pending_until 0; the key in force stays', quiet(r) && (await getm(k, 'pending_key')) === 0n && (await getm(k, 'pending_until')) === 0n && (await getm(k, 'pq_public_key')) === big(k.key.publicKey) && (await getm(k, 'seqno')) === 4n, await state()); seq = 4;
    r = await carry(order(2, seq, until()), K3); check('v1 S3 kind 2/C8: a confirmation signed by the WITHDRAWN key: (127); nothing changes', refused1(r, 127) && (await getm(k, 'pq_public_key')) === big(k.key.publicKey) && (await getm(k, 'seqno')) === 4n, show(r), { c: [127] });
    r = await carry(order(1, seq, until(), (b) => b.storeBuffer(K2.publicKey))); seq = 5; const conf = order(2, seq, until()); const proposed = quiet(r);
    r = await carry(conf); check('v1 S3 kind 2: a confirmation signed by the CURRENT key: (123)', proposed && refused1(r, 123), show(r), { c: [123] });
    r = await carry(conf, K2);
    check('v1 S3 kind 2: a confirmation signed by the pending key, in the same second as the proposal (SPEC names no waiting time): tx1 exits 0, sends nothing; the key in force is the new one, pending_key 0, pending_until 0, seqno 6', quiet(r) && (await getm(k, 'pq_public_key')) === big(K2.publicKey) && (await getm(k, 'pending_key')) === 0n && (await getm(k, 'pending_until')) === 0n && (await getm(k, 'seqno')) === 6n, await state()); seq = 6;
    const t2 = transfer(seq, until(), NEED, one); r = await carry(t2);
    check('v1 S3 kind 2: after the confirmation the old key signs nothing: its transfer is refused (123)', refused1(r, 123) && (await getm(k, 'seqno')) === 6n, show(r), { c: [123] });
    r = await carry(t2, K2); check('v1 S3 kind 2: after the confirmation the new key signs: its transfer runs (tx1 exit 0, hand-over sent, tx2 pays)', handedOver(r, k, one) && r.t2?.exit === 0 && r.t2.sent === 1 && (await getm(k, 'seqno')) === 7n, show(r));
    r = await carry(order(2, 7, until()), K2); check('v1 S3 kind 2: a second confirmation, with nothing pending any more: (127)', refused1(r, 127), show(r), { c: [127] });
    await bc.loadFrom(snapK); bc.now = T0;
  });

  await group('kind 6', async () => {
    const other = code2 ?? await require('../src/compile').compile(fs.readFileSync(__dirname + '/../contracts/wallet.tolk', 'utf8') + '\nget fun version(): int { return 2; }\n');
    if (other.hash().equals(code.hash())) throw new Error('the other code is the same code');
    const x = await mkWallet(); const s0 = await st(x); const o6 = order(6, 0, until(), (b) => b.storeRef(other)); const sig = sign(x, o6); const ver = async () => { try { return Number(await getm(x, 'version')); } catch (e) { return null; } };
    let r = await sendCarried(x, o6, junk()); let s = await st(x);
    check('v1 S3 kind 6, carried, forged signature: (123); the code and the data stay', refused1(r, 123) && s.codeHash === s0.codeHash && s.dataHash === s0.dataHash && (await ver()) === null, show(r), { c: [123] });
    r = await sendExt(x, extBody(x.tickets.ticket(1), o6, sig)); s = await st(x);
    check('v1 S3 kind 6, validly signed, by EXTERNAL message: (129); the code stays, the sequence number stays, the ticket is spent', refused1(r, 129) && s.codeHash === s0.codeHash && s.seqno === 0 && s.used === 1 && (await ver()) === null, show(r), { c: [129] });
    r = await sendCarried(x, o6, sig); s = await st(x);
    check('v1 S3 kind 6, the same signed order CARRIED: tx1 exits 0 and sends nothing; the account\'s code is the code named; the data keeps its layout and values with seqno 1; the new code\'s get-method answers', r.t1.exit === 0 && r.t1.action === 0 && r.t1.sent === 0 && r.n === 1 && s.codeHash === other.hash().toString('hex') && s.seqno === 1 && s.used === 1 && s.key.equals(x.key.publicKey) && s.pendingKey === 0n && s.head.equals(x.tickets.ticket(1)) && (await ver()) === 2, show(r) + `; version ${await ver()}`);
    r = await sendCarried(x, o6, sig); check('v1 S3 kind 6/C3\': the same order carried again is refused (121)', refused1(r, 121), show(r), { c: [121] });
    const t = transfer(1, until(), NEED, one); r = await sendExt(x, extBody(x.tickets.ticket(2), t, sign(x, t)));
    check('v1 S3 kind 6: under the new code the wallet keeps working with the same key, chain and sequence number: the next order by external message runs (tx1 exit 0, hand-over sent, tx2 pays)', handedOver(r, x, one) && r.t2?.exit === 0 && r.t2.sent === 1 && (await st(x)).seqno === 2, show(r));
  });

  // ====================================================================================================================
  // Send modes again, each as the ONLY action of a signed order, through both transactions: this is what shows whether
  // the order is spent. 256 signatures; the longest part of the run.
  // ====================================================================================================================
  const signedMode = async (w, code0, m, pos) => {
    const X = [m, imsg(dX, '0.01')], c1 = [3, imsg(d1, '0.02')], c2 = [3, imsg(d2, '0.03')];
    await setBal(w, START); const s = await st(w); const actions = alist(pos === 'only' ? [X] : pos === 'last' ? [c1, c2, X] : [X, c1, c2]); const ord = transfer(s.seqno, until(), NEED, actions); const sig = sign(w, ord); const body = extBody(await nextTicket(w), ord, sig);
    const r = await sendExt(w, body); const s2 = await st(w); const want = model(m, pos); const got = r.accepted && r.t2 ? seen(r.t2, await bal(w), START) : null; await setBal(w, START); const again = await sendExt(w, body);
    check(`S1/S2/C10/C3' mode ${m} (${bits(m)}) as ${pos === 'only' ? 'the only action' : pos === 'last' ? 'the LAST of three actions' : 'the FIRST (not last) of three actions'} of a signed order: tx1 exits 0, hands over and the order is spent; tx2: ${want.text}; the account stays and the same message is not accepted again (120)`,
      handedOver(r, w, actions) && !!got && same(got, want) && s2.type === 'active' && s2.seqno === s.seqno + 1 && s2.used === s.used + 1 && s2.codeHash === code0 && !again.accepted && again.why === 120, r.accepted ? `tx1 exit ${r.t1.exit}; tx2 ` + (got ? tell(got) : 'missing') : show(r), codesOf(want));
  };
  await group('send modes, signed orders', async () => {
    const w = await mkWallet(); const code0 = (await st(w)).codeHash;
    for (let m = 0; m < 256; m++) await signedMode(w, code0, m, 'only');
  });
  // The same through signed orders at the two positions of a longer list: every mode with +32, +64 or +128 (224 modes),
  // and twelve of the others (with and without +1, +2, +4, +8, +16). 472 more signatures.
  await group('send modes in a longer list, signed orders', async () => {
    const w = await mkWallet(); const code0 = (await st(w)).codeHash; const others = [0, 1, 2, 3, 4, 6, 8, 10, 16, 17, 18, 19];
    for (const pos of ['last', 'first']) for (let m = 0; m < 256; m++) if ((m & 224) || others.includes(m)) await signedMode(w, code0, m, pos);
  });

  // ====================================================================================================================
  // Four sweeps for classes of faults that further mutants showed the checks above did not hold:
  // every kind byte (not five of them); what an order of each kind does to a proposal that is pending or has expired;
  // data after the end of an order of every kind; the network id in the signed message; the code a library cell gives
  // when it stands where the rest of the list should.
  // ====================================================================================================================
  await group('D1: every kind byte', async () => {
    const w = await mkWallet(); const s0 = await st(w); const snap = bc.snapshot(); const ticket = w.tickets.ticket(1); const tag2 = R.bytes(8), chain2 = new Tickets(R.bytes(32), tag2); const d = addr(); const known = [0, 1, 2, 5, 6];
    const wrong = []; let n = 0; const shapes = [['a head, a tag and a code cell (what kinds 1, 5 and 6 read)', (b) => b.storeBuffer(chain2.head).storeBuffer(tag2).storeRef(code), ['external', 'internal']], ['a need and an action list (what kind 0 reads)', (b) => b.storeCoins(NEED).storeRef(alist([[3, imsg(d, '0.01')]])), ['internal']]];
    for (let kind = 0; kind < 256; kind++) { if (known.includes(kind)) continue; n++; for (const [, fill, entries] of shapes) { const o = order(kind, 0, until(), fill); const sig = sign(w, o);
      for (const entry of entries) { await bc.loadFrom(snap); bc.now = T0; const q = await enter(entry, w, ticket, o, sig); const s = await st(w);
        const same = s.seqno === 0 && s.key.equals(s0.key) && s.pendingKey === 0n && s.pendingUntil === 0 && s.codeHash === s0.codeHash && (entry === 'internal' ? s.dataHash === s0.dataHash : s.used === 1 && s.head.equals(ticket));
        if (!(refused1(q, 124) && same)) wrong.push(`${kind} ${entry}: ${show(q)}`); } } }
    await bc.loadFrom(snap); bc.now = T0;
    check('v1 S3 the table of kinds, D1: each of the 251 kind bytes that the table does not name (all but 0, 1, 2, 5, 6), validly signed, is refused with 124 on both entries when the order holds what kinds 1, 5 and 6 read, and on the internal entry when it holds what a transfer reads: the sequence number, the key, the proposal, the code and (internal entry) the whole data cell are as before; by external message the ticket is spent and nothing else changes', n === 251 && wrong.length === 0, `${n} kinds; wrong: ${wrong.slice(0, 3).join(' | ')}`, { c: [124] });
  });
  await group('D1: a proposal under every kind', async () => {
    const k2 = nativeKey(), pk2 = big(k2.publicKey); const tag2 = R.bytes(8), chain2 = new Tickets(R.bytes(32), tag2); const d = addr(); const other = code2 ?? await require('../src/compile').compile(fs.readFileSync(__dirname + '/../contracts/wallet.tolk', 'utf8') + '\nget fun version(): int { return 2; }\n'); const otherHash = other.hash().toString('hex');
    const states = [['no proposal', {}], ['a proposal pending', { pendingKey: pk2, pendingUntil: T0 + 1000 }], ['a proposal that has expired', { pendingKey: pk2, pendingUntil: T0 - 1 }]];
    const cases = [['a transfer (kind 0)', () => transfer(0, until(), NEED, alist([[3, imsg(d, '0.01')]])), ['external', 'internal'], 0, () => true], ['a new ticket chain (kind 5)', () => order(5, 0, until(), (b) => b.storeBuffer(chain2.head).storeBuffer(tag2)), ['external', 'internal'], 0, (s) => s.head.equals(chain2.head) && s.used === 0],
      ['new code (kind 6)', () => order(6, 0, until(), (b) => b.storeRef(other)), ['internal'], 0, (s) => s.codeHash === otherHash], ['an unknown kind (9)', () => order(9, 0, until()), ['external', 'internal'], 124, () => true]];
    for (const [sn, state] of states) for (const [cn, mk, entries, exit, effect] of cases) for (const entry of entries) { const w = await mkWallet(state); const s0 = await st(w); const o = mk(); const r = await enter(entry, w, w.tickets.ticket(1), o, sign(w, o)); const s = await st(w);
      check(`v1 S3 the table of kinds, D1: ${cn} with ${sn}, ${entry} entry: tx1 exits ${exit}; the key, the proposed key and its expiry are exactly as before (only kinds 1 and 2 touch a proposal)${exit === 0 ? ', the sequence number is 1 and the order has its effect' : ''}`, r.accepted && r.t1.exit === exit && s.type === 'active' && s.key.equals(s0.key) && s.pendingKey === s0.pendingKey && s.pendingUntil === s0.pendingUntil && s.pendingKey === (state.pendingKey ?? 0n) && s.seqno === (exit === 0 ? 1 : 0) && (exit !== 0 || effect(s)), `${show(r)}; pending ${s0.pendingKey ? 'set' : 0}/${s0.pendingUntil} -> ${s.pendingKey ? (s.pendingKey === s0.pendingKey ? 'the same' : 'ANOTHER') : 0}/${s.pendingUntil}`, exit ? { c: [exit] } : {}); }
  });
  await group('D1: data after the end of an order of kinds 1, 5 and 6', async () => {
    const k2 = nativeKey(), pk2 = big(k2.publicKey); const tag2 = R.bytes(8), chain2 = new Tickets(R.bytes(32), tag2); const d = addr(); const other = code2 ?? await require('../src/compile').compile(fs.readFileSync(__dirname + '/../contracts/wallet.tolk', 'utf8') + '\nget fun version(): int { return 2; }\n'); const otherHash = other.hash().toString('hex');
    const tails = [['8 bits', (b) => b.storeUint(0xff, 8)], ['one bit', (b) => b.storeBit(1)], ['a reference holding an action list (send everything)', (b) => b.storeRef(alist([[128, imsg(d, '0')]]))], ['bits and two references', (b) => b.storeUint(5, 3).storeRef(EMPTY).storeRef(alist([[128, imsg(d, '0')]]))]];
    const kinds = [['a proposal (kind 1)', 1, (b) => b.storeBuffer(k2.publicKey), ['external', 'internal'], (s) => s.pendingKey === pk2 && s.pendingUntil === T0 + 7 * 86400], ['a new ticket chain (kind 5)', 5, (b) => b.storeBuffer(chain2.head).storeBuffer(tag2), ['external', 'internal'], (s) => s.head.equals(chain2.head) && s.used === 0 && s.pendingKey === 0n], ['new code (kind 6)', 6, (b) => b.storeRef(other), ['internal'], (s) => s.codeHash === otherHash && s.pendingKey === 0n]];
    for (const [kn, kind, fill, entries, effect] of kinds) for (const [tn, tail] of tails) for (const entry of entries) { const w = await mkWallet(); const b0 = await bal({ address: d }); const o = order(kind, 0, until(), (b) => tail(fill(b))); const r = await enter(entry, w, w.tickets.ticket(1), o, sign(w, o)); const s = await st(w);
      check(`S3 D1: ${kn} with ${tn} after what the kind reads, ${entry} entry: the wallet runs it as without them (tx1 exits 0 and sends nothing, the sequence number is 1, the kind has its effect, the key stays)`, r.accepted && r.t1.exit === 0 && r.t1.sent === 0 && r.n === 1 && s.seqno === 1 && s.key.equals(w.key.publicKey) && effect(s) && (await bal({ address: d })) === b0, show(r)); }
  });
  await group('D1: the network id in the signed message', async () => {
    const cfg0 = bc.config; const signNet = (w, ord, net) => { nsig++; return pack(w.key.sign(beginCell().storeInt(net, 32).storeAddress(w.address).storeRef(ord).endCell().hash())); }; const wrong = []; let n = 0;
    try { for (const id of [-238, -240, -3, -2, 0, 1, 2, 0x7ffffffe, -0x80000000]) { const c = Dictionary.loadDirect(Dictionary.Keys.Int(32), Dictionary.Values.Cell(), cfg0); c.set(19, beginCell().storeInt(id, 32).endCell()); bc.setConfig(beginCell().storeDictDirect(c).endCell());
        for (const [net, exp] of [[id, 0], [id ^ 1, 123], [id === 0x7ffffffe ? id - 2 : id + 2, 123], [NET, 123]]) { n++; const w = await mkWallet(); const o = order(1, 0, until(), (b) => b.storeUint(0, 256)); const r = await sendCarried(w, o, signNet(w, o, net)); const s = await st(w); if (!(r.accepted && r.t1.exit === exp && s.seqno === (exp === 0 ? 1 : 0))) wrong.push(`chain ${id}, signed for ${net}: ${show(r)}`); } } } finally { bc.setConfig(cfg0); }
    check('v1 S3 the signed message, D1: the network id in it is the chain\'s global id, every bit: on chains whose id is set to -238, -240, -3, -2, 0, 1, 2, 2^31-2 and -2^31, an order signed for that id runs (exit 0) and one signed for the id with its lowest bit turned, for the id two away, or for the mainnet\'s is refused (123)', n === 36 && wrong.length === 0, `${n} orders; wrong: ${wrong.slice(0, 3).join(' | ')}`, { c: [123] });
  });
  await group('D1: a library cell where the rest of the list should be', async () => {
    const w = await mkWallet({ balance: '50' }); const d = addr(); const good = alist([[3, imsg(d, '0.3')]]); const lib = beginCell().storeUint(2, 8).storeBuffer(good.hash()).endCell({ exotic: true }); const list = action(lib, 3, imsg(d, '0.2')); const b0 = await bal({ address: d });
    const o = transfer(0, until(), NEED, list); const r = await sendCarried(w, o, sign(w, o)); const s = await st(w);
    check('S3 D1: an action whose first reference (the rest of the list) is a library cell that is not published: the first transaction hands the list over, the second refuses it with 130 (not an action list) and sends nothing; the order is used', handedOver(r, w, list) && r.t2 !== null && r.t2.exit === 130 && r.t2.sent === 0 && s.seqno === 1 && (await bal({ address: d })) === b0, show(r), { c: [130] });
  });

  // ====================================================================================================================
  // S3. Every exit code SPEC names is produced by a named check above (counted only when that check passed).
  // ====================================================================================================================
  for (const [c, what] of Object.entries(SPEC_COMPUTE)) { const n = producedC.get(Number(c)) ?? 0; check(`S3 exit code ${c} (${what}) is produced by a named check`, n > 0, `${n} checks`); }
  { const spec = fs.readFileSync(__dirname + '/../SPEC.md', 'utf8').replace(/\s+/g, ' ');
    check('S3 exit code 119 (v1\'s "send mode or message type not allowed") is not asked for: SPEC says in so many words "except 119, which this contract never gives", and no transaction of this run exited with 119', spec.includes('except 119, which this contract never gives') && !seenExit.has(119), `exit codes seen in this run: ${[...seenExit].sort((a, b) => a - b).join(' ')}`); }
  for (const [a, what] of Object.entries(SPEC_ACTION)) { const n = producedA.get(Number(a)) ?? 0; check(`S2 action-phase result ${a} (${what}) is produced by a named check`, n > 0, `${n} checks`); }
  } catch (e) { if (!(e instanceof Stop)) throw e; }
  const produced = { compute: [...producedC.keys()].sort((a, b) => a - b), action: [...producedA.keys()].sort((a, b) => a - b), actionFailuresSeen: [...seenActionFail].sort((a, b) => a - b) };
  log(`CODES  SPEC names ${Object.keys(SPEC_COMPUTE).join(' ')} (compute) and ${Object.keys(SPEC_ACTION).join(' ')} (action phase); produced by passing checks: ${produced.compute.join(' ')} (compute), ${produced.action.join(' ')} (action phase); every failing action-phase result seen in this run: ${produced.actionFailuresSeen.join(' ')}`);
  return { pass, failed, errors, produced, transactions: ntx, signatures: nsig, seed: R.describe, globalVersion };
}

module.exports = { run };

if (require.main === module) (async () => {
  const { compile } = require('../src/compile'); const code = await compile(fs.readFileSync(__dirname + '/../contracts/wallet.tolk', 'utf8')); const t0 = Date.now();
  const r = await run(code, { log: console.log });
  console.log(`\n${r.pass} passed, ${r.failed.length} failed, ${r.errors.length} groups stopped by an error  (${((Date.now() - t0) / 1000).toFixed(0)} s; ${r.transactions} transactions, ${r.signatures} signatures; ${r.seed})`);
  if (r.failed.length) console.log('failed:\n  ' + r.failed.join('\n  '));
  process.exit(r.failed.length || r.errors.length ? 1 : 0);
})().catch((e) => { console.log('ERROR', String(e.stack || e).split('\n').slice(0, 6).join('\n')); process.exit(1); });
