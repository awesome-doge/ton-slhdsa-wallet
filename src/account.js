// Signer side of ton-slhdsa-wallet. Everything but transfers is as in the restricted wallet (restricted/account.js): keys, tickets, orders of the other kinds.
// A transfer order carries a W5-style action list (up to 255 send-message actions, any mode but "destroy", StateInit allowed);
// the wallet hands it to itself and runs it in a second transaction.
const { beginCell, storeMessageRelaxed, loadMessageRelaxed, internal, Address, Cell, Dictionary } = require('@ton/core');
const A1 = require('../restricted/account'); const { Account, fwdFee } = A1;
// gas prices as read from mainnet on 2026-12-05 (ConfigParam 21 basechain, 20 masterchain): a flat part, then a price per gas in 1/65536 nanogram
const GAS = Object.freeze({ '0': Object.freeze({ flatLimit: 100n, flatPrice: 6667n, price: 4369067n }), '-1': Object.freeze({ flatLimit: 100n, flatPrice: 1000000n, price: 655360000n }) });
const gasFee = (wc, gas, prices = GAS) => { const p = prices[String(wc)]; const g = BigInt(gas); return g <= p.flatLimit ? p.flatPrice : p.flatPrice + ((g - p.flatLimit) * p.price + 65535n) / 65536n; };
// A wallet app should read the gas prices from the chain and pass them in (`gasPrices`); these are the fallback.
const HANDOVER_GAS = 500000; const handoverValue = (wc, prices = GAS) => gasFee(wc, HANDOVER_GAS, prices); const ACTION_SEND_MSG = 0x0ec3c86d; const OP_RUN = 0x70717735; const MAX_ACTIONS = 255;
// per transaction, from global version 15: a body shared by several messages counts once per message
const MAX_TOTAL_MSG_CELLS = 20480, MAX_TOTAL_MSG_BITS = 5242880, MAX_MSG_CELLS = 8192;
// An option is the object's own property, never an inherited one. `gasPrices` is this library's own option: the restricted
// account below does not know it, so it is taken out before the options are handed down. null is refused, as for the others.
const own = (o, k) => { if (o === null || typeof o !== 'object' || !Object.hasOwn(o, k)) return null; const v = o[k]; /* read ONCE: what is judged is what is returned */ if (v === undefined) return null; if (v === null) throw new Error('the account option ' + k + ' is null: leave it out to take the default'); return v; };
const without = (o, k) => { if (o === null || typeof o !== 'object' || Array.isArray(o)) return o; const c = {}; for (const x of Object.keys(o)) if (x !== k) c[x] = o[x]; return c; };
const gasTable = (g) => { const mine = {}; for (const wc of ['0', '-1']) { const p = g === null || typeof g !== 'object' ? null : g[wc]; const flatLimit = p ? p.flatLimit : undefined, flatPrice = p ? p.flatPrice : undefined, price = p ? p.price : undefined; /* each field is read ONCE, and what is judged is what is kept, as with the forwarding prices: a table that answers differently when read again cannot leave a price that was never judged */ if (typeof flatLimit !== 'bigint' || typeof flatPrice !== 'bigint' || typeof price !== 'bigint') throw new Error('gasPrices must give flatLimit, flatPrice and price (BigInt) for workchains 0 and -1'); if (flatLimit < 0n || flatPrice < 0n || price <= 0n) throw new Error('gasPrices must not be negative, and the price of gas not zero'); mine[wc] = Object.freeze({ flatLimit, flatPrice, price }); } return Object.freeze(mine); /* the account's own copy: the caller's table can change afterwards */ };
const stat = (c, seen = new Set()) => { if (!c) return { cells: 0, bits: 0 }; const h = c.hash().toString('hex'); if (seen.has(h)) return { cells: 0, bits: 0 }; seen.add(h); let cells = 1, bits = c.bits.length; for (const r of c.refs) { const s = stat(r, seen); cells += s.cells; bits += s.bits; } return { cells, bits }; };
// one message as the caller describes it: { to, value, bounce, body, init, mode }
const message = (m) => beginCell().store(storeMessageRelaxed(internal({ to: m.to, value: m.value, bounce: m.bounce ?? false, body: m.body, init: m.init }))).endCell();
// the action list in the node's own format (OutList): each action points at the previous one
function actionList(items) { let list = beginCell().endCell(); for (const [mode, msg] of items) list = beginCell().storeRef(list).storeUint(ACTION_SEND_MSG, 32).storeUint(mode, 8).storeRef(msg).endCell(); return list; }
const handover = (actions) => beginCell().storeUint(OP_RUN, 32).storeRef(actions).endCell();
// The options of send and orderWith: a plain object whose own properties are `need` and `unchecked` and nothing else, and
// `unchecked` is true or false itself. Inherited or misspelt options and a text in place of a boolean are refused
// Each of them once switched the checks off, or left a default in place, without a word.
const options = (o) => { if (o === undefined) return {}; if (o === null || typeof o !== 'object' || ![Object.prototype, null].includes(Object.getPrototypeOf(o))) throw new Error('the options must be a plain object'); for (const k of Reflect.ownKeys(o)) if (k !== 'need' && k !== 'unchecked') throw new Error('an option this method does not know: ' + String(k)); for (const k of ['need', 'unchecked']) { const g = Object.getOwnPropertyDescriptor(o, k); if (g && !('value' in g)) throw new Error(k + ' must be a value, not a getter'); } const d = Object.getOwnPropertyDescriptor(o, 'unchecked'); const u = d ? d.value : false; if (u !== undefined && typeof u !== 'boolean') throw new Error('unchecked must be true or false'); const n = Object.getOwnPropertyDescriptor(o, 'need'); return { need: n ? n.value : undefined, unchecked: u === true }; };
class Account2 extends Account {
  constructor(code, key, ticketSecret, opt = {}) { const gas = own(opt, 'gasPrices'); const table = gas === null ? GAS : gasTable(gas); /* judged BEFORE the account below copies the ticket secret: a refusal here must leave no copy behind */ super(code, key, ticketSecret, without(opt, 'gasPrices')); this.gasPrices = table; }
  static attach(address, key, ticketSecret, tag, opt = {}) { const gas = own(opt, 'gasPrices'); const table = gas === null ? GAS : gasTable(gas); const x = Object.setPrototypeOf(Account.attach(address, key, ticketSecret, tag, without(opt, 'gasPrices')), Account2.prototype); x.gasPrices = table; return x; }
  // `need` is what the balance must hold for the hand-over: its value (500,000 gas at the wallet's own chain's price, plus a fifth
  // in case the price has risen since it was read) and twice its forwarding fee, plus 0.01.
  // What the actions themselves then spend is not part of it: like a Wallet V5 order, an action the balance cannot cover
  // is skipped (with +2 in its mode) or fails the second transaction (without).
  needFor(actions) { return handoverValue(this.address.workChain, this.gasPrices ?? GAS) * 6n / 5n + 2n * fwdFee(this.address.workChain, this.address.workChain, handover(actions), this.prices) + 10000000n; }
  // msgs: [{ to, value, bounce, body, init, mode }]; mode defaults to 3. `unchecked` is for the tests.
  send(seqno, validUntil, msgs, opt) { const { need, unchecked } = options(opt); if (!unchecked) { if (msgs.length > MAX_ACTIONS) throw new Error('an order holds at most ' + MAX_ACTIONS + ' messages'); let cells = 0, bits = 0;
      msgs.forEach((m) => { const mode = m.mode ?? 3; if (!Number.isInteger(mode) || mode < 0 || mode > 255) throw new Error('send mode out of range'); if (mode & 32) throw new Error('a send mode with +32 would delete the account: the wallet refuses it'); if (!(m.to instanceof Address) || ![0, -1].includes(m.to.workChain)) throw new Error('the destination must be an address in workchain 0 or -1'); if (m.to.equals(this.address)) throw new Error('an order cannot send a message to the wallet itself: the wallet refuses the whole list'); const s = stat(message(m)); if (s.cells > MAX_MSG_CELLS) throw new Error('one message holds at most ' + MAX_MSG_CELLS + ' cells'); cells += s.cells; bits += s.bits; });
      if (cells > MAX_TOTAL_MSG_CELLS || bits > MAX_TOTAL_MSG_BITS) throw new Error('the messages of one order are together too large: the node would drop some of them'); }
    return this.orderWith(seqno, validUntil, actionList(msgs.map((m) => [m.mode ?? 3, message(m)])), { need, unchecked }); }
  // an order from a ready-made action list
  orderWith(seqno, validUntil, actions, opt) { const { need, unchecked } = options(opt); if (!unchecked && need !== undefined) { if (typeof need !== 'bigint') throw new Error('need must be a BigInt (nanograms)'); if (need < handoverValue(this.address.workChain, this.gasPrices ?? GAS)) throw new Error('need is below the value of the hand-over: the wallet would accept the order, spend a ticket and never run it'); }
    const order = this.order(0, seqno, validUntil, (b) => b.storeCoins(need ?? this.needFor(actions)).storeRef(actions), { unchecked });
    // In checked mode the order is read back with the reader a signer uses, and is not returned if that reader would not show
    // it as clean: the library builds no order that its own reader refuses, whatever the entries answered while they were checked.
    if (!unchecked) { const d = describe(order, this.address, this.gasPrices ?? GAS); if (d.refusals.length) throw new Error('the wallet would refuse this order: message ' + d.refusals[0].message + ', ' + d.refusals[0].why.join(', ')); }
    return order; /* its own cells already: order() hands out a cell read again from its bytes, so writing into a body the caller gave changes nothing in it */ }
}
// What a signed order says, decoded back from the order cell itself. `self` is the wallet's address and is required: without
// it a message to the wallet itself could not be named.
// WHAT IT REFUSES TO READ (it throws; a wallet application must then refuse to sign):
//   - an order with data after its end, an order of a kind the wallet does not know, anything that is not an action list of
//     "send a message" actions, more than 255 of them, a message that is a special cell;
//   - a message in one of these forms, none of which the node sends (each was tried on the emulator, with scripts that are
//     not in this repository; the rules are in try_action_send_msg of the node's transaction.cpp):
//     a send mode with +4 or +8, or with both +64 and +128; for a log message any mode with a bit other than +1, +2, +16;
//     a destination that is not a plain standard address in workchain 0 or -1; an amount or a flags field not written in its
//     shortest form; a flags field above 3; data after a StateInit held in a reference; data after a body held in a
//     reference; a log message whose destination is not an external address;
//     a body held in a reference that is a special cell (a library or proof cell); a StateInit with a library
//     dictionary (sent up to global version 17, not from 18); extra currencies that are not a valid dictionary, or with more
//     than two entries, an amount of 0 or an amount not in its shortest form;
//   - in an internal message, a source that is neither empty nor a plain standard address; in a log message, ANY source written
//     in (the node would send a log that names the wallet itself as its source: the reading refuses it all the same);
//   - an order of more than 8,192 cells or of more than 2,097,152 bits (no message can carry it); an order
//     more than 280 cells deep (a node carries 512; the tests of the reading can run 304); a Merkle proof, a Merkle update or a pruned cell anywhere in a transfer order; extra currencies whose
//     dictionary has a special cell, a label longer than what is left of the key, or a fork with anything beside its two references.
// WHAT IT WARNS OF (`cautions`, per message or for the order: the reading is clean, and what it shows may still not be sent):
//   a `need` below the hand-over value; a message without +1 (its fees come out of its amount); extra currencies; a second
//   message with +64; a message that comes after one with +128.
// These are checks of FORM, and the list is not the node's whole rule book. A message that passes them can still fail to be
// sent: for want of balance, for its size, because the network's settings allow no extra currencies in a message (ConfigParam 43: on a chain that
// allows none, a message that carries one is not sent at all), or for a rule that is not in this list.
// WHAT IT NAMES, per message of a transfer: the other reasons the wallet would refuse the whole list (a source written in, the
// wallet itself as destination, a mode with +32), and what the amount really is: `all` when the mode has +128 (everything left
// on the account, whatever amount is written), `carry` when it has +64.
// It reads a private copy made from the order's bytes: the order it is given is never touched, and nothing it returns is part
// of it. `orderHash` is the hash of that copy, as text: sign with Account.signApproved(order, reading.orderHash) (or signBest with the hash as its fourth argument), which computes
// the hash again from the order's bytes and signs nothing if it is another.
const grams = (p, what) => { const n = p.loadUint(4); if (n === 0) return 0n; const v = p.loadUintBig(8 * n); if (v >> BigInt(8 * (n - 1)) === 0n) throw new Error(what + ' is not written in its shortest form'); return v; };
// code and data may be any cell; a library dictionary is refused: the node sends no message whose StateInit has one from global version 18
const stateInit = (p) => { if (p.loadBit()) p.skip(5); if (p.loadBit()) p.skip(2); for (let i = 0; i < 2; i++) if (p.loadBit()) p.loadRef(); if (p.loadBit()) throw new Error('a StateInit with a library: the node does not send it'); };
// The dictionary of extra currencies, read by this file and not by a general dictionary parser (
// the general one stepped over special cells, did not look at what a fork cell holds beside its two references, and walked a
// shared branch once for every path to it). At most two entries, each a non-zero amount in its shortest form with nothing
// after it; every cell ordinary; a label no longer than what is left of the 32-bit key; a fork is two references and no data.
// It stops at the third entry, so it visits at most 36 cells whatever it is given. Returns [{ id, amount }] in key order.
const ecBad = () => new Error('extra currencies that are not a valid dictionary');
function extraCurrencies(root) { const out = [];
  const node = (cell, left, prefix) => { if (cell.isExotic) throw out.length || left < 32 ? ecBad() : new Error('extra currencies held in a special cell'); const p = cell.beginParse(); let len, bits = 0n; const width = left === 0 ? 0 : left.toString(2).length;
    try { if (!p.loadBit()) { len = 0; while (p.loadBit()) { len++; if (len > left) throw ecBad(); } bits = len ? p.loadUintBig(len) : 0n; } else if (!p.loadBit()) { len = p.loadUint(width); if (len > left) throw ecBad(); bits = len ? p.loadUintBig(len) : 0n; } else { const v = p.loadBit(); len = p.loadUint(width); if (len > left) throw ecBad(); bits = v ? (1n << BigInt(len)) - 1n : 0n; } } catch (e) { throw ecBad(); }
    left -= len; prefix = (prefix << BigInt(len)) | bits;
    if (left === 0) { let n, v; try { n = p.loadUint(5); v = n ? p.loadUintBig(8 * n) : 0n; } catch (e) { throw ecBad(); } if (n === 0) throw new Error('an extra currency with amount 0: the node removes it or refuses the message'); if (v >> BigInt(8 * (n - 1)) === 0n) throw new Error('an extra-currency amount not written in its shortest form'); if (p.remainingBits || p.remainingRefs) throw ecBad(); out.push({ id: Number(prefix), amount: v }); if (out.length > 2) throw new Error('more than two extra currencies in one message'); return; }
    if (p.remainingBits !== 0 || p.remainingRefs !== 2) throw ecBad(); node(p.loadRef(), left - 1, prefix << 1n); node(p.loadRef(), left - 1, (prefix << 1n) | 1n); };
  node(root, 32, 0n); return out; }
// Every cell of the order is visited once (a cell that is referenced again is not entered again). The reading refuses an order
// of more than MAX_ORDER_CELLS cells or MAX_ORDER_BITS bits: under the network's settings (ConfigParam 43) no message can
// carry it, and no message inside it is then above those limits either. So the work of a reading is bounded by a count and
// not by a time: at most 8,192 cells entered and 32,768 references followed, whatever it is given.
// Returns whether a Merkle proof, a Merkle update or a pruned cell is among the cells.
const MAX_ORDER_CELLS = 8192, MAX_ORDER_BITS = 2097152;
// Depth: a node carries a message up to 512 cells deep, but the emulator the tests run on stops on a hand-over whose order is
// 305 or more cells deep (measured 2026-12-11: 304 runs, 305 stops, whatever the place of the deep message in the list). What
// the reading shows is checked against what is sent only where the emulator runs, so the reading stops below that. A list of
// 255 plain payments is 256 deep.
const MAX_ORDER_DEPTH = 280;
function census(root) { const seen = new Set([root]); const stack = [root]; let bits = 0, proof = false; while (stack.length) { const c = stack.pop(); bits += c.bits.length; if (c.isExotic && c.type !== 2) proof = true; for (const r of c.refs) if (!seen.has(r)) { seen.add(r); if (seen.size > MAX_ORDER_CELLS) throw new Error('an order of more than ' + MAX_ORDER_CELLS + ' cells: no message can carry it'); stack.push(r); } } if (bits > MAX_ORDER_BITS) throw new Error('an order of more than ' + MAX_ORDER_BITS + ' bits: no message can carry it'); return proof; }
// the form of one message, read to its end; returns what the two readings must agree on
function form(cell, mode) { const p = cell.beginParse(); let seen;
  if (mode & 0x0c) throw new Error('a send mode the node does not know (+4 or +8)'); if ((mode & 0xc0) === 0xc0) throw new Error('a send mode with both +64 and +128');
  if (!p.loadBit()) { p.skip(3); const src = p.loadUint(2); if (src === 2) { if (p.loadBit()) throw new Error('a source address with an anycast prefix'); p.skip(8 + 256); } else if (src !== 0) throw new Error('a source that is not a standard address');
    if (p.loadUint(3) !== 4) throw new Error('a destination that is not a plain standard address'); const wc = p.loadInt(8); if (wc !== 0 && wc !== -1) throw new Error('a destination outside workchains 0 and -1'); p.skip(256);
    const value = grams(p, 'the amount'); const ec = p.loadBit() ? extraCurrencies(p.loadRef()) : []; const flags = grams(p, 'the flags field'); if (flags > 3n) throw new Error('a flags field the node does not know'); { const n = p.loadUint(4); p.skip(8 * n); } p.skip(64 + 32); seen = { external: false, value, flags: Number(flags), ec }; }
  else { if (!p.loadBit()) throw new Error('a message that is neither internal nor a log'); if (p.loadUint(2) !== 0) throw new Error('a log message with a source written in'); const d = p.loadUint(2); if (d === 1) p.skip(p.loadUint(9)); else if (d !== 0) throw new Error('a log message whose destination is not an external address'); p.skip(64 + 32);
    if (mode & ~0x13) throw new Error('a log message with a send mode other than +1, +2 and +16'); seen = { external: true, value: 0n, flags: 0, ec: [] }; }
  if (p.loadBit()) { if (p.loadBit()) { const r = p.loadRef(); if (r.isExotic) throw new Error('a StateInit that is a special cell'); const q = r.beginParse(); stateInit(q); if (q.remainingBits || q.remainingRefs) throw new Error('data after the end of a StateInit'); } else stateInit(p); }
  if (p.loadBit()) { if (p.loadRef().isExotic) throw new Error('a body that is a special cell: the node does not send it'); if (p.remainingBits || p.remainingRefs) throw new Error('data after the body of a message'); }
  return seen; }
function describe(order, self, gasPrices) { if (!(self instanceof Address)) throw new Error('describe needs the wallet address'); const gas = gasPrices === undefined ? GAS : gasTable(gasPrices); /* the chain's gas prices, when the application has read them (ConfigParam 20 and 21): the `need` caution is judged at these; the built-in ones otherwise. A copy, judged like an account's. */ census(order); /* counted BEFORE the copy is made: the work of the copy is then bounded by the count too */ order = Cell.fromBoc(order.toBoc())[0]; if (order.depth() > MAX_ORDER_DEPTH) throw new Error('an order more than ' + MAX_ORDER_DEPTH + ' cells deep: not read (deeper than what the tests of the reading can run)'); const proof = census(order); const s = order.beginParse(); const kind = s.loadUint(8), seqno = s.loadUint(32), validUntil = s.loadUint(32); const base = { kind, seqno, validUntil, orderHash: order.hash().toString('hex'), messages: [], refusals: [], cautions: [] };
  if (kind === 1) { const k = s.loadBuffer(32); if (s.remainingBits || s.remainingRefs) throw new Error('data after the end of the order'); return { ...base, what: k.every((b) => b === 0) ? 'withdraw the proposed key' : 'propose a new key', newKey: k.toString('hex') }; }
  if (kind === 2) { if (s.remainingBits || s.remainingRefs) throw new Error('data after the end of the order'); return { ...base, what: 'confirm the proposed key (must be signed by that key)' }; }
  if (kind === 5) { const head = s.loadBuffer(32), tag = s.loadBuffer(8); if (s.remainingBits || s.remainingRefs) throw new Error('data after the end of the order'); return { ...base, what: 'install a new ticket chain', head: head.toString('hex'), tag: tag.toString('hex') }; }
  if (kind === 6) { const code = s.loadRef(); if (s.remainingBits || s.remainingRefs) throw new Error('data after the end of the order'); /* code that is a special cell: the wallet takes it (it does not look at the code), and what it is then worth depends on the kind. The reading says so: it refuses special cells in a transfer, and a code change that ends the wallet must not read as clean. */ return { ...base, what: 'replace the wallet code (internal entry only)', codeHash: code.hash().toString('hex'), cautions: code.isExotic ? [{ message: null, why: [code.type === 2 ? CAUTION.library : CAUTION.dead] }] : [] }; }
  if (kind !== 0) throw new Error('an order of a kind the wallet does not know: ' + kind);
  if (proof) throw new Error('a Merkle proof, a Merkle update or a pruned cell inside the order: the node does not send every message that holds one');
  const need = s.loadCoins(); const out = []; const refusals = []; const cautions = []; let cs = s.loadRef().beginParse(); if (s.remainingBits || s.remainingRefs) throw new Error('data after the end of the order'); let n = 0, totalCells = 0, totalBits = 0; /* counted as `send` counts, and as the node does from global version 15 (transaction.cpp, max_total_msg_cells): past the limit a message is skipped (+2) or the whole list fails (47), so such an order is not read as clean */
  while (cs.remainingBits || cs.remainingRefs) { if (cs.remainingBits !== 40 || cs.remainingRefs !== 2) throw new Error('not an action list'); const prev = cs.loadRef(); if (cs.loadUint(32) !== ACTION_SEND_MSG) throw new Error('an action that is not "send a message"'); const mode = cs.loadUint(8); const cell = cs.loadRef(); if (cell.isExotic) throw new Error('a message that is a special cell');
    const seen = form(cell, mode); { const z = stat(cell); totalCells += z.cells; totalBits += z.bits; if (totalCells > MAX_TOTAL_MSG_CELLS || totalBits > MAX_TOTAL_MSG_BITS) throw new Error('the messages of the order are together larger than one transaction may send (' + MAX_TOTAL_MSG_CELLS + ' cells, ' + MAX_TOTAL_MSG_BITS + ' bits; a cell shared by two messages counts in each): the node does not send all of them'); }
    const raw = cell.beginParse(); const m = loadMessageRelaxed(raw);
    const why = []; if (mode & 32) why.push('send mode with +32'); let entry;
    if ((m.info.type === 'internal') === seen.external || (m.info.type === 'internal' && m.info.value.coins !== seen.value)) throw new Error('the two readings of a message disagree');
    if (m.info.type === 'internal') { if (m.info.src) why.push('a source address is written in'); if (!(m.info.dest instanceof Address)) throw new Error('a destination that is not a standard address'); if (m.info.dest.equals(self)) why.push('addressed to the wallet itself'); const other = m.info.value.other; const shown = other ? other.keys().map((k) => k + ':' + other.get(k)).join() : ''; if (shown !== seen.ec.map((e) => e.id + ':' + e.amount).join()) throw new Error('the two readings of a message disagree'); entry = { mode, external: false, to: m.info.dest, value: m.info.value.coins, all: (mode & 128) !== 0, carry: (mode & 64) !== 0, flags: seen.flags, extraCurrencies: seen.ec, bounce: m.info.bounce, hasInit: !!m.init, init: m.init ?? null, body: m.body }; }
    else entry = { mode, external: true, to: m.info.dest ?? null, value: 0n, all: false, carry: false, flags: 0, extraCurrencies: [], bounce: false, hasInit: !!m.init, init: m.init ?? null, body: m.body };
    if (why.length) refusals.push({ message: n, why }); out.unshift(entry); n++; if (n > MAX_ACTIONS) throw new Error('more than ' + MAX_ACTIONS + ' messages'); cs = prev.beginParse(); }
  out.forEach((e, i) => { e.index = i; });
  // CAUTIONS: a clean reading with one of these may not be sent as shown, and the caution says why. A wallet application
  // shows them beside the message; they do not make the wallet refuse the order.
  if (need < handoverValue(self.workChain, gas)) cautions.push({ message: null, why: [CAUTION.need] }); if (gasPrices === undefined) cautions.push({ message: null, why: [CAUTION.prices] }); /* a reading that was not given the chain's prices is never clean: it cannot know that the hand-over is covered */
  let all = false, carried = false; out.forEach((e, i) => { const why = []; if (!e.external) { if (!(e.mode & 1) && !e.all) why.push(CAUTION.fee); if (e.extraCurrencies.length) why.push(CAUTION.ec); if (e.carry) { if (carried) why.push(CAUTION.carry); carried = true; } } if (all) why.push(CAUTION.all); if (e.all) all = true; if (why.length) cautions.push({ message: i, why }); });
  return { ...base, what: 'send messages', need, messages: out, refusals: refusals.map((r) => ({ message: n - 1 - r.message, why: r.why })), cautions }; }
const CAUTION = Object.freeze({ library: 'the new code is a library cell: the wallet works only while a library with that hash is published; if none is, every later message to the wallet fails and it cannot be used again', dead: 'the new code is a special cell that cannot be run (a proof or a pruned branch): the wallet would take it, and no message to it would work again', prices: 'the chain\'s gas prices were not given: need was judged at the prices built into this library, and where gas costs more the wallet would spend the ticket and run nothing', need: 'need is below the value of the hand-over at the prices this library knows: the wallet would spend the ticket and run nothing', fee: 'no +1 in the mode: the fees of this message are taken from its amount, and it is not sent if the amount does not cover them', ec: 'extra currencies: sent only on a network whose settings allow them in a message, and only if the wallet holds them', carry: 'a second message with +64: the first one took what the hand-over carried', all: 'comes after a message that sends the whole balance (+128): nothing may be left for it' });
module.exports = { ...A1, Account: Account2, Account1: Account, message: (m) => A1.fresh(message(m)), actionList: (items) => A1.fresh(actionList(items)), handover: (actions) => A1.fresh(handover(actions)), describe, CAUTION, GAS, MAX_ORDER_CELLS, MAX_ORDER_BITS, MAX_ORDER_DEPTH, gasFee, handoverValue, HANDOVER_GAS, OP_RUN, ACTION_SEND_MSG, MAX_ACTIONS };
