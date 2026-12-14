// Signer side of the restricted wallet. Apart from its secrets it needs only the wallet's address (public): the sequence
// number and the ticket chain's tag are read from the contract, and the ticket to show is found by matching the
// contract's ticket head against the signer's own chain, never taken from a host.
const crypto = require('crypto'); const SLH = require('../src/slh');
const { beginCell, contractAddress, Cell, Address } = require('@ton/core');
const sha = (...p) => { const h = crypto.createHash('sha256'); for (const x of p) h.update(x); return h.digest(); };
const N_TICKETS = 4096; const OP_CARRIED = 0x70717734; const MAX_VALIDITY = 600; const DEFAULT_VALIDITY = 300; const MAINNET = -239, TESTNET = -3;
// Forwarding prices as read from mainnet on 2026-12-05 (ConfigParam 25 for the basechain, 24 for the masterchain): a lump
// sum in nanogram, and prices per bit and per cell of everything below the message's root, in 1/65536 nanogram.
// A wallet app should read them from the chain and pass them in (`prices`); these are the fallback.
const PRICES = Object.freeze({ '0': Object.freeze({ lump: 66667n, bit: 4369067n, cell: 436906667n }), '-1': Object.freeze({ lump: 10000000n, bit: 655360000n, cell: 65536000000n }) }); // frozen: a table an application could write into would change every account made afterwards
const MAX_TOTAL_MSG_CELLS = 20480, MAX_TOTAL_MSG_BITS = 5242880; // per transaction, from global version 15 (mc-config.h)
const stat = (c, seen = new Set()) => { if (!c) return { cells: 0, bits: 0 }; const h = c.hash().toString('hex'); if (seen.has(h)) return { cells: 0, bits: 0 }; seen.add(h); let cells = 1, bits = c.bits.length; for (const r of c.refs) { const s = stat(r, seen); cells += s.cells; bits += s.bits; } return { cells, bits }; };
// the node uses masterchain prices when either end of the message is on the masterchain
const fwdFee = (fromWc, toWc, body, prices = PRICES) => { const p = prices[fromWc === -1 || toWc === -1 ? '-1' : '0'], s = stat(body); return p.lump + (p.bit * BigInt(s.bits) + p.cell * BigInt(s.cells) + 65535n) / 65536n; };
const cellCount = (c, seen = new Set()) => { const h = c.hash().toString('hex'); if (seen.has(h)) return 0; seen.add(h); return 1 + c.refs.reduce((a, r) => a + cellCount(r, seen), 0); };
const u32 = (i) => { const b = Buffer.alloc(4); b.writeUInt32BE(i >>> 0); return b; };
function pack(buf) { const n = buf.length / 16; const cells = []; for (let i = 0; i < n; i += 7) cells.push(buf.subarray(i * 16, Math.min(n, i + 7) * 16)); let next = null; for (let i = cells.length - 1; i >= 0; i--) { const b = beginCell().storeBuffer(Buffer.from(cells[i])); if (next) b.storeRef(next); next = b.endCell(); } return next; }
// two key backends with one shape: { publicKey: Buffer(32), sign(msg32) -> Buffer(7856) }
const nativeKey = () => { const kp = crypto.generateKeyPairSync('slh-dsa-sha2-128s'); return { publicKey: kp.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32), sign: (m) => crypto.sign(null, m, kp.privateKey) }; };
/* a secret of zeros is what wipe() leaves behind and what anyone can compute: it is never used in silence */ const allZero = (b) => { for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false; return true; }; const ZERO = 'a secret of zeros is refused: it was wiped, or anyone can compute it';
const seededKey = (master, index = 0) => { if (!Buffer.isBuffer(master) || master.length < 16) throw new Error('the master secret must be at least 16 bytes'); if (allZero(master)) throw new Error(ZERO); if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) throw new Error('key index out of range'); const seed = Buffer.allocUnsafeSlow(48); /* outside the shared pool, as everything secret here: see copyOf */ const d1 = sha(Buffer.from('slh1'), master, u32(index)), d2 = sha(Buffer.from('slh2'), master, u32(index)); d1.copy(seed, 0); d2.copy(seed, 32, 0, 16); d1.fill(0); d2.fill(0); /* the digests held the seed too */ return keyOf(seed, SLH.keygen(seed)); };
// A seeded key over ONE block of 48 bytes that it owns (k.skSeed, k.skPrf and k.pkSeed are views of `seed`). wipe() fills the
// block with zeros, and the key then REFUSES to sign: with a seed of zeros it would hand out a signature that verifies under
// nothing. copy() gives a key of the same pair over a block of its own, so that whoever takes a key can own what it holds:
// wiping the copy leaves this key whole, and wiping this key leaves the copy whole. The public root is not
// computed again for a copy: it is public, and the same bytes.
function keyOf(seed, k) { let gone = false; return { publicKey: copyOf(Buffer.from(k.publicKey.buffer, k.publicKey.byteOffset, k.publicKey.length)), sign: (m) => { if (gone) throw new Error('this key was wiped: it signs nothing'); return Buffer.from(SLH.sign(k, m, crypto.randomBytes(16))); }, wipe: () => { seed.fill(0); gone = true; }, copy: () => { if (gone) throw new Error('this key was wiped: it gives no copy'); const s = copyOf(seed); return keyOf(s, { skSeed: s.subarray(0, 16), skPrf: s.subarray(16, 32), pkSeed: s.subarray(32, 48), pkRoot: k.pkRoot, publicKey: k.publicKey }); } }; }
// an option that is not known is an error: a misspelt one would otherwise be ignored without a word. Only the object's own
// properties are options: the result is a copy that inherits nothing.
const only = (o, allowed) => { if (o === null || typeof o !== 'object' || Array.isArray(o)) throw new Error('the account options must be an object'); const own = Object.create(null); for (const k of Object.keys(o)) { if (!allowed.includes(k)) throw new Error('unknown account option: ' + k); const v = o[k]; /* read ONCE: what is judged is what is kept */ if (v === null) throw new Error('the account option ' + k + ' is null: leave it out to take the default'); own[k] = v; } return own; };
const ownPrices = (prices) => { const mine = {}; for (const wc of ['0', '-1']) { const p = prices === null || typeof prices !== 'object' ? null : prices[wc]; const lump = p ? p.lump : undefined, bit = p ? p.bit : undefined, cell = p ? p.cell : undefined; /* each field is read ONCE here, and what is judged is what is kept (the table was judged in checkTools and read again for the copy) */ if (typeof lump !== 'bigint' || typeof bit !== 'bigint' || typeof cell !== 'bigint') throw new Error('prices must give lump, bit and cell (BigInt) for workchains 0 and -1'); if (lump < 0n || bit < 0n || cell < 0n) throw new Error('prices must not be negative'); /* with a lump price far below zero a checked send() gave a need under the hand-over value */ mine[wc] = Object.freeze({ lump, bit, cell }); } return Object.freeze(mine); };
const checkTools = (clock, prices) => { if (clock !== null && typeof clock !== 'function') throw new Error('the clock option must be a function that returns the time in seconds'); /* the prices are judged where they are copied, in ownPrices */ };
const checkPlace = (net, workchain) => { if (!Number.isInteger(net) || net < -0x80000000 || net > 0x7fffffff) throw new Error('the network id must be a 32-bit whole number'); if (workchain !== undefined && workchain !== 0 && workchain !== -1) throw new Error('the workchain must be 0 or -1'); };
// The secrets (the key, the ticket secret, the chain's values) are kept in private fields, and no property or getter of these
// objects gives one. libtest.js tries these prints of an account, an attached account and a chain and finds no secret in them:
// JSON.stringify, util.inspect (also without custom inspection and with hidden properties and getters shown), a spread copy,
// Object.entries, Object.assign, the own properties, console.log, console.dir, console.table, util.format, String(), and the
// message of a failed assert.deepStrictEqual. Other ways of printing were not tried.
// Code in the same process gets them by calling the methods below (exportTicketSecret, Tickets.ticket), and a debugger attached
// to the process shows them: neither is protected against.
const INSPECT = Symbol.for('nodejs.util.inspect.custom'); const ATTACH = Symbol('attach');
// The account keeps its OWN copy of the ticket secret: an application that wipes its copy after making the account (ordinary
// care with a secret) must not leave the account with a secret of zero bytes, whose next chain anyone could compute.
// A copy is made OUTSIDE Node's buffer pool: Buffer.from puts small buffers in one shared 8 KB block, and a print of ANY pooled
// buffer with hidden properties shown prints the whole block, so a pooled copy of a secret would show up in the print of a tag.
const copyOf = (x) => { const b = Buffer.allocUnsafeSlow(x.length); x.copy(b); return b; };
// The account's own copies of what it is given: a cell is read again from its bytes, so that writing into the
// caller's cell afterwards changes nothing here; of a key the public half is copied and the pair frozen.
const fresh = (c) => Cell.fromBoc(c.toBoc())[0];
const isKey = (k) => k !== null && typeof k === 'object' && Buffer.isBuffer(k.publicKey) && typeof k.sign === 'function';
// The key an account holds. A key that has a copy() (a seeded key has) is COPIED: the account holds a key of its own, wipes
// it when the account is wiped or given another key, and nothing done to the key the caller keeps reaches it. A key without
// one (a key of Node, a device, a signer of the caller's own making) cannot be copied: the account keeps its `sign` and
// NOTHING else, and never calls a wipe() of the caller's.
/* a key's sign is the function it had when the account took it, called on the key itself: a signer written as a class (a device) needs its `this`, and a sign put on the object later is not the one the account uses */ const signOf = (k) => { const f = k.sign; return (m) => f.call(k, m); };
const ownKey = (k) => { if (!isKey(k)) throw new Error('a key is { publicKey: a Buffer, sign: a function }'); if (typeof k.copy !== 'function') return Object.freeze({ publicKey: copyOf(k.publicKey), sign: signOf(k) }); const c = k.copy(); if (!isKey(c) || typeof c.wipe !== 'function' || typeof c.copy !== 'function' || !c.publicKey.equals(k.publicKey)) { if (c !== null && typeof c === 'object' && typeof c.wipe === 'function') c.wipe(); throw new Error('copy() of a key must give a key of the same public key, with a wipe() and a copy() of its own'); } return Object.freeze({ publicKey: copyOf(c.publicKey), sign: signOf(c), wipe: () => c.wipe(), copy: () => c.copy() }); };
const checkSecret = (x) => { if (!Buffer.isBuffer(x) || x.length < 16) throw new Error('a ticket chain needs a secret of at least 16 bytes'); if (allZero(x)) throw new Error(ZERO); };
// The one option of order, newChain and external: a plain
// object whose only own property may be `unchecked`, a boolean held as a value. Anything else is an error, not a silent default.
const uncheckedOf = (o) => { if (o === undefined) return false; if (o === null || typeof o !== 'object' || ![Object.prototype, null].includes(Object.getPrototypeOf(o))) throw new Error('the options must be a plain object'); for (const k of Reflect.ownKeys(o)) if (k !== 'unchecked') throw new Error('an option this method does not know: ' + String(k)); const d = Object.getOwnPropertyDescriptor(o, 'unchecked'); if (!d) return false; if (!('value' in d)) throw new Error('unchecked must be a value, not a getter'); if (d.value !== undefined && typeof d.value !== 'boolean') throw new Error('unchecked must be true or false'); return d.value === true; };
const ownSecret = (x) => { checkSecret(x); return copyOf(x); };
class Tickets { // v[0] is the head when the chain is installed; the k-th ticket is v[k]; SHA-256(v[k+1]) = v[k]
  constructor(secret, tag) { if (!Buffer.isBuffer(secret) || secret.length < 16) throw new Error('a ticket chain needs a secret of at least 16 bytes'); if (!Buffer.isBuffer(tag) || tag.length !== 8) throw new Error('a ticket chain needs an 8-byte tag'); this.#tag = copyOf(tag); const v = new Array(N_TICKETS + 1); let t = sha(Buffer.from('ticket'), secret, tag); for (let i = N_TICKETS; i >= 0; i--) { v[i] = t; t = sha(t); } this.#v = v; this.#at = new Map(v.map((x, i) => [x.toString('hex'), i])); }
  #v; #at; #tag;
  get tag() { return copyOf(this.#tag); } // public (it is in the contract's data); a copy, so that writing into it does not change what the chain prints
  // Every value handed out is a copy: writing into what a caller holds changes nothing here.
  get head() { return copyOf(this.#v[0]); } // public: it is in the contract's data
  // The k-th ticket, and the place of a value on the chain (undefined when it is not on it). Methods, not properties: a print
  // that evaluates getters (util.inspect with showHidden and getters) would show a property.
  ticket(k) { const t = this.#v[k]; return t === undefined ? undefined : copyOf(t); }
  index(value) { return this.#at.get((Buffer.isBuffer(value) ? value : Buffer.from(value.buffer, value.byteOffset, value.length)).toString('hex')); }
  toJSON() { return { tag: this.#tag.toString('hex') }; }
  [INSPECT]() { return 'Tickets(tag ' + this.#tag.toString('hex') + ')'; }
  // the ticket that follows this head, or null when the head is not ours or the chain is used up
  next(head) { const i = this.index(head); return i === undefined || i >= N_TICKETS ? null : copyOf(this.#v[i + 1]); }
  left(head) { const i = this.index(head); return i === undefined ? null : N_TICKETS - i; }
  // every value of the chain is filled with zeros and the chain knows no head any more: it shows no ticket after this
  wipe() { for (const x of this.#v) x.fill(0); this.#at.clear(); }
}
class Account {
  #key; #ticketSecret; #tickets; #pending = new Set(); #wiped = false; #live() { if (this.#wiped) throw new Error('this account was wiped: it signs nothing, builds no message and gives out no secret'); }
  // What the getter hands out is NOT the account's key but a way to use it: the public key (a copy each time: writing into it
  // does not reach the account's own, F8, r3 F5), a `sign` that signs with the account's key while the account
  // lives, and for a key that can be copied a copy(). It has no wipe(): the account's key is wiped by the account. No seed is
  // copied by reading it. The setter takes a key as the constructor does and wipes the copy it held before.
  get key() { const k = this.#key; const o = { publicKey: copyOf(k.publicKey), sign: (m) => { this.#live(); return k.sign(m); } }; if (typeof k.copy === 'function') o.copy = () => { this.#live(); return k.copy(); }; return Object.freeze(o); }
  set key(k) { this.#live(); const mine = ownKey(k), old = this.#key; this.#key = mine; if (typeof old.wipe === 'function') old.wipe(); }
  // the ticket secret itself, for making a second signer of the same wallet. A method, not a property (see Tickets)
  exportTicketSecret() { this.#live(); return copyOf(this.#ticketSecret); } // a copy
  // for an account that is thrown away (keys.js makes one to check an address): its copy of the ticket secret, its chain and,
  // when the key has a wipe() of its own, the key's seed are filled with zeros. It signs nothing afterwards, whatever its key is:
  // sign, raw, signApproved, signBest, newChain, external, carried and exportTicketSecret throw (with a key
  // that has no wipe() the account went on signing, and its next chain was the chain of 32 zero bytes).
  wipe() { this.#wiped = true; this.#ticketSecret.fill(0); this.#tickets.wipe(); /* and the chains newChain made that were not taken into use */ for (const t of this.#pending) t.wipe(); this.#pending.clear(); if (typeof this.#key.wipe === 'function') this.#key.wipe(); }
  get tickets() { return this.#tickets; } set tickets(t) { this.#live(); if (!(t instanceof Tickets)) throw new Error('not a ticket chain'); this.#tickets = t; }
  // a new wallet: unless a tag is given the first chain's tag is random. A wallet made from a mnemonic (keys.js) is given one
  // that follows from the mnemonic, the network, the workchain and the code, so that its address can be computed again.
  constructor(code, key, ticketSecret, opt = {}) { if (code === ATTACH) { const { address, tag, net, clock, prices } = opt; this.address = new Address(address.workChain, copyOf(address.hash)); this.net = net; if (!Buffer.isBuffer(tag) || tag.length !== 8) throw new Error('a ticket chain needs an 8-byte tag'); /* before the secret is copied: a refusal leaves no copy behind */ this.clock = clock; this.prices = ownPrices(prices); checkSecret(ticketSecret); /* judged before the key is copied: a refusal leaves no copy of the key either */ this.#key = ownKey(key); this.#ticketSecret = ownSecret(ticketSecret); this.#tickets = new Tickets(this.#ticketSecret, tag); return; }
    const { net = MAINNET, tag = crypto.randomBytes(8), workchain = 0, clock = null, prices = PRICES } = only(opt, ['net', 'tag', 'workchain', 'clock', 'prices']); checkPlace(net, workchain); checkTools(clock, prices); if (!Buffer.isBuffer(tag) || tag.length !== 8) throw new Error('a ticket chain needs an 8-byte tag'); this.clock = clock; this.prices = ownPrices(prices); code = fresh(code); checkSecret(ticketSecret); /* both judged before the key is copied: a refusal leaves no copy of the key either */ this.#key = ownKey(key); this.#ticketSecret = ownSecret(ticketSecret); this.net = net; this.#tickets = new Tickets(this.#ticketSecret, tag);
    const rest = beginCell().storeBuffer(this.#key.publicKey).storeUint(0, 32).storeUint(0, 256).storeUint(0, 32).endCell();
    this.init = { code, data: beginCell().storeBuffer(this.tickets.head).storeUint(0, 32).storeBuffer(tag).storeRef(rest).endCell() }; this.address = contractAddress(workchain, this.init); }
  // an existing wallet, from the secrets, its address and the tag read from the contract
  static attach(address, key, ticketSecret, tag, opt = {}) { const { net = MAINNET, clock = null, prices = PRICES } = only(opt, ['net', 'clock', 'prices']); checkPlace(net); checkTools(clock, prices); if (!(address instanceof Address) || !Buffer.isBuffer(address.hash) || address.hash.length !== 32 || !Number.isInteger(address.workChain)) throw new Error('attach needs the wallet address'); return new Account(ATTACH, key, ticketSecret, { address, tag, net, clock, prices }); }
  toJSON() { return { address: this.address.toString(), net: this.net }; }
  [INSPECT]() { return 'Account(' + this.address.toString() + ', network ' + this.net + ')'; }
  // A new-chain order (kind 5) whose head lies on the signer's present chain is never signed: the contract does not judge the
  // head it is given (SPEC section 3), and by external message such an order moves the head back.
  // What is signed: the network, the wallet's address and the order. The order's hash is computed again from the order's
  // serialised bytes, never taken from the hash the cell object remembers (the two differ when something has written into the
  // cell's buffer after it was built). When `approved` is given (the `orderHash` of a reading made by describe), the order's
  // bytes must hash to it, or nothing is signed.
  message(order, approved) { this.#live(); const fresh = Cell.fromBoc(order.toBoc())[0]; { const o = fresh.beginParse(); if (o.remainingBits >= 328 && o.loadUint(8) === 5) { o.skip(64); const head = o.loadBuffer(32); if (this.tickets.index(head) !== undefined) throw new Error('a new-chain order that names a head of the present chain: the wallet would accept it and tickets already shown would be accepted again; nothing is signed'); if (o.remainingBits >= 64) { const mine = new Tickets(this.#ticketSecret, o.loadBuffer(8)); const own = mine.head.equals(head); mine.wipe(); if (!own) throw new Error('a new-chain order whose head is not the head this signer\'s ticket secret gives under the order\'s tag: whoever holds that chain could make the wallet pay for 4,096 messages; nothing is signed'); } } } if (approved !== undefined && (typeof approved !== 'string' || fresh.hash().toString('hex') !== approved)) throw new Error('the order is not the one that was read'); return beginCell().storeInt(this.net, 32).storeAddress(this.address).storeRef(fresh).endCell().hash(); }
  // `clock` (a function returning the time in seconds), when the account has one, makes every order's expiry be checked
  // against what the contract allows. `unchecked` is for the tests.
  order(kind, seqno, validUntil, fill = () => {}, opt) { const unchecked = uncheckedOf(opt); if (!Number.isInteger(validUntil) || !Number.isInteger(seqno)) throw new Error('the sequence number and the expiry must be integers'); if (this.clock && !unchecked) { const now = this.clock(); if (typeof now !== 'number' || !Number.isFinite(now)) throw new Error('the clock must return a number of seconds'); if (validUntil < now || validUntil > now + MAX_VALIDITY) throw new Error('the expiry must lie within the next ' + MAX_VALIDITY + ' s'); } const b = beginCell().storeUint(kind, 8).storeUint(seqno, 32).storeUint(validUntil, 32); fill(b); return fresh(b.endCell()); /* a copy read again from its bytes: what `fill` stored (a code cell, a body) may be rewritten by the caller afterwards, and the order must not follow */ }
  // Each entry is { to, value, bounce, body, mode }: the contract builds the message itself. Mode 3, or 130 (everything
  // that is left) on the last entry. `unchecked` exists for the tests only: it lets them build what the contract must refuse.
  // `need` is what the balance must cover for the order to run: by default, for every entry, the amount (nothing for a
  // mode-130 entry, which takes what is left) plus twice the forwarding fee computed from its body and the two workchains, plus 0.01. With less on the account the order
  // fails and stays valid.
  send(seqno, validUntil, msgs, { need, unchecked = false } = {}) { msgs.forEach((m, i) => { if (unchecked) return; if (![undefined, 3, 130].includes(m.mode)) throw new Error('send mode ' + m.mode + ' is not allowed'); if (m.mode === 130 && i !== msgs.length - 1) throw new Error('mode 130 is allowed on the last entry only'); if (m.body && m.body.isExotic) throw new Error('the body cannot be a library or proof cell'); if (![0, -1].includes(m.to.workChain)) throw new Error('the destination must be in workchain 0 or -1'); if (m.to.equals(this.address)) throw new Error('an order should not pay the wallet itself'); });
    if (!unchecked) { const tot = msgs.reduce((a, m) => { const s = stat(m.body); return { cells: a.cells + s.cells + 1, bits: a.bits + s.bits + 1023 }; }, { cells: 0, bits: 0 }); if (tot.cells > MAX_TOTAL_MSG_CELLS || tot.bits > MAX_TOTAL_MSG_BITS) throw new Error('the messages of one order are together too large: the node would drop some of them'); }
    const dflt = msgs.reduce((a, m) => a + (m.mode === 130 ? 0n : BigInt(m.value)) + 2n * fwdFee(this.address.workChain, m.to.workChain, m.body, this.prices) + 10000000n, 0n);
    return this.order(0, seqno, validUntil, (b) => { b.storeCoins(need ?? dflt); for (const m of msgs) b.storeRef(Account.entry(m)); }, { unchecked }); }
  static entry(m) { const e = beginCell().storeUint(m.mode ?? 3, 8).storeBit(m.bounce ?? false).storeAddress(m.to).storeCoins(m.value); if (m.body) e.storeRef(fresh(m.body)); /* a copy: the entry does not follow the caller's body */ return e.endCell(); }
  // a new ticket chain under a fresh random tag; the order installs it, `use` switches the signer to it afterwards
  newChain(seqno, validUntil, opt = {}) { this.#live(); const t = new Tickets(this.#ticketSecret, crypto.randomBytes(8)); this.#pending.add(t); return { order: this.order(5, seqno, validUntil, (b) => b.storeBuffer(t.head).storeBuffer(t.tag), opt), use: () => { this.tickets = t; /* refuses once the account is wiped */ this.#pending.delete(t); } }; }
  // the expiry to put in an order: at most what the contract allows
  static expiry(now, seconds = DEFAULT_VALIDITY) { if (!Number.isInteger(now) || !Number.isInteger(seconds)) throw new Error('the time and the validity must be whole seconds'); if (!(seconds > 0 && seconds <= MAX_VALIDITY)) throw new Error('an order can be valid for at most ' + MAX_VALIDITY + ' s'); return now + seconds; }
  raw(order, key = this.key) { return key.sign(this.message(order)); }
  sign(order, key = this.key) { return pack(this.raw(order, key)); }
  // sign the order a reading was made of: `approved` is that reading's `orderHash`
  signApproved(order, approved, key = this.key) { if (typeof approved !== 'string') throw new Error('signApproved needs the orderHash of the reading'); return pack(key.sign(this.message(order, approved))); }
  // Signatures are randomised, and what one costs to verify depends on it (the number of WOTS+ chain steps, 1,870 on average,
  // about 250 gas each). This signs `tries` times and keeps the cheapest; every candidate is checked with the plain-JS verifier.
  // `approved`, when given, is the orderHash of a reading, as for signApproved.
  signBest(order, tries = 8, key = this.key, ...rest) { if (rest.length > 1 || (rest.length === 1 && typeof rest[0] !== 'string')) throw new Error('the fourth argument of signBest is the orderHash of a reading (a string): leave it out to sign without one'); const approved = rest[0]; if (!Number.isInteger(tries) || tries < 1 || tries > 1024) throw new Error('tries must be a whole number from 1 to 1024'); const msg = this.message(order, approved); let best = null; for (let i = 0; i < tries; i++) { const raw = key.sign(msg); const v = SLH.verify(key.publicKey, msg, raw); if (!v.ok) throw new Error('the key produced a signature that does not verify'); if (!best || v.steps < best.steps) best = { raw, steps: v.steps }; } return { sig: pack(best.raw), steps: best.steps }; }
  // RELEASING A TICKET IS AN APPROVAL. A ticket carries no authority, but each one lets its holder make the wallet pay for one
  // failed verification, and this function gives out the ticket after whatever head the caller names. A signer application must
  // call it once per approval the user gives, never in a loop on a host's say-so: a host that could call it freely could walk
  // the whole chain (4,096 tickets) from one signed order.
  // the last two tickets of a chain are kept for installing the next chain
  // `unchecked` is for the tests: a node refuses on arrival an external message above 65,535 bytes or deeper than 512 cells
  external(order, head, sig, opt) { this.#live(); const unchecked = uncheckedOf(opt); order = fresh(order); if (sig !== undefined) sig = fresh(sig); if (order.beginParse().loadUint(8) === 6) throw new Error('new code is accepted by the internal entry only: use a carried order'); const left = this.tickets.left(head); if (left !== null && left <= 2 && left > 0 && order.beginParse().loadUint(8) !== 5) throw new Error('the last two tickets are kept for installing a new chain: do that first, or use a carried order'); const t = this.tickets.next(head); if (!t) throw new Error('the contract\'s ticket head is not on this signer\'s chain: use a carried order, or install a new chain'); if (sig === undefined) sig = this.sign(order); // only now: nothing is signed for a message that is refused above
    if (!unchecked) { if (order.depth() > 480 || sig.depth() > 480) throw new Error('the message is too deep for an external message (limit 512 cells)'); if (order.toBoc().length + sig.toBoc().length > 64000) throw new Error('the message is too large for an external message (limit 65,535 bytes): use a carried order'); if (cellCount(order) + cellCount(sig) > 8000) throw new Error('the message has too many cells for an external message (limit 8,192): use a carried order'); } return beginCell().storeBuffer(t).storeRef(order).storeRef(sig).endCell(); }
  carried(order, sig = this.sign(order)) { this.#live(); order = fresh(order); sig = fresh(sig); return beginCell().storeUint(OP_CARRIED, 32).storeRef(order).storeRef(sig).endCell(); }
}
module.exports = { fwdFee, PRICES, fresh, Account, Tickets, nativeKey, seededKey, pack, N_TICKETS, OP_CARRIED, MAX_VALIDITY, DEFAULT_VALIDITY, MAINNET, TESTNET };
