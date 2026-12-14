// The wallet's secrets from a standard 24-word TON mnemonic.
//   words (trimmed, lower case) --(TON's own mnemonic-to-seed: HMAC-SHA512, then PBKDF2-HMAC-SHA512 x 100,000, with OUR salt)--> 64-byte seed
//   seed --HMAC-SHA512("slh-dsa-sha2-128s/<account>")----------------------------------> master of the signing keys (key number i is seeded from it)
//   seed --HMAC-SHA512("tickets/<account>/<network>/<workchain>")----------------------> secret of the ticket chains
//   seed --HMAC-SHA512("first tag/<account>/<network>/<workchain>/<hash of the code>")--> tag of the FIRST ticket chain (public)
// Only hashes lie between the mnemonic and the keys. The salt differs from the one a TON wallet uses for its Ed25519 key
// ("TON default seed"), so the two seeds are different PBKDF2 outputs of the same input: that someone who has the Ed25519
// private key learns nothing about this seed rests on PBKDF2-HMAC-SHA512 being one-way; it is not something a test shows.
//
// A ticket chain is SHA-256("ticket", secret, tag) hashed 4,096 times. The first tag depends on the network and on the code, so
// the wallets one mnemonic has on two networks, or under two codes, have unrelated first chains: a ticket shown at one is
// worth nothing at another. Later chains have random tags.
//
// WHAT THE WORDS RESTORE, AND WHAT ELSE IS NEEDED. To sign for an existing wallet a signer needs
//   - the words, the password if there is one, and the account number (0 unless another was chosen);
//   - the network, and the wallet's ADDRESS (public; or the code the wallet was CREATED with, from which walletFromMnemonic
//     computes it again: a later change of code does not move the address, and the new code does not give it);
//   - from the contract, read by anyone: the current ticket tag and the current public key.
// The current key must be one of the first keys of the mnemonic (number 0 at creation, the next number at every key change made
// with keyFromMnemonic); restoreFromMnemonic finds which by comparing with the public key IT IS GIVEN, and REFUSES when none
// matches. A key that was not derived from the mnemonic is not restored by it.
// WHAT RESTORE DOES NOT CHECK. The address, the network, the tag, the public key and the head are taken on the caller's word
// (a source that reports the key the wallet had BEFORE a key change gets a signer for that old key, whose
// orders the wallet accepts, fails to verify and pays for; and a signer library of another wallet design that has the same
// data layout is accepted as `lib`: its orders cost the same and send nothing). A signer restored at an
// address that is not the wallet's (a contract that copies the wallet's data answers the same get-methods) shows there the
// tickets of the real wallet's chain, and each ticket shown lets its holder make the real wallet pay for one failed
// verification. Given the code the wallet was CREATED with (`createdWith`), restore computes the address again and refuses
// another; without it the result says `addressVerified: false`, and the address must come from a source the user trusts.
// `addressVerified: true` says that the ADDRESS is the one the words give with that code, and nothing about the other four.
// The signer is given its own copy of the address: writing into the caller's object afterwards does not move it.
// WHAT THE WORDS CANNOT CHANGE. The ticket secret follows from the words, the account number, the network and the workchain,
// and no order changes it: every chain the wallet will ever install is computed from it and from the chain's public tag.
// Someone who has learnt the ticket secret (and not the words) can therefore make the wallet pay for failed verifications after
// a key change and after a new chain too. And a key change to the mnemonic's next key does nothing against someone who has the
// words. The remedy for either is a new wallet from new words.
// COST (measured on one machine): 0.31 s to make one key in this plain-JS
// implementation, 5.7 s for a restore that tries all of the default 17 keys and finds none; at that rate a search with
// `maxKeyIndex` at its limit of 1,024 takes about five minutes. A wallet whose key number is above 1,024 is not found by
// restore (keyFromMnemonic still gives its key).
// secrets() RETURNS THE SECRETS THEMSELVES, in a plain object that any print shows: it is the derivation, for a signer's own use.
// A wrong password is not always caught by the mnemonic's own check (about 1 time in 256 it passes and gives other secrets);
// restoreFromMnemonic catches it, because the key then does not match the contract.
// Prototype: the derivation labels are not final, and a wallet made with them may not be recoverable by a later version.
const crypto = require('crypto'); const { mnemonicWordList } = require('@ton/crypto');
// TON's mnemonic hashing (what @ton/crypto's mnemonicValidate and mnemonicToSeed compute; keystest.js holds that the results are
// equal), done here so that the words and the password are never copied into Node's shared buffer pool: @ton/crypto turns them
// into pooled Buffers, and a print of ANY pooled Buffer with hidden properties shown, or code that reads its `.buffer`, then
// shows the words. Here they live in buffers of their own, wiped after use. What cannot be wiped: the strings themselves.
const WORDLIST = new Set(mnemonicWordList); const unpooled = (s) => { const b = Buffer.allocUnsafeSlow(Buffer.byteLength(s, 'utf8')); b.write(s, 'utf8'); return b; };
const pbkdf = (key, salt, n) => new Promise((ok, no) => crypto.pbkdf2(key, salt, n, 64, 'sha512', (e, r) => (e ? no(e) : ok(r))));
const entropyOf = (w, password) => { const k = unpooled(w.join(' ')), p = unpooled(password || ''); try { return crypto.createHmac('sha512', k).update(p).digest(); } finally { k.fill(0); p.fill(0); } };
const basicSeed = async (e) => (await pbkdf(e, 'TON seed version', 390))[0] === 0; const passwordSeed = async (e) => (await pbkdf(e, 'TON fast seed version', 1))[0] === 1;
// every entropy and seed made on the way is filled with zeros once it has been used (keystest.js records them)
const used = async (e, f) => { try { return await f(e); } finally { e.fill(0); } };
async function mnemonicValidate(words, password) { const w = Array.from({ length: words.length }, (_, i) => String(words[i]).toLowerCase().trim()); for (let i = 0; i < w.length; i++) if (!WORDLIST.has(w[i])) return false; /* every place, holes included */ if (password && password.length > 0) { if (!(await used(entropyOf(w), async (e0) => (await passwordSeed(e0)) && !(await basicSeed(e0))))) return false; } return used(entropyOf(w, password), basicSeed); }
async function mnemonicToSeed(w, salt, password) { return used(entropyOf(w, password), (e) => pbkdf(e, salt, 100000)); } const { Address, Cell } = require('@ton/core');
const SALT = 'TON PQ wallet seed v1'; const MAINNET = -239; const KEY_SEARCH = 16;
// The code cell is taken WHEN THE CALL IS MADE, as its bytes stand then: a private copy, read again from those bytes, is what the
// tag and the StateInit are both made from. The account is made after an await, and a cell read with Cell.fromBoc(buffer) is a
// view of that buffer: a caller that reuses the buffer while the call waits would otherwise get a wallet whose tag belongs to
// one code and whose StateInit holds another.
const ownCode = (c, what) => { if (!(c instanceof Cell)) throw new Error(what); return Cell.fromBoc(c.toBoc())[0]; };
// a key, or an account, that was made on the way and is not handed out: its seed and its copy of the ticket secret are wiped
const drop = (x) => { if (x && typeof x.wipe === 'function') x.wipe(); };
// an option that is not known is an error: a misspelt one would otherwise silently give another wallet
// Only the object's own properties are options: the result is a copy that inherits nothing.
const only = (o, allowed, what) => { if (o === null || typeof o !== 'object' || Array.isArray(o)) throw new Error(what + ' must be an object'); const own = Object.create(null); for (const k of Object.keys(o)) { if (!allowed.includes(k)) throw new Error('unknown option for ' + what + ': ' + k); own[k] = o[k]; } return own; };
// n bytes given as a Buffer or Uint8Array, as the whole number a get-method returns (a BigInt), or as hex. A string of decimal
// digits only is refused: it could be meant as a number.
const bytes = (x, n, what) => { if (typeof x === 'string' && /^[0-9]+$/.test(x)) throw new Error(what + ' is a string of digits only, which could be hex or a decimal number: give a Buffer or a BigInt'); if (typeof x === 'bigint') { if (x < 0n || x >= 1n << BigInt(8 * n)) throw new Error(what + ' is out of range'); return Buffer.from(x.toString(16).padStart(2 * n, '0'), 'hex'); } if (typeof x === 'string' && x.length === 2 * n && /^[0-9a-fA-F]+$/.test(x)) return Buffer.from(x, 'hex'); if (x instanceof Uint8Array && x.length === n) return Buffer.from(x); throw new Error(what + ' must be ' + n + ' bytes (a Buffer, the number a get-method returns, or hex)'); };
const int32 = (x) => Number.isInteger(x) && x >= -0x80000000 && x <= 0x7fffffff;
async function secrets(words, opt = {}) { const { account = 0, password = '', net = MAINNET, workchain = 0 } = only(opt, ['account', 'password', 'net', 'workchain'], 'the derivation');
  if (!Array.isArray(words) || words.length !== 24) throw new Error('the mnemonic must be 24 words'); for (let i = 0; i < 24; i++) if (typeof words[i] !== 'string') throw new Error('the mnemonic must be 24 words'); /* asked place by place: `every` steps over the holes of an array, and 23 words and a hole are not a mnemonic */ if (typeof password !== 'string') throw new Error('the password must be a string');
  if (!Number.isInteger(account) || account < 0 || account > 0x7fffffff) throw new Error('account number out of range'); if (!int32(net)) throw new Error('the network id must be a 32-bit whole number'); if (workchain !== 0 && workchain !== -1) throw new Error('the workchain must be 0 or -1');
  const w = Array.from({ length: 24 }, (_, i) => words[i].trim().toLowerCase()); // as TON wallets read them: the same words in capitals are the same wallet
  if (!(await mnemonicValidate(w, password))) throw new Error('not a valid TON mnemonic (or a wrong password)');
  const seed = await mnemonicToSeed(w, SALT, password); const part = (label) => { const d = crypto.createHmac('sha512', seed).update(label).digest(), b = Buffer.allocUnsafeSlow(32); d.copy(b, 0, 0, 32); d.fill(0); return b; }; const where = account + '/' + net + '/' + workchain; const cut8 = (b) => { const t = Buffer.allocUnsafeSlow(8); b.copy(t, 0, 0, 8); b.fill(0); return t; }; /* the tag is public; the 24 bytes not used are wiped with the block they were cut from */
  let wiped = false; const WIPED = 'these secrets were wiped: no tag is made from a seed of zeros'; /* the tag of a seed of zeros is one anyone computes; the two secrets, zeros by then, are refused by the signer library */
  const s = { keyMaster: part('slh-dsa-sha2-128s/' + account), ticketSecret: part('tickets/' + where), firstTag: (codeHash) => cut8(part('first tag/' + where + '/' + bytes(codeHash, 32, 'the code hash').toString('hex'))) };
  // wipe(): the seed (which firstTag needs, so it lives as long as the result is used) and the two secrets are filled with zeros.
  // The functions below call it when they are done; a caller of secrets() itself calls it when it is. Not enumerable: the result prints as before.
  const tagOf = s.firstTag; s.firstTag = (codeHash) => { if (wiped) throw new Error(WIPED); return tagOf(codeHash); };
  Object.defineProperty(s, 'wipe', { value: () => { wiped = true; seed.fill(0); s.keyMaster.fill(0); s.ticketSecret.fill(0); } }); return s; }
const table = (t) => { const c = {}; for (const k of Object.keys(t)) c[k] = t[k] !== null && typeof t[k] === 'object' ? { ...t[k] } : t[k]; return c; };
const split = (opt, mine) => { const o = only(opt, [...mine, 'account', 'password', 'net', 'account_options'], 'the wallet'); const { account, password, net = MAINNET } = o; const account_options = { ...only(o.account_options === undefined ? {} : o.account_options, ['clock', 'prices', 'gasPrices'], 'account_options') }; for (const k of ['prices', 'gasPrices']) if (account_options[k] !== null && typeof account_options[k] === 'object') account_options[k] = table(account_options[k]); /* copied NOW: the account is made after an await, and the caller's table may have changed by then */ const d = { net }; if (account !== undefined) d.account = account; if (password !== undefined) d.password = password; return { o, d, account_options, net }; };
// key number `index` of the mnemonic (required): 0 is the key a new wallet starts with; a key change should propose the next number
async function keyFromMnemonic(lib, words, index, opt = {}) { if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) throw new Error('the key number is required: a whole number from 0'); const { d } = split(opt, []); const s = await secrets(words, d); try { return lib.seededKey(s.keyMaster, index); } finally { s.wipe(); } }
// a NEW wallet from a mnemonic: its address is a function of the mnemonic, the account number, the network, the workchain and the code
async function walletFromMnemonic(lib, code, words, opt = {}) { const { o, d, account_options, net } = split(opt, ['workchain']); const workchain = o.workchain === undefined ? 0 : o.workchain; code = ownCode(code, 'the code must be the wallet\'s code cell (an ordinary Cell)'); const s = await secrets(words, { ...d, workchain }); let key; try {
  key = lib.seededKey(s.keyMaster, 0); const a = new lib.Account(code, key, s.ticketSecret, { ...account_options, net, workchain, tag: s.firstTag(code.hash()) }); a.keyIndex = 0; a.addressVerified = true; return a; } finally { s.wipe(); drop(key); /* the account holds a key of its own: the one made here is wiped whatever happened */ } }
// an EXISTING wallet: `chain` is what anyone can read from the contract: { address, tag: ticket_tag, publicKey: pq_public_key,
// head: ticket_head (optional) }. Option `createdWith`: the code the wallet was created with; when given, the address must be
// the one the words give with that code. The result has `keyIndex` (which key of the mnemonic the wallet uses now),
// `addressVerified` (whether `createdWith` was given and matched) and, when the head was given, `ticketsLeft` (null when the
// contract's chain is not this signer's: a carried order still works).
async function restoreFromMnemonic(lib, words, chain, opt = {}) { const c = only(chain, ['address', 'tag', 'publicKey', 'head'], 'what was read from the contract'); const { o, d, account_options, net } = split(opt, ['maxKeyIndex', 'createdWith']); const maxKeyIndex = o.maxKeyIndex === undefined ? KEY_SEARCH : o.maxKeyIndex;
  if (!(c.address instanceof Address) || !Buffer.isBuffer(c.address.hash) || c.address.hash.length !== 32) throw new Error('the wallet address is required'); const address = new Address(c.address.workChain, Buffer.from(c.address.hash)); /* a private copy, used from here on */ if (!Number.isInteger(maxKeyIndex) || maxKeyIndex < 0 || maxKeyIndex > 1024) throw new Error('maxKeyIndex must be a whole number from 0 to 1024');
  const tag = bytes(c.tag, 8, 'the ticket tag'), onChain = bytes(c.publicKey, 32, 'the public key'), head = c.head === undefined ? undefined : bytes(c.head, 32, 'the ticket head'); const createdWith = o.createdWith === undefined ? undefined : ownCode(o.createdWith, 'createdWith must be the code cell the wallet was created with'); /* taken now, like the code of a new wallet */ const s = await secrets(words, { ...d, workchain: address.workChain }); const made = []; let kept; try {
  let addressVerified = false; if (createdWith !== undefined) { const k0 = lib.seededKey(s.keyMaster, 0); made.push(k0); const first = new lib.Account(createdWith, k0, s.ticketSecret, { net, workchain: address.workChain, tag: s.firstTag(createdWith.hash()) }); made.push(first); if (!first.address.equals(address)) throw new Error('the address is not the one this mnemonic gives with that code, account number, network and workchain'); addressVerified = true; }
  for (let i = 0; i <= maxKeyIndex; i++) { const key = lib.seededKey(s.keyMaster, i); made.push(key); if (!key.publicKey.equals(onChain)) continue;
    const a = lib.Account.attach(address, key, s.ticketSecret, tag, { ...account_options, net }); made.push(a); a.keyIndex = i; a.addressVerified = addressVerified; if (head !== undefined) a.ticketsLeft = a.tickets.left(head); kept = a; return a; }
  throw new Error('the key on the contract is none of keys 0 to ' + maxKeyIndex + ' of this mnemonic: wrong words, password or account number, or the wallet\'s key was not made from it'); } finally { s.wipe(); for (const x of made) if (x !== kept) drop(x); /* `kept` is the ACCOUNT handed out, which holds a key of its own: every key made here is wiped, the one it was built from too, and so is an account that was made and then refused */ } }
// 24 random words that are a valid TON mnemonic with this password (as @ton/crypto's mnemonicNew draws them, and without it: it would copy the new words into the shared pool)
async function newMnemonic(password) { if (password !== undefined && typeof password !== 'string') throw new Error('the password must be a string'); for (;;) { const w = Array.from({ length: 24 }, () => mnemonicWordList[crypto.randomInt(mnemonicWordList.length)]); if (await mnemonicValidate(w, password)) return w; } }
module.exports = { secrets, keyFromMnemonic, walletFromMnemonic, restoreFromMnemonic, newMnemonic, SALT, KEY_SEARCH };
