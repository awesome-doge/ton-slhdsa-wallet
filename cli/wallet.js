#!/usr/bin/env node
// A command-line wallet for the contract in contracts/wallet.tolk. Run `node cli/wallet.js help`.
//
// What it keeps on disk: a wallet file with PUBLIC data only (network, address, account number, code hash), and, while an
// order is on its way, the signed message it sent. The 24 words are asked for at a hidden prompt (or read from a file that
// only its owner can read) each time something is signed; they are never taken from the command line and never written.
//
// Before every signature it reads from the chain: the network's id, the gas and forwarding prices, the account's state and
// code (which must be this repository's code), and the wallet's sequence number, ticket and key. It then shows what the
// library reads in the order it built, refuses on any caution unless told otherwise, and asks before signing.
const fs = require('fs'); const path = require('path'); const readline = require('readline');
const { Address, beginCell, external, storeMessage, toNano, fromNano } = require('@ton/core');
const K = require('../src/keys'); const L = require('../src/account'); const { compile } = require('../src/compile');
const { toncenter, IDS } = require('./net');

const HELP = `usage: node cli/wallet.js <command> [options]

  new --network testnet|mainnet     make 24 new words and a wallet file; prints the words ONCE
  restore --network testnet|mainnet make the wallet file again from the words
  status                            balance, state, sequence number, tickets used, latest transactions
  deploy                            put the contract on the chain (the address must hold funds first)
  send <address> <amount>           send GRAM; --comment "text"
  renew                             start a new chain of 4,096 tickets (do it before the current one runs out)
  resume                            go on with an order that was sent and not seen to arrive

options
  --wallet <file>        the wallet file (default: slhdsa-wallet.json)
  --words-file <file>    read the 24 words from a file only you can read, instead of the prompt
  --password             the words have a password: ask for it
  --account <n>          account number of the words (default 0)
  --dry-run              do everything but send
  --tries <n>            sign n times and keep the cheapest signature (default 4, at most 100; about 2 s each)
  --allow-cautions       sign although the reading of the order carries a caution
  --allow-drain          let the balance fall under 0.1 GRAM
  --allow-redeploy       deploy at an address whose contract was deleted by the network
  --yes                  do not ask before signing
  --yes-mainnet          do not ask for the word MAINNET on mainnet

environment: TONCENTER_API_KEY (optional; without it one request a second)`;

const VALIDITY = 540, LATEST = 120, MAX_TRIES = 100, MAX_SKEW = 90;   // seconds an order is valid; the least it must have left when sent; tries that fit; clock difference allowed
const RESERVE = toNano('0.1'); const MAINNET_WARNING = [
  'MAINNET. This contract is a research prototype. Funds sent to it can be lost: to a fault in the contract or in this',
  'tool, or because the 24 words are lost. Nobody can restore them. Use amounts you can afford to lose.'];
const g = (n) => fromNano(n) + ' GRAM';
const fail = (m) => { const e = new Error(m); e.expected = true; return e; };

function parse(argv) {
  const flags = {}, rest = []; const valued = ['wallet', 'words-file', 'network', 'account', 'tries', 'comment'];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { rest.push(a); continue; }
    const k = a.slice(2);
    if (valued.includes(k)) { if (i + 1 >= argv.length) throw fail('--' + k + ' needs a value'); flags[k] = argv[++i]; }
    else if (['password', 'dry-run', 'allow-cautions', 'allow-drain', 'allow-redeploy', 'yes', 'yes-mainnet'].includes(k)) flags[k] = true;
    else throw fail('unknown option --' + k);
  }
  return { command: rest[0], args: rest.slice(1), flags };
}

// the terminal: lines out, questions in; a hidden question does not echo what is typed
// One reader for the whole run: lines that arrive early (pasted, or piped in) wait in a queue for their question.
function terminal() {
  let rl, hidden = false; const queue = [], waiting = [];
  const open = () => {
    if (rl) return;
    rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: !!process.stdin.isTTY });
    rl._writeToOutput = (s) => { if (!hidden) rl.output.write(s); };
    rl.on('line', (l) => (waiting.length ? waiting.shift()(l) : queue.push(l)));
    rl.on('close', () => { for (const w of waiting.splice(0)) w(''); });
    rl.on('SIGINT', () => { process.stdout.write('\n'); process.exit(130); });
  };
  return {
    out: (s = '') => console.log(s),
    ask: async (question, hide) => {
      open(); process.stdout.write(question); hidden = !!hide;
      const answer = queue.length ? queue.shift() : await new Promise((resolve) => waiting.push(resolve));
      if (hide) process.stdout.write('\n');
      hidden = false; return answer;
    },
    close: () => { if (rl) rl.close(); },
  };
}

let compiled;
const walletCode = async () => compiled || (compiled = await compile(fs.readFileSync(path.join(__dirname, '../contracts/wallet.tolk'), 'utf8')));

function readWalletFile(file) {
  if (!fs.existsSync(file)) throw fail('no wallet file at ' + file + ': run `new` or `restore` first, or give --wallet');
  const w = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!(w.network in IDS)) throw fail('the wallet file names no known network');
  return { ...w, address: Address.parse(w.address) };
}

async function getWords(flags, io) {
  let text;
  if (flags['words-file']) {
    const st = fs.statSync(flags['words-file']);
    if (process.platform !== 'win32' && (st.mode & 0o077)) throw fail('the words file can be read by others: chmod 600 it first');
    text = fs.readFileSync(flags['words-file'], 'utf8');
  } else text = await io.ask('the 24 words: ', true);
  const words = text.trim().split(/\s+/);
  if (words.length !== 24) throw fail('expected 24 words, got ' + words.length);
  const password = flags.password ? await io.ask('password of the words: ', true) : undefined;
  return { words, password };
}

// what anyone can read from the contract; refuses a contract that is not this repository's code
async function readChain(net, address, code) {
  const a = await net.account(address);
  if (/frozen/.test(a.state)) throw fail('the account is frozen by the network (it could not pay for its storage): this tool does nothing with it');
  if (a.state !== 'active') return { active: false, state: a.state, balance: a.balance };
  if (!a.code.hash().equals(code.hash())) throw fail('the contract at this address is not the wallet code of this repository (code hash ' + a.code.hash().toString('hex') + '): nothing is signed for it');
  const s = a.data.beginParse(); const head = s.loadBuffer(32), used = s.loadUint(32), tag = s.loadBuffer(8);
  const r = s.loadRef().beginParse(); const publicKey = r.loadBuffer(32), seqno = r.loadUint(32), pendingKey = r.loadUintBig(256), pendingUntil = r.loadUint(32);
  return { active: true, state: 'active', balance: a.balance, head, used, tag, publicKey, seqno, pendingKey, pendingUntil };
}

async function checkNetwork(net, w) {
  const id = await net.globalId();
  if (id !== IDS[w.network]) throw fail('the wallet file is for ' + w.network + ' (id ' + IDS[w.network] + ') but the network answers id ' + id);
  return id;
}

// the signer for this wallet, made from the words and from what the chain says
async function openSigner(io, flags, w, chain, code, prices, clock) {
  const { words, password } = await getWords(flags, io);
  const opt = { net: IDS[w.network], account: w.account, account_options: { gasPrices: prices.gas, prices: prices.fwd, clock } };
  if (password !== undefined) opt.password = password;
  let signer;
  if (chain.active) {
    signer = await K.restoreFromMnemonic(L, words, { address: w.address, tag: chain.tag, publicKey: chain.publicKey, head: chain.head }, { ...opt, createdWith: code });
    if (!signer.addressVerified) { signer.wipe(); throw fail('the address could not be checked against the words'); }
  } else {
    signer = await K.walletFromMnemonic(L, code, words, opt);
    if (!signer.address.equals(w.address)) { signer.wipe(); throw fail('these words do not give the address in the wallet file (wrong words, password, account number or network)'); }
  }
  return signer;
}

const friendly = (w, bounceable) => w.address.toString({ bounceable, testOnly: w.network === 'testnet' });
const pendingFile = (file) => file + '.pending.json';
const packed = (signer, body, withInit) => beginCell().store(storeMessage(external({ to: signer.address, init: withInit ? signer.init : undefined, body }))).endCell().toBoc();

// An address is shown in the form its message will use: bounceable or not, and marked for testnet there.
function showReading(io, d, testOnly) {
  io.out('the order, as the library reads it: ' + d.what + ' (sequence number ' + d.seqno + ', hash ' + d.orderHash.toString('hex').slice(0, 16) + '…)');
  for (const m of d.messages || []) io.out('  ' + g(m.value) + ' to ' + m.to.toString({ bounceable: m.bounce, testOnly }) + (m.bounce ? ' (bounceable)' : ' (not bounceable)') + (m.hasInit ? ' with a StateInit' : '') + ', mode ' + m.mode);
  for (const r of d.refusals) io.out('  REFUSED: ' + (r.text || r));
  for (const c of d.cautions) io.out('  CAUTION: ' + (c.text || c));
}

// wait until the wallet has spent the ticket, then report the transaction and, for a transfer, the second one
async function follow(io, net, w, code, before, opts, wantSecond) {
  const t0 = Date.now(); let now;
  for (;;) {
    now = await readChain(net, w.address, code);
    if (now.active && (!before.active || now.used !== before.used || now.seqno !== before.seqno || !now.tag.equals(before.tag))) break;
    if (Date.now() - t0 > opts.waitMs) { io.out('sent, but no transaction was seen in ' + Math.round(opts.waitMs / 1000) + ' s. Run `resume`: it sends the SAME message again and signs nothing new.'); return { landed: false }; }
    await new Promise((r) => setTimeout(r, opts.pollMs));
  }
  let first, second;
  for (let i = 0; i < 12; i++) {
    const txs = await net.transactions(w.address, 8);
    first = txs.find((t) => t.external && (before.lastLt === undefined || t.lt > before.lastLt));
    second = first && txs.find((t) => t.from && t.from.equals(w.address) && t.op === L.OP_RUN && t.lt > first.lt);
    if (first && (second || !wantSecond || first.exit !== 0)) break;
    await new Promise((r) => setTimeout(r, opts.pollMs));
  }
  if (!first) { io.out('the ticket was spent, but the transaction could not be read back; see `status`'); return { landed: true, after: now }; }
  io.out('first transaction: exit ' + first.exit + ', fee ' + g(first.fees) + (first.exit === 0 ? ' (signature verified)' : ' (the order FAILED; its ticket is spent and the fee was paid)'));
  if (wantSecond && first.exit === 0) {
    if (!second) io.out('second transaction: not seen yet; see `status`');
    else io.out('second transaction: exit ' + second.exit + ', action phase ' + second.actionCode + ', messages sent ' + second.sent + ', skipped ' + second.skipped + ', fee ' + g(second.fees) + (second.exit === 0 && second.actionCode === 0 && second.skipped === 0 ? '' : '  (NOT all sent; the order is used up and is not retried)'));
  }
  io.out('sequence number now ' + now.seqno + '; balance ' + g(now.balance));
  return { landed: true, first, second, after: now };
}

// the common path of deploy, send and renew: read, build, show, check, ask, sign, save, send, follow
async function submit(io, net, flags, file, opts, build) {
  const w = readWalletFile(file); const code = await walletCode();
  if (fs.existsSync(pendingFile(file))) throw fail('an earlier order is still on its way: run `resume` first');
  await checkNetwork(net, w);
  const skew = opts.now() - await net.time();
  if (Math.abs(skew) > MAX_SKEW) throw fail('this computer\'s clock and the network\'s differ by ' + skew + ' s: an order would expire at the wrong time. Set the clock first.');
  const prices = await net.prices(); const chain = await readChain(net, w.address, code);
  const history = await net.transactions(w.address, 20); chain.lastLt = history.length ? history[0].lt : undefined;
  if (!chain.active && history.some((t) => t.external) && !flags['allow-redeploy'])
    throw fail('this address had a contract and has none now (the network deletes a wallet that cannot pay for its storage). Deploying again puts the FIRST key and the first ticket chain back. Give --allow-redeploy if that is what you want.');
  if (!chain.active && chain.balance === 0n) throw fail('the address holds nothing yet. Send funds to ' + friendly(w, false) + ' first.');
  if (w.network === 'mainnet') for (const l of MAINNET_WARNING) io.out(l);
  const clock = () => opts.now(); const signer = await openSigner(io, flags, w, chain, code, prices, clock);
  try {
    const seqno = chain.active ? chain.seqno : 0, head = chain.active ? chain.head : signer.tickets.head;
    if (chain.active && signer.ticketsLeft === null) throw fail('the ticket chain on the contract is not one these words give: an order can only be carried in by another wallet');
    if (chain.active && signer.ticketsLeft === 0) throw fail('no ticket is left on the current chain');
    const built = build(signer, seqno, opts.now() + VALIDITY, chain);
    const d = L.describe(built.order, signer.address, prices.gas); showReading(io, d, w.network === 'testnet');
    if (d.refusals.length) throw fail('the library refuses this order');
    if (d.cautions.length && !flags['allow-cautions']) throw fail('the reading carries a caution: nothing is signed (give --allow-cautions to sign all the same)');
    const out = (d.messages || []).reduce((s, m) => s + m.value, 0n), need = d.need ?? 0n, gas = L.gasFee(0, 1000000, prices.gas);
    const floor = out + need + gas + (flags['allow-drain'] ? 0n : RESERVE);
    io.out('balance ' + g(chain.balance) + '; this order needs up to ' + g(out + need + gas) + ' (amounts ' + g(out) + ', fees at most ' + g(need + gas) + ')');
    if (chain.balance < floor) throw fail('the balance is too low for this order' + (flags['allow-drain'] ? '' : ' and the 0.1 GRAM kept for storage (give --allow-drain to go under it)'));
    if (chain.active && signer.ticketsLeft <= 64) io.out('NOTE: ' + signer.ticketsLeft + ' tickets left on this chain: run `renew` soon');
    if (flags['dry-run']) { io.out('dry run: nothing was signed or sent'); return { dryRun: true, reading: d }; }
    if (w.network === 'mainnet' && !flags['yes-mainnet'] && (await io.ask('type MAINNET to go on: ')) !== 'MAINNET') throw fail('not confirmed');
    if (!flags.yes && !/^y(es)?$/i.test(await io.ask('sign and send? [y/N] '))) throw fail('not confirmed');
    const tries = flags.tries === undefined ? 4 : Number(flags.tries);
    if (!Number.isInteger(tries) || tries < 1 || tries > MAX_TRIES) throw fail('--tries must be a whole number from 1 to ' + MAX_TRIES + ' (an order is valid for ' + VALIDITY + ' s and a try takes about 2 s)');
    io.out('signing (' + tries + (tries === 1 ? ' try' : ' tries') + ')…');
    const best = signer.signBest(built.order, tries);
    if (opts.now() > d.validUntil - LATEST) throw fail('signing took too long: the order would expire on its way. Nothing was sent; run the command again with fewer --tries.');
    const boc = packed(signer, signer.external(built.order, head, best.sig), !chain.active);
    const snapshot = { active: chain.active, used: chain.used, seqno: chain.seqno, tag: chain.active ? chain.tag.toString('hex') : null, lastLt: chain.lastLt === undefined ? null : chain.lastLt.toString() };
    fs.writeFileSync(pendingFile(file), JSON.stringify({ boc: boc.toString('base64'), validUntil: d.validUntil, orderHash: d.orderHash.toString('hex'), wantSecond: d.kind === 0, before: snapshot }), { mode: 0o600 });
    try { await net.send(boc); } catch (e) { io.out('the node did not take the message: ' + e.message); io.out('Run `resume` to send the SAME message again; nothing new is signed.'); return { landed: false, refused: true }; }
    const r = await follow(io, net, w, code, chain, opts, d.kind === 0);
    if (r.landed) { fs.unlinkSync(pendingFile(file)); if (built.done) built.done(); }
    return r;
  } finally { signer.wipe(); }
}

const commands = {
  async new(io, net, flags, args, file) {
    if (!(flags.network in IDS)) throw fail('give --network testnet or --network mainnet');
    if (fs.existsSync(file)) throw fail(file + ' exists already: give another --wallet');
    const password = flags.password ? await io.ask('password for the new words: ', true) : undefined;
    const account = flags.account === undefined ? 0 : Number(flags.account); const code = await walletCode();
    const words = await K.newMnemonic(password); const opt = { net: IDS[flags.network], account }; if (password !== undefined) opt.password = password;
    const a = await K.walletFromMnemonic(L, code, words, opt); const w = { network: flags.network, address: a.address, account }; a.wipe();
    fs.writeFileSync(file, JSON.stringify({ version: 1, network: w.network, address: a.address.toRawString(), account, codeHash: code.hash().toString('hex') }, null, 1));
    io.out('The 24 words of this wallet. Write them down now: they are shown once and stored nowhere.'); io.out(''); io.out(words.join(' ')); io.out('');
    io.out('wallet file: ' + file + ' (public data only)'); io.out('network: ' + w.network); io.out('address, to send funds to: ' + friendly(w, false));
    if (w.network === 'mainnet') for (const l of MAINNET_WARNING) io.out(l);
    io.out('next: send funds to the address, then run `deploy`.');
    return { address: a.address, words };
  },
  async restore(io, net, flags, args, file) {
    if (!(flags.network in IDS)) throw fail('give --network testnet or --network mainnet');
    if (fs.existsSync(file)) throw fail(file + ' exists already: give another --wallet');
    const { words, password } = await getWords(flags, io); const account = flags.account === undefined ? 0 : Number(flags.account); const code = await walletCode();
    const opt = { net: IDS[flags.network], account }; if (password !== undefined) opt.password = password;
    const a = await K.walletFromMnemonic(L, code, words, opt); const w = { network: flags.network, address: a.address }; a.wipe();
    fs.writeFileSync(file, JSON.stringify({ version: 1, network: w.network, address: a.address.toRawString(), account, codeHash: code.hash().toString('hex') }, null, 1));
    io.out('wallet file: ' + file); io.out('address: ' + friendly(w, false)); return { address: a.address };
  },
  async status(io, net, flags, args, file) {
    const w = readWalletFile(file); const code = await walletCode(); await checkNetwork(net, w);
    const c = await readChain(net, w.address, code); const txs = await net.transactions(w.address, 5);
    io.out('network: ' + w.network); io.out('address: ' + friendly(w, c.active) + (c.active ? '' : '  (not deployed: send funds to this form)'));
    io.out('state: ' + c.state + '; balance ' + g(c.balance));
    if (c.active) {
      io.out('sequence number ' + c.seqno + '; tickets used on this chain ' + c.used + ' of ' + L.N_TICKETS + (L.N_TICKETS - c.used <= 64 ? '  (run `renew` soon)' : ''));
      if (c.pendingKey !== 0n) io.out('a key change is proposed, open until ' + new Date(c.pendingUntil * 1000).toISOString());
    } else if (txs.some((t) => t.external)) io.out('WARNING: this address had a contract and has none now. Deploying again puts the first key and the first ticket chain back.');
    for (const t of txs) io.out('  ' + new Date(t.now * 1000).toISOString() + '  ' + (t.external ? 'order' : t.from && t.from.equals(w.address) ? 'its actions' : 'incoming') + (t.exit === null ? '' : '  exit ' + t.exit + (t.actionCode ? ', action ' + t.actionCode : '') + ', fee ' + g(t.fees)));
    return { chain: c, txs };
  },
  deploy: (io, net, flags, args, file, opts) => submit(io, net, flags, file, opts, (signer, seqno, validUntil, chain) => {
    if (chain.active) throw fail('the wallet is deployed already');
    return { order: signer.send(seqno, validUntil, []) };
  }),
  send: (io, net, flags, args, file, opts) => submit(io, net, flags, file, opts, (signer, seqno, validUntil) => {
    if (args.length !== 2) throw fail('usage: send <address> <amount>');
    let to, bounce = true;
    try { if (Address.isFriendly(args[0])) { const f = Address.parseFriendly(args[0]); to = f.address; bounce = f.isBounceable; } else to = Address.parseRaw(args[0]); } catch (e) { throw fail('not an address: ' + args[0]); }
    if (!/^\d+(\.\d{1,9})?$/.test(args[1])) throw fail('the amount is a number of GRAM with at most 9 decimals');
    const m = { to, value: toNano(args[1]), bounce };
    if (flags.comment !== undefined) m.body = beginCell().storeUint(0, 32).storeStringTail(flags.comment).endCell();
    return { order: signer.send(seqno, validUntil, [m]) };
  }),
  renew: (io, net, flags, args, file, opts) => submit(io, net, flags, file, opts, (signer, seqno, validUntil, chain) => {
    if (!chain.active) throw fail('deploy the wallet first');
    const nc = signer.newChain(seqno, validUntil); return { order: nc.order, done: () => nc.use() };
  }),
  async resume(io, net, flags, args, file, opts) {
    const w = readWalletFile(file); const code = await walletCode(); const pf = pendingFile(file);
    if (!fs.existsSync(pf)) { io.out('nothing is on its way'); return { landed: null }; }
    await checkNetwork(net, w); const p = JSON.parse(fs.readFileSync(pf, 'utf8')); const b = p.before;
    const before = { active: b.active, used: b.used, seqno: b.seqno, tag: b.tag ? Buffer.from(b.tag, 'hex') : Buffer.alloc(8), lastLt: b.lastLt === null ? undefined : BigInt(b.lastLt) };
    const c = await readChain(net, w.address, code);
    const arrived = c.active && (!before.active || c.used !== before.used || c.seqno !== before.seqno || !c.tag.equals(before.tag));
    if (!arrived && opts.now() > p.validUntil - 30) { fs.unlinkSync(pf); io.out('the order expired without arriving; nothing was spent. It can be made again.'); return { landed: false, expired: true }; }
    if (!arrived) { io.out('sending the same message again (nothing new is signed)…'); try { await net.send(Buffer.from(p.boc, 'base64')); } catch (e) { io.out('the node said: ' + e.message); } }
    const r = await follow(io, net, w, code, before, arrived ? { ...opts, waitMs: 0 } : opts, p.wantSecond);
    if (r.landed) fs.unlinkSync(pf); return r;
  },
};

// run one command. `env` lets a test give its own network, terminal and clock.
async function run(argv, env = {}) {
  const { command, args, flags } = parse(argv); const io = env.io || terminal();
  if (!command || command === 'help' || !commands[command]) { io.out(HELP); return { help: true }; }
  const file = flags.wallet || 'slhdsa-wallet.json';
  const opts = { waitMs: env.waitMs ?? 150000, pollMs: env.pollMs ?? 4000, now: env.now || (() => Math.floor(Date.now() / 1000)) };
  let net = env.net;
  if (!net && command !== 'new' && command !== 'restore') net = toncenter(readWalletFile(file).network, process.env.TONCENTER_API_KEY);
  try { return await commands[command](io, net, flags, args, file, opts); } finally { if (io.close) io.close(); }
}

if (require.main === module) run(process.argv.slice(2)).then(() => process.exit(0), (e) => { console.error(e.expected ? 'stopped: ' + e.message : e.stack || String(e)); process.exit(1); });
module.exports = { run, parse, HELP };
