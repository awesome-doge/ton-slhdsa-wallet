// The command-line wallet (cli/wallet.js) against the contract, offline: the network is a @ton/sandbox chain behind the
// interface of cli/net.js, the terminal is a script of answers. The sandbox answers the mainnet id, so the wallet files
// here say "mainnet" and the tool's mainnet question is part of what is tested.
//   node test/clitest.js
const fs = require('fs'); const os = require('os'); const path = require('path');
const { Blockchain } = require('@ton/sandbox'); const { Address, toNano } = require('@ton/core');
const { run } = require('../cli/wallet'); const { sandbox } = require('../cli/net');

(async () => {
  let pass = 0, fail = 0;
  const check = (name, ok, detail = '') => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  | ' + detail : ''}`); };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clitest-')); const file = path.join(dir, 'w.json'); const pending = file + '.pending.json';
  const bc = await Blockchain.create(); bc.now = 1800000000; const T = await bc.treasury('t'); const net = sandbox(bc);
  const dest = new Address(0, Buffer.alloc(32, 7)); const balance = async (a) => (await bc.getContract(a)).balance;
  // a terminal that answers from a list and keeps what was printed
  const term = (answers) => { const lines = [], asked = []; return { lines, asked, out: (s = '') => lines.push(s), ask: async (q) => { asked.push(q); if (!answers.length) throw new Error('no answer left for: ' + q); return answers.shift(); } }; };
  const cli = async (argv, answers = [], n = net) => { const io = term(answers); let result, error; try { result = await run([...argv, '--wallet', file], { io, net: n, now: () => bc.now, waitMs: 50, pollMs: 1 }); } catch (e) { error = e; } return { io, result, error, text: io.lines.join('\n') }; };
  const stopped = (r, re) => !!r.error && r.error.expected === true && re.test(r.error.message);

  const made = await cli(['new', '--network', 'mainnet']); const words = made.result.words.join(' '); const address = made.result.address;
  const onDisk = JSON.parse(fs.readFileSync(file, 'utf8'));
  check('new: 24 words shown once; the wallet file holds public data only', made.result.words.length === 24 && made.text.includes(words) && Object.keys(onDisk).sort().join() === 'account,address,codeHash,network,version' && !fs.readFileSync(file, 'utf8').includes(made.result.words[0] + ' '));

  const empty = await cli(['deploy']);
  check('deploy at an address that holds nothing: stopped before the words are asked for', stopped(empty, /holds nothing/) && empty.io.asked.length === 0);

  await T.send({ to: address, value: toNano('5'), bounce: false });
  const dry = await cli(['deploy', '--dry-run'], [words]);
  check('a dry run reads and shows the order, signs nothing, leaves nothing on disk', dry.result?.dryRun === true && !fs.existsSync(pending) && (await net.account(address)).state !== 'active' && /dry run/.test(dry.text));

  const noMain = await cli(['deploy'], [words, 'yes']);
  check('on mainnet the word MAINNET is asked for; another answer stops before signing', stopped(noMain, /not confirmed/) && noMain.text.includes('MAINNET.') && (await net.account(address)).state !== 'active');

  const wrong = await cli(['deploy'], [made.result.words.slice().reverse().join(' ')]);
  check('other words: stopped, nothing signed', !!wrong.error && (await net.account(address)).state !== 'active', String(wrong.error && wrong.error.message).slice(0, 80));

  const dep = await cli(['deploy'], [words, 'MAINNET', 'y']); const afterDeploy = await cli(['status']);
  check('deploy: the contract is active, the order verified, nothing left on its way', !dep.error && dep.result.landed && dep.result.first.exit === 0 && afterDeploy.result.chain.active && afterDeploy.result.chain.seqno === 1 && !fs.existsSync(pending), dep.error ? dep.error.message : dep.text.split('\n').slice(-3).join(' / '));

  const b0 = await balance(dest); const sent = await cli(['send', dest.toString({ bounceable: false }), '0.25', '--comment', 'hello'], [words, 'MAINNET', 'y']);
  check('send: two transactions, both exit 0, one message sent, the amount arrives', !sent.error && sent.result.first.exit === 0 && sent.result.second && sent.result.second.exit === 0 && sent.result.second.actionCode === 0 && sent.result.second.sent === 1 && (await balance(dest)) - b0 === toNano('0.25'), sent.error ? sent.error.message : '');
  check('send shows the reading before it asks: the amount, and the destination in the form that was given', sent.text.includes('0.25 GRAM to ' + dest.toString({ bounceable: false }) + ' (not bounceable)') && sent.io.asked.join('|').indexOf('sign and send') > 0);

  const tooMuch = await cli(['send', dest.toString(), '1000'], [words]);
  check('more than the balance: stopped before the questions', stopped(tooMuch, /balance is too low/) && tooMuch.io.asked.length === 1);
  const bal = await balance(address); const drain = await cli(['send', dest.toString(), (Number(bal - toNano('0.15')) / 1e9).toFixed(9)], [words]);
  check('an amount that would leave less than 0.1: stopped unless --allow-drain', stopped(drain, /0\.1 GRAM kept/));
  const badAddr = await cli(['send', 'not-an-address', '1'], [words]); const badAmt = await cli(['send', dest.toString(), '1e3'], [words]);
  check('a wrong address or amount: stopped', stopped(badAddr, /not an address/) && stopped(badAmt, /amount/));

  const tagBefore = afterDeploy.result.chain.tag.toString('hex'); const renewed = await cli(['renew', '--yes', '--yes-mainnet'], [words]); const st2 = await cli(['status']);
  const afterRenew = await cli(['send', dest.toString({ bounceable: false }), '0.1', '--yes', '--yes-mainnet', '--tries', '1'], [words]);
  check('renew: a new ticket chain (new tag, 0 used); the next send works from the words alone', !renewed.error && renewed.result.first.exit === 0 && st2.result.chain.tag.toString('hex') !== tagBefore && st2.result.chain.used === 0 && !afterRenew.error && afterRenew.result.second.exit === 0, renewed.error ? renewed.error.message : (afterRenew.error ? afterRenew.error.message : ''));

  // a network that drops the first message it is given
  const bocs = []; let drop = 1; const lossy = { ...net, send: async (b) => { bocs.push(b.toString('base64')); if (drop-- > 0) return; return net.send(b); } };
  const lost = await cli(['send', dest.toString({ bounceable: false }), '0.1', '--yes', '--yes-mainnet', '--tries', '1'], [words], lossy);
  const kept = fs.existsSync(pending);
  const again = await cli(['send', dest.toString({ bounceable: false }), '0.1', '--yes', '--yes-mainnet'], [words], lossy);
  const b1 = await balance(dest); const resumed = await cli(['resume'], [], lossy);
  check('a message that did not arrive: kept on disk; a new order is refused; resume sends the SAME bytes, asks for no words, and it arrives once', lost.result && lost.result.landed === false && kept && stopped(again, /still on its way/) && !resumed.error && resumed.result.landed && resumed.io.asked.length === 0 && bocs.length === 2 && bocs[0] === bocs[1] && (await balance(dest)) - b1 === toNano('0.1') && !fs.existsSync(pending), resumed.error ? resumed.error.message : '');
  const nothing = await cli(['resume']);
  check('resume with nothing on its way says so', nothing.result.landed === null);

  drop = 1; await cli(['send', dest.toString({ bounceable: false }), '0.1', '--yes', '--yes-mainnet', '--tries', '1'], [words], lossy); bc.now += 1000; const b2 = await balance(dest); const expired = await cli(['resume'], [], lossy);
  check('an order that expired before it arrived is dropped, not sent again', expired.result.expired === true && !fs.existsSync(pending) && bocs.length === 3 && (await balance(dest)) === b2);

  const skewed = term([words]); let e0; try { await run(['send', dest.toString(), '0.1', '--wallet', file], { io: skewed, net, now: () => bc.now + 600 }); } catch (e) { e0 = e; }
  check('a clock ten minutes off the network\'s: stopped before the words are asked for', !!e0 && /clock/.test(e0.message) && skewed.asked.length === 0);
  const refusing = { ...net, send: async () => { throw new Error('node says no'); } }; const refusedSend = await cli(['send', dest.toString({ bounceable: false }), '0.1', '--yes', '--yes-mainnet', '--tries', '1'], [words], refusing); const keptToo = fs.existsSync(pending); const cleared = await cli(['resume']);
  check('a node that refuses the message: said in plain words, the message kept; resume then delivers it', refusedSend.result && refusedSend.result.refused === true && /did not take the message/.test(refusedSend.text) && keptToo && cleared.result.landed && !fs.existsSync(pending));
  const manyTries = await cli(['send', dest.toString({ bounceable: false }), '0.1', '--yes', '--yes-mainnet', '--tries', '500'], [words]);
  check('more tries than fit in an order\'s validity: stopped', stopped(manyTries, /--tries must be/));

  const foreign = path.join(dir, 'foreign.json'); fs.writeFileSync(foreign, JSON.stringify({ version: 1, network: 'mainnet', address: T.address.toRawString(), account: 0 }));
  const io1 = term([words]); let e1; try { await run(['send', dest.toString(), '0.1', '--wallet', foreign], { io: io1, net, now: () => bc.now, waitMs: 50, pollMs: 1 }); } catch (e) { e1 = e; }
  check('an address that holds other code: refused before the words are asked for', !!e1 && /not the wallet code/.test(e1.message) && io1.asked.length === 0);

  const other = path.join(dir, 'testnet.json'); fs.writeFileSync(other, JSON.stringify({ ...onDisk, network: 'testnet' }));
  const io2 = term([words]); let e2; try { await run(['status', '--wallet', other], { io: io2, net, now: () => bc.now }); } catch (e) { e2 = e; }
  check('a wallet file for another network than the one that answers: refused', !!e2 && /network answers id -239/.test(e2.message));

  const file2 = path.join(dir, 'again.json'); const io3 = term([words]); const back = await run(['restore', '--network', 'mainnet', '--wallet', file2], { io: io3, net });
  check('restore: the same address from the words', back.address.equals(address));

  const wf = path.join(dir, 'words.txt'); fs.writeFileSync(wf, words, { mode: 0o644 }); const open = await cli(['send', dest.toString({ bounceable: false }), '0.1', '--dry-run', '--words-file', wf]);
  fs.chmodSync(wf, 0o600); const closed = await cli(['send', dest.toString({ bounceable: false }), '0.1', '--dry-run', '--words-file', wf]);
  check('a words file others can read is refused; one only the owner can read is taken', (process.platform === 'win32' || stopped(open, /chmod 600/)) && closed.result?.dryRun === true);

  let argvRefused = false; try { await run(['send', '--words', words]); } catch (e) { argvRefused = /unknown option/.test(e.message); }
  check('the words cannot be given on the command line', argvRefused);

  fs.rmSync(dir, { recursive: true, force: true });
  console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
