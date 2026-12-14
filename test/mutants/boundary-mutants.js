// Runs mutants of wallet.tolk against boundary.js and says, for each, which named check catches it.
//
//   node test/mutants/boundary-mutants.js            the 18 contract mutants in a19-mutants.json
//   HAND=1 node test/mutants/boundary-mutants.js     a few hand mutations (below), to show that the checks bite, and the D1 list
//   D1=1 node test/mutants/boundary-mutants.js       the contract mutants no other test file catches
//   ONLY=V02,W18   only these;   SHARD=k/n   every n-th, starting at k (to run several processes side by side)
//
// The A19 definitions are in a19-mutants.json, beside this file.
//
// Outcomes, kept apart. Only the first is "caught":
//   KILLED     a named check fails on the mutant (the check is printed)
//   SURVIVED   every check passes on the mutant
//   PATTERN    the text to replace does not occur exactly once      NO CHANGE  the compiled code is the same
//   COMPILE    the mutant does not compile                          ERROR      a group of checks threw, or the run did
//   TIMEOUT    the run took longer than LIMIT seconds (default 1200); the driver then stops, since the run cannot be cancelled
// The shipped contract is run first and must pass every check with no group stopped; otherwise nothing is judged (status 2).
// Exit status: 0 only when every selected mutant is KILLED; 1 when any is not; 2 when nothing was selected (ONLY= or
// SHARD= matched nothing) or the shipped contract does not pass.
const fs = require('fs'); const path = require('path');
const { compile } = require('../../src/compile'); const { run } = require('../boundary');
const SURVIVORS = ['V02', 'V06', 'V08', 'V09', 'V10', 'V11', 'V12', 'V13', 'V15', 'V16', 'V26', 'V29', 'V31', 'V33', 'V34', 'V41', 'W18', 'W19'];

// each mutant: [id, description, [[find, replace], ...]]
// The list is shipped beside this file (a19-mutants.json): each entry is [id, description, [[find, replace], ...]].
function a19Mutants() { const all = new Map(require('./a19-mutants.json').map((m) => [m[0], m])); return SURVIVORS.map((id) => all.get(id) ?? [id, '(not in the shipped list)', null]); }

// Hand mutations, one or two per group of checks. They are not aimed at by any check: each changes a boundary SPEC states.
const HAND = [
  ['H01', 'modes: +32 is refused only when +16 is absent', [['assert ((cs.loadUint(8) & 32) == 0) throw ERR_DESTROY_MODE;', 'assert ((cs.loadUint(8) & 48) != 32) throw ERR_DESTROY_MODE;']]],
  ['H02', 'modes: the mode with +32 exits with 130 instead of 131', [['assert ((cs.loadUint(8) & 32) == 0) throw ERR_DESTROY_MODE;', 'assert ((cs.loadUint(8) & 32) == 0) throw ERR_ACTIONS;']]],
  ['H03', 'balance rule: one nanogram more is asked for', [['assert (contract.getOriginalBalance() >= need + floorFee()) throw ERR_NEED;', 'assert (contract.getOriginalBalance() >= need + floorFee() + 1) throw ERR_NEED;']]],
  ['H04', 'balance rule: the room is priced for 999,999 gas', [['const GAS_VERIFY = 1000000 ', 'const GAS_VERIFY = 999999 ']]],
  ['H05', 'validity: 601 s allowed', [['const MAX_VALIDITY = 600 ', 'const MAX_VALIDITY = 601 ']]],
  ['H06', 'validity: an order expiring exactly now is refused', [['(validUntil >= blockchain.now())', '(validUntil > blockchain.now())']]],
  ['H07', 'sequence number: a later number is accepted', [['assert (os.loadUint(32) == rest.seqno) throw ERR_SEQNO;', 'assert (os.loadUint(32) >= rest.seqno) throw ERR_SEQNO;']]],
  ['H08', 'order of the checks: the expiry before the sequence number', [['    assert (os.loadUint(32) == rest.seqno) throw ERR_SEQNO;\n', '    val sq = os.loadUint(32);\n'], ['    assert ((validUntil >= blockchain.now()) & (validUntil <= blockchain.now() + MAX_VALIDITY)) throw ERR_VALIDITY;\n', '    assert ((validUntil >= blockchain.now()) & (validUntil <= blockchain.now() + MAX_VALIDITY)) throw ERR_VALIDITY;\n    assert (sq == rest.seqno) throw ERR_SEQNO;\n']]],
  ['H09', 'second transaction: 256 actions allowed', [['assert (count <= 255) throw ERR_ACTIONS;', 'assert (count <= 256) throw ERR_ACTIONS;']]],
  ['H10', 'second transaction: a hand-over is taken from any sender', [['        if (in.senderAddress != contract.getAddress()) { return; }', '']]],
  ['H11', 'second transaction: the wallet is recognised by its account id alone (any workchain)', [['assert (!((wc == myWorkchain) & (hash == myHash))) throw ERR_TO_SELF;', 'assert (hash != myHash) throw ERR_TO_SELF;']]],
  ['H12', 'second transaction: a source written in is let through', [['            assert (ms.loadUint(2) == 0) throw ERR_ACTIONS; // src: addr_none\n', '            ms.skipBits(2);\n']]],
  ['H13', 'first transaction: the hand-over is sent bounceable', [['val m = beginCell().storeUint(0x10, 6)', 'val m = beginCell().storeUint(0x18, 6)']]],
  ['H14', 'first transaction: the hand-over carries the fee of 499,999 gas', [['const HANDOVER_GAS = 500000 ', 'const HANDOVER_GAS = 499999 ']]],
  ['H15', 'tickets: the floor is two verifications, not three', [['assert (contract.getOriginalBalance() >= 3 * floorFee()) throw ERR_FLOOR;', 'assert (contract.getOriginalBalance() >= 2 * floorFee()) throw ERR_FLOOR;']]],
  ['H16', 'exit codes: an unknown kind exits with 128', [['const ERR_KIND = 124', 'const ERR_KIND = 128']]],
];

// Six mutants of wallet.tolk. (The
// seventh swaps acceptExternalMessage and commitContractDataAndActions, two statements between which nothing can stop
// the run: no transaction tells the two orders apart, and it is not listed.)
const D1 = [
  ['D1-r1-07', 'second transaction: the next cell of the list is opened with the ordinary opener (a special cell as `prev` stops the run instead of exiting with 130)', [['        cs = prev.beginParseAllowExotic();\n    }\n    setTvmRegisterC5(actions);', '        cs = prev.beginParse();\n    }\n    setTvmRegisterC5(actions);']]],
  ['D1-r1-09', 'kinds: kind 200 installs a ticket chain, as kind 5 does', [['    } else if (kind == 5) {', '    } else if ((kind == 5) | (kind == 200)) {']]],
  ['D1-r1-34', 'kind 5: data after the tag is refused', [['        st.ticketTag = os.loadUint(64);\n        st.ticketsUsed = 0;', '        st.ticketTag = os.loadUint(64);\n        os.assertEnd();\n        st.ticketsUsed = 0;']]],
  ['D1-r1-45', 'what is signed: the network id with its lowest bit set', [['beginCell().storeInt(globalId(), 32).storeAddress(contract.getAddress()).storeRef(order)', 'beginCell().storeInt(globalId() | 1, 32).storeAddress(contract.getAddress()).storeRef(order)']]],
  ['D1-r1-46', 'kind 6 also withdraws a proposed key', [['        contract.setCodePostponed(os.loadRef());\n', '        contract.setCodePostponed(os.loadRef());\n        rest.pendingKey = 0;\n        rest.pendingUntil = 0;\n']]],
  ['D1-r1-47', 'kind 5 also withdraws a proposed key', [['        st.ticketTag = os.loadUint(64);\n        st.ticketsUsed = 0;\n', '        st.ticketTag = os.loadUint(64);\n        st.ticketsUsed = 0;\n        rest.pendingKey = 0;\n        rest.pendingUntil = 0;\n']]],
  // the seven mutants of wallet.tolk that test.js and boundary.js both passed (two of them were
  // caught by shown.js alone). (09, accept and commit swapped, is the seventh of the group above again; 19, the
  // hand-over built without the ihr_disabled bit, gives the same message on the emulator, which sets the bit itself: not listed.)
  ['D1b-r1-11', 'a message to the wallet itself passes the walk when its amount is zero', [['            assert (!((wc == myWorkchain) & (hash == myHash))) throw ERR_TO_SELF;', '            if ((wc == myWorkchain) & (hash == myHash)) { assert (ms.loadCoins() == 0) throw ERR_TO_SELF; }']]],
  ['D1b-r1-29', 'a message to the wallet itself passes the walk when its mode has +64', [['        assert ((cs.loadUint(8) & 32) == 0) throw ERR_DESTROY_MODE;', '        val mode = cs.loadUint(8);\n        assert ((mode & 32) == 0) throw ERR_DESTROY_MODE;'], ['            assert (!((wc == myWorkchain) & (hash == myHash))) throw ERR_TO_SELF;', '            assert (!((wc == myWorkchain) & (hash == myHash) & ((mode & 64) == 0))) throw ERR_TO_SELF;']]],
  ['D1b-r1-18', 'a new-chain order naming tag 0 keeps the old tag', [['        st.ticketTag = os.loadUint(64);', '        val newTag = os.loadUint(64);\n        if (newTag != 0) { st.ticketTag = newTag; }']]],
  ['D1b-r1-21', 'the sequence number wraps to 0 after 4,294,967,295', [['    rest.seqno += 1;', '    rest.seqno = (rest.seqno + 1) & 0xffffffff;']]],
  ['D1b-r1-24', 'a transfer order without an action-list reference is used up with nothing sent', [['        // One message, to this very address, in the one standard form; the actions travel as an ordinary reference.\n', '        if (os.remainingRefsCount() != 0) {\n'], ['        sendRawMessage(m.endCell(), 3);\n', '        sendRawMessage(m.endCell(), 3);\n        }\n']]],
  ['D1b-r1-25', 'the get-method pending_key answers 0 once the proposal has expired', [['get fun pending_key(): int { return Storage.load().rest.load().pendingKey; }', 'get fun pending_key(): int { val r = Storage.load().rest.load(); return blockchain.now() <= r.pendingUntil ? r.pendingKey : 0; }']]],
  ['D1b-r1-28', 'a carried order is also taken under the operation number with its top bit set', [['    if (op != OP_CARRIED) { return; }', '    if ((op & 0x7fffffff) != OP_CARRIED) { return; }']]],
  // the three mutants of wallet.tolk that test.js and boundary.js both passed and that are not the same
  // program. (One, the hand-over body moved into
  // a reference, was caught by shown.js alone and is caught there; three more give the same transactions.)
  ['D1c-r1-21', 'second transaction: the message cell is opened before the mode is judged (a mode with +32 on a cell that cannot be opened exits with 9, not 131)', [['        assert ((cs.loadUint(8) & 32) == 0) throw ERR_DESTROY_MODE;\n        var ms = cs.loadRef().beginParse();\n', '        val mode = cs.loadUint(8);\n        var ms = cs.loadRef().beginParse();\n        assert ((mode & 32) == 0) throw ERR_DESTROY_MODE;\n']]],
  ['D1c-r1-39', 'external entry: a message with a reference after the order and the signature is refused', [['    val ticket = inMsgBody.loadUint(256);\n', '    val ticket = inMsgBody.loadUint(256);\n    assert (inMsgBody.remainingRefsCount() == 2) throw ERR_TICKET;\n']]],
  ['D1c-r3-28', 'internal entry: a carried order with data after its two references is refused', [['    runOrder(body.loadRef(), body.loadRef(), false);', '    val carriedOrder = body.loadRef();\n    val carriedSig = body.loadRef();\n    body.assertEnd();\n    runOrder(carriedOrder, carriedSig, false);']]],
];

const apply = (src, subs) => { let s = src; for (const [a, b] of subs) { if (s.split(a).length !== 2) return null; s = s.replace(a, b); } return s; };

(async () => {
  const src = fs.readFileSync(__dirname + '/../../contracts/wallet.tolk', 'utf8'); const code = await compile(src); const t0 = Date.now();
  const [k, n] = (process.env.SHARD || '0/1').split('/').map(Number); const only = process.env.ONLY ? process.env.ONLY.split(',') : null;
  const list = (process.env.D1 ? D1 : process.env.HAND ? HAND.concat(D1) : a19Mutants()).filter((m) => !only || only.includes(m[0])).filter((_, i) => i % n === k);
  if (!list.length) { console.log('no mutant selected'); process.exit(2); }
  const LIMIT = Number(process.env.LIMIT || 1200) * 1000;
  const base = await run(code);
  console.log(`shipped contract: ${base.pass} checks pass, ${base.failed.length} fail, ${base.errors.length} groups stopped by an error (${base.seed}; ${((Date.now() - t0) / 1000).toFixed(0)} s)`);
  if (base.failed.length || base.errors.length) { for (const f of base.failed) console.log('  fails on the shipped contract: ' + f.slice(0, 200)); for (const e of base.errors) console.log('  group stopped on the shipped contract: ' + e); console.log('the shipped contract does not pass: no mutant is judged'); process.exit(2); }
  const tally = {}; let timedOut = false;
  for (const [id, what, subs] of list) { const t1 = Date.now(); let outcome, why = '';
    const mutated = subs ? apply(src, subs) : null;
    if (mutated === null) outcome = 'PATTERN';
    else { let mc = null; try { mc = await compile(mutated); } catch (e) { outcome = 'COMPILE'; why = String(e.message).split('\n')[0].slice(0, 200); }
      if (mc && mc.hash().equals(code.hash())) outcome = 'NO CHANGE';
      else if (mc) { let timer; try { const r = await Promise.race([run(mc, { stopOnFail: true }), new Promise((res) => { timer = setTimeout(() => res(null), LIMIT); })]); clearTimeout(timer);
          if (r === null) { outcome = 'TIMEOUT'; why = `no result after ${LIMIT / 1000} s`; timedOut = true; }
          else if (r.failed.length) { outcome = 'KILLED'; why = r.failed[0]; } else if (r.errors.length) { outcome = 'ERROR'; why = 'groups stopped by an error: ' + r.errors.join(', '); } else { outcome = 'SURVIVED'; why = `${r.pass} checks pass`; } }
        catch (e) { clearTimeout(timer); outcome = 'ERROR'; why = String(e.message).split('\n')[0].slice(0, 300); } } }
    tally[outcome] = (tally[outcome] || 0) + 1; console.log(`${outcome}  ${id} ${what}${why ? '  <- ' + why : ''}  (${((Date.now() - t1) / 1000).toFixed(0)} s)`); if (timedOut) break; }
  console.log(`\n${Object.entries(tally).map(([a, b]) => `${b} ${a}`).join(', ')} of ${list.length}  (${((Date.now() - t0) / 1000).toFixed(0)} s)`);
  process.exit((tally.KILLED || 0) === list.length ? 0 : 1);
  process.exit(0);
})().catch((e) => { console.log('ERROR', String(e.stack || e).split('\n').slice(0, 6).join('\n')); process.exit(1); });
