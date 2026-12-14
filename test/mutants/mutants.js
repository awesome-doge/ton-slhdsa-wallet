// Mutation tests for wallet.tolk: every mutant of the restricted wallet's source that still applies, plus the ones that belong to the
// hand-over and to the second transaction. The suite must fail on each, and not merely because honest signing broke.
const fs = require('fs'); const { compile } = require('../../src/compile'); const { run } = require('../suite'); const V1 = require('../../restricted/mutants');
const NEED = 'assert (contract.getOriginalBalance() >= need + floorFee()) throw ERR_NEED;'; const SENDER = '        if (in.senderAddress != contract.getAddress()) { return; }   // only this wallet can ask itself to run actions: from anyone else it is a deposit\n';
const SHAPE = 'assert ((cs.remainingBitsCount() == 40) & (cs.remainingRefsCount() == 2)) throw ERR_ACTIONS;';
const BLOCK = "            ms.skipBits(3);                                 // ihr_disabled, bounce, bounced\n            assert (ms.loadUint(2) == 0) throw ERR_ACTIONS; // src: addr_none\n            assert (ms.loadUint(3) == 4) throw ERR_ACTIONS; // dest: addr_std, no anycast\n            val wc = ms.loadInt(8);\n            val hash = ms.loadUint(256);\n            assert (!((wc == myWorkchain) & (hash == myHash))) throw ERR_TO_SELF;\n";
// the walk over the messages of a list, from the helper above it to the test of the first bit: one stretch of the source, so that a mutant can add a helper and use it
const TOLK = fs.readFileSync(__dirname + '/../../contracts/wallet.tolk', 'utf8'); const HELPER = 'fun cell.beginParseAllowExotic(self): slice\n    asm "XCTOS" "DROP"\n', MSG = '        var ms = cs.loadRef().beginParse();\n', FIRST = '        if (ms.loadUint(1) == 0) {'; const WALK = TOLK.slice(TOLK.indexOf(HELPER), TOLK.indexOf(FIRST, TOLK.indexOf(MSG)) + FIRST.length);
const M2 = [
  // each rule kept for basechain wallets only (and the expiry of a proposal cut to 31 bits)
  ['D1e masterchain: a masterchain wallet takes a hand-over from any sender', SENDER, SENDER.replace('if (in.senderAddress != contract.getAddress()) { return; }', 'if ((in.senderAddress != contract.getAddress()) & (contract.getAddress().getWorkchain() == 0)) { return; }')],
  ['D1e masterchain: a mode with +32 is refused for basechain wallets only', 'assert ((cs.loadUint(8) & 32) == 0) throw ERR_DESTROY_MODE;', 'assert (((cs.loadUint(8) & 32) == 0) | (myWorkchain != 0)) throw ERR_DESTROY_MODE;'],
  ['D1e masterchain: new code by external message is allowed for masterchain wallets', 'assert (!byExternal) throw ERR_CODE_BY_EXTERNAL;', 'assert (!byExternal | (contract.getAddress().getWorkchain() != 0)) throw ERR_CODE_BY_EXTERNAL;'],
  ['D1e masterchain: on a masterchain wallet a confirmation is accepted after the proposal expired', 'assert ((rest.pendingKey != 0) & (blockchain.now() <= rest.pendingUntil)) throw ERR_NO_PENDING;', 'assert ((rest.pendingKey != 0) & ((blockchain.now() <= rest.pendingUntil) | (contract.getAddress().getWorkchain() != 0))) throw ERR_NO_PENDING;'],
  ['D1e the expiry of a proposal is stored modulo 2^31', 'rest.pendingUntil = newKey != 0 ? blockchain.now() + PENDING_LIFE : 0;', 'rest.pendingUntil = newKey != 0 ? (blockchain.now() + PENDING_LIFE) & 0x7fffffff : 0;'],
  ['F5 a message of the list that is a special cell is read as it stands, not as the library it names', MSG, '        var ms = cs.loadRef().beginParseAllowExotic();\n'],
  ['F5 the walk does not judge what a published library cell holds', WALK, WALK.replace(HELPER, HELPER + '\nfun cell.isSpecialCell(self): bool\n    asm "XCTOS" "NIP"\n').replace(MSG, '        val msgCell = cs.loadRef();\n        var ms = msgCell.beginParse();\n').replace(FIRST, '        if ((ms.loadUint(1) == 0) & !msgCell.isSpecialCell()) {')],
  ['D1f a hand-over that arrives with less than the present fee of the second transaction is a deposit', SENDER, SENDER + '        if (in.valueCoins < handoverValue()) { return; }\n'],
  ['D1f data left in the signature after its last element makes it invalid', '    return node == pkRoot;', '    return (node == pkRoot) & sig.isEmpty();'],
  ['D1f a reference left in the signature after its last element makes it invalid', '    return node == pkRoot;', '    return (node == pkRoot) & (sig.remainingRefsCount() == 0);'],
  ['D1f bits left in the signature after its last element make it invalid', '    return node == pkRoot;', '    return (node == pkRoot) & (sig.remainingBitsCount() == 0);'],
  ['D1f an external message with no reference is not accepted', '    assert (contract.getOriginalBalance() >= 3 * floorFee()) throw ERR_FLOOR;\n', '    assert (contract.getOriginalBalance() >= 3 * floorFee()) throw ERR_FLOOR;\n    assert (inMsgBody.remainingRefsCount() >= 1) throw ERR_TICKET;\n'],
  ['D1f an external message with one reference is not accepted', '    assert (contract.getOriginalBalance() >= 3 * floorFee()) throw ERR_FLOOR;\n', '    assert (contract.getOriginalBalance() >= 3 * floorFee()) throw ERR_FLOOR;\n    assert (inMsgBody.remainingRefsCount() != 1) throw ERR_TICKET;\n'],
  ['D1f an external message with fewer than two references is not accepted', '    assert (contract.getOriginalBalance() >= 3 * floorFee()) throw ERR_FLOOR;\n', '    assert (contract.getOriginalBalance() >= 3 * floorFee()) throw ERR_FLOOR;\n    assert (inMsgBody.remainingRefsCount() >= 2) throw ERR_TICKET;\n'],
  ['the declared need is not checked', NEED, ''],
  ['the declared need is checked without room for gas', NEED, NEED.replace(' + floorFee()', '')],
  ['the declared need is checked on the external entry only', NEED, 'assert (!byExternal | (contract.getOriginalBalance() >= need + floorFee())) throw ERR_NEED;'],
  ['the declared need uses the basechain gas price', NEED, NEED.replace('floorFee()', 'calculateGasFee(0, GAS_VERIFY)')],
  ['a need below the hand-over value allowed', '        assert (need >= value) throw ERR_NEED;\n', ''],
  ['the hand-over is sent without +2', 'sendRawMessage(m.endCell(), 3);', 'sendRawMessage(m.endCell(), 1);'],
  ['the hand-over goes out bounceable', 'val m = beginCell().storeUint(0x10, 6).storeAddress(contract.getAddress())', 'val m = beginCell().storeUint(0x18, 6).storeAddress(contract.getAddress())'],
  ['anyone can ask the wallet to run actions', SENDER, ''],
  ['actions are installed without being checked', '        runActions(body.loadRef());', '        setTvmRegisterC5(body.loadRef());'],
  ['a message to the wallet itself is allowed', '            assert (!((wc == myWorkchain) & (hash == myHash))) throw ERR_TO_SELF;\n', ''],
  ['a message to the wallet is refused only when the workchain differs', '(wc == myWorkchain) & (hash == myHash)', '(wc != myWorkchain) & (hash == myHash)'],
  ['the workchain of a destination is read unsigned', 'val wc = ms.loadInt(8);', 'val wc = ms.loadUint(8);'],
  ['a bounceable message to the wallet itself is allowed', BLOCK, "            val fl = ms.loadUint(3);\n            assert (ms.loadUint(2) == 0) throw ERR_ACTIONS; // src: addr_none\n            assert (ms.loadUint(3) == 4) throw ERR_ACTIONS; // dest: addr_std, no anycast\n            val wc = ms.loadInt(8);\n            val hash = ms.loadUint(256);\n            assert (((fl & 2) != 0) | !((wc == myWorkchain) & (hash == myHash))) throw ERR_TO_SELF;\n"],
  ['a message to the wallet itself without the ihr_disabled bit is allowed', BLOCK, "            val fl = ms.loadUint(3);\n            assert (ms.loadUint(2) == 0) throw ERR_ACTIONS; // src: addr_none\n            assert (ms.loadUint(3) == 4) throw ERR_ACTIONS; // dest: addr_std, no anycast\n            val wc = ms.loadInt(8);\n            val hash = ms.loadUint(256);\n            assert (((fl & 4) == 0) | !((wc == myWorkchain) & (hash == myHash))) throw ERR_TO_SELF;\n"],
  ['a written-in source is allowed', '            assert (ms.loadUint(2) == 0) throw ERR_ACTIONS; // src: addr_none\n', '            if (ms.loadUint(2) != 0) { ms.skipBits(265); }\n'],
  ['the form of the destination is not checked', '            assert (ms.loadUint(3) == 4) throw ERR_ACTIONS; // dest: addr_std, no anycast\n', '            ms.loadUint(3);\n'],
  ['the hand-over carries the declared need instead of the gas value', '.storeCoins(value)\n', '.storeCoins(need)\n'],
  ['the hand-over value is priced for the basechain only', 'return calculateGasFee(contract.getAddress().getWorkchain(), HANDOVER_GAS);', 'return calculateGasFee(0, HANDOVER_GAS);'],
  ['the sender of a hand-over is compared by hash only', 'if (in.senderAddress != contract.getAddress()) { return; }', 'if (in.senderAddress.getWorkchainAndHash().1 != contract.getAddress().getWorkchainAndHash().1) { return; }'],
  ['only mode 160 is refused', 'assert ((cs.loadUint(8) & 32) == 0) throw ERR_DESTROY_MODE;', 'assert (cs.loadUint(8) != 160) throw ERR_DESTROY_MODE;'],
  ['an action may have more than two references', SHAPE, SHAPE.replace('cs.remainingRefsCount() == 2', 'cs.remainingRefsCount() >= 2')],
  ['the limit is 254 actions', 'assert (count <= 255) throw ERR_ACTIONS;', 'assert (count <= 254) throw ERR_ACTIONS;'],
  ['the kind of an action is not checked', '        assert (cs.loadUint(32) == ACTION_SEND_MSG) throw ERR_ACTIONS;', '        cs.loadUint(32);'],
  ['the shape of an action is not checked', SHAPE, ''],
  ['the destroy mode is allowed', '        assert ((cs.loadUint(8) & 32) == 0) throw ERR_DESTROY_MODE;', '        cs.loadUint(8);'],
  ['more than 255 actions allowed', '        assert (count <= 255) throw ERR_ACTIONS;\n', ''],
  ['only the first action is checked', '        cs = prev.beginParseAllowExotic();\n    }', '        cs = beginCell().endCell().beginParse();\n    }'],
  // --- R15 ---
  ['R15 A04: the hand-over of a carried order is sent with +64', 'sendRawMessage(m.endCell(), 3);', 'sendRawMessage(m.endCell(), byExternal ? 3 : 67);'],
  ['R15 A07: a carried-order message with fewer than two references is a deposit', '    if (op != OP_CARRIED) { return; }                           // anything else is a deposit too\n', '    if (op != OP_CARRIED) { return; }                           // anything else is a deposit too\n    if (body.remainingRefsCount() < 2) { return; }\n'],
  ['R15 A14: withdrawing when nothing is proposed fails', '        assert (newKey != rest.key) throw ERR_KEY_SAME;\n', '        assert (newKey != rest.key) throw ERR_KEY_SAME;\n        assert ((newKey != 0) | (rest.pendingKey != 0)) throw ERR_NO_PENDING;\n'],
  ['R15 A27: the same key is judged on its first half', 'assert (newKey != rest.key) throw ERR_KEY_SAME;', 'assert ((newKey >> 128) != (rest.key >> 128)) throw ERR_KEY_SAME;'],
  ['R15 A41: a carried order under 0.05 is refused for its need', '    if (op != OP_CARRIED) { return; }                           // anything else is a deposit too\n', '    if (op != OP_CARRIED) { return; }                           // anything else is a deposit too\n    assert (in.valueCoins >= 50000000) throw ERR_NEED;\n'],
  ['R15 A40: a new ticket chain by external message only', '    } else if (kind == 5) {', '    } else if ((kind == 5) & byExternal) {'],
  // --- R14 ---
  ['R14 W12: half the room for gas beside the declared need', NEED, NEED.replace(' + floorFee()', ' + floorFee() / 2')],
  ['R14 W05: a message beginning with bits 10 makes the list refused', '        if (ms.loadUint(1) == 0) {', '        val b0 = ms.loadUint(1);\n        assert ((b0 == 0) | (ms.preloadUint(1) == 1)) throw ERR_ACTIONS;\n        if (b0 == 0) {'],
  // --- A13 ---
  ['A13 V4: the signature reader steps over a second short cell as well', '128 LDUQ <{ PLDREF CTOS 128 LDU }> PUSHCONT IFNOT SWAP', '128 LDUQ <{ PLDREF CTOS 128 LDUQ <{ PLDREF CTOS 128 LDU }> PUSHCONT IFNOT }> PUSHCONT IFNOT SWAP'],
  ['A13 W1: list cells are read with the ordinary loader', 'var cs = actions.beginParseAllowExotic();', 'var cs = actions.beginParse();'],
  ['A13 W2: an action may hold more than 40 bits', '(cs.remainingBitsCount() == 40) & (cs.remainingRefsCount() == 2)', '(cs.remainingBitsCount() >= 40) & (cs.remainingRefsCount() == 2)'],
  ['A13 W3: a message to the wallet\'s address hash is refused in any workchain', 'assert (!((wc == myWorkchain) & (hash == myHash))) throw ERR_TO_SELF;', 'assert (hash != myHash) throw ERR_TO_SELF;'],
  ['A13 W4: the +32 mode is refused for internal messages only', "        assert ((cs.loadUint(8) & 32) == 0) throw ERR_DESTROY_MODE;\n        var ms = cs.loadRef().beginParse();\n        if (ms.loadUint(1) == 0) {", "        val md = cs.loadUint(8);\n        var ms = cs.loadRef().beginParse();\n        if (ms.loadUint(1) == 0) {\n            assert ((md & 32) == 0) throw ERR_DESTROY_MODE;"],
  ['A13 W8: the message cell of an action is read without refusing special cells', 'var ms = cs.loadRef().beginParse();', 'var ms = cs.loadRef().beginParseAllowExotic();'],
  ['A13 H3: a carried-order message from the wallet itself is run as a hand-over', 'if (op != OP_CARRIED) { return; }', 'if (op != OP_CARRIED) { return; }\n    if (in.senderAddress == contract.getAddress()) { runActions(body.loadRef()); return; }'],
  ['A13 L7: the current key may be proposed while another proposal is pending', 'assert (newKey != rest.key) throw ERR_KEY_SAME;', 'assert ((newKey != rest.key) | (rest.pendingKey != 0)) throw ERR_KEY_SAME;'],
  ['A13 L8: a confirmation with 320 more bits installs them as a ticket chain', "        rest.pendingKey = 0;\n        rest.pendingUntil = 0;\n    } else if (kind == 5) {", "        rest.pendingKey = 0;\n        rest.pendingUntil = 0;\n        if (os.remainingBitsCount() >= 320) { st.ticketHead = os.loadUint(256); st.ticketTag = os.loadUint(64); st.ticketsUsed = 0; }\n    } else if (kind == 5) {"],
  ['DESIGN: the actions run in the first transaction (no hand-over)', 'sendRawMessage(m.endCell(), 3);', 'runActions(os.loadRef());', { design: true }],
  ['DESIGN: a carried order runs its actions directly', 'sendRawMessage(m.endCell(), 3);', 'if (byExternal) { sendRawMessage(m.endCell(), 3); } else { runActions(os.loadRef()); }', { design: true }],
  // --- R16: its new mutants that are neither equivalent nor break honest deployment ---
  ['R16 N3: the sequence number wraps at 65,536', '    rest.seqno += 1;', '    rest.seqno = (rest.seqno + 1) & 0xffff;'],
  ['R17 S01: the sequence number of an order is compared modulo 65,536', '    assert (os.loadUint(32) == rest.seqno) throw ERR_SEQNO;', '    assert ((os.loadUint(32) & 0xffff) == (rest.seqno & 0xffff)) throw ERR_SEQNO;'],
  ['R17 S03: the sequence number wraps at 131,072', '    rest.seqno += 1;', '    rest.seqno = (rest.seqno + 1) & 0x1ffff;'],
  ['R17 S04: the sequence number wraps at 65,538', '    rest.seqno += 1;', '    rest.seqno = (rest.seqno + 1) % 65538;'],
  ['R17 S05: the sequence number of an order is compared modulo 131,072', '    assert (os.loadUint(32) == rest.seqno) throw ERR_SEQNO;', '    assert ((os.loadUint(32) & 0x1ffff) == (rest.seqno & 0x1ffff)) throw ERR_SEQNO;'],
  ['R16 N2: the key that is already proposed cannot be proposed again', '        assert (newKey != rest.key) throw ERR_KEY_SAME;', '        assert ((newKey != rest.key) & ((newKey != rest.pendingKey) | (newKey == 0))) throw ERR_KEY_SAME;'],
  ['R16 N4: tickets_used answers one more than the count', 'get fun tickets_used(): int { return Storage.load().ticketsUsed; }', 'get fun tickets_used(): int { return Storage.load().ticketsUsed + 1; }'],
  // --- A18: mutants in the action walk (W04 and W23 come in from ../mut.js)
  ['A18 W06: a destination written as addr_var is let through (the node repacks it as a standard address)', '            assert (ms.loadUint(3) == 4) throw ERR_ACTIONS; // dest: addr_std, no anycast\n', '            val df = ms.loadUint(3);\n            assert ((df == 4) | (df == 6)) throw ERR_ACTIONS;\n'],
  ['A18 W07: a message to the wallet itself is refused among the 100 actions walked first only', 'assert (!((wc == myWorkchain) & (hash == myHash))) throw ERR_TO_SELF;', 'assert (!((wc == myWorkchain) & (hash == myHash)) | (count >= 100)) throw ERR_TO_SELF;'],
  ['R16 W11: the verifier accepts a computed root numerically above the key\'s', '    return node == pkRoot;', '    return node >= pkRoot;'],
  ['D1b r2-36: the verifier compares the computed root with the key without its top bit', '    return node == pkRoot;', '    return ((node ^ pkRoot) & ((1 << 127) - 1)) == 0;'],
  // --- A18, claims area ---
  ['A18 C12: an (empty) external address written in as the source passes the walk', "            assert (ms.loadUint(2) == 0) throw ERR_ACTIONS; // src: addr_none\n", "            val stag = ms.loadUint(2);\n            assert ((stag == 0) | (stag == 1)) throw ERR_ACTIONS;\n            if (stag == 1) { ms.skipBits(9); }\n"],
  ['A18 C12b: a source written in the variable-length form (addr_var) passes the walk', "            assert (ms.loadUint(2) == 0) throw ERR_ACTIONS; // src: addr_none\n", "            val stag = ms.loadUint(2);\n            assert ((stag == 0) | (stag == 3)) throw ERR_ACTIONS;\n            if (stag == 3) { ms.skipBits(1 + 9 + 32 + 256); }\n"],
];
const DEPLOY = V1.DEPLOY;
// The driver and the list of outcomes are in ../mut.js (judge, drive): a mutant that does not compile, a suite that stops and
// a probe that does not compile are each their own outcome, and only CAUGHT and PROBE OK let the run end with status 0.
(async () => { const src = fs.readFileSync(__dirname + '/../../contracts/wallet.tolk', 'utf8'); const M = [...V1.M.filter((m) => src.split(m[1]).length === 2 && (!/need|mode|body|bounce flag|destination|workchain 1|special cell/.test(m[0]) || m[0] === 'a deposit with no body throws' /* it applies here: A19, claims F10 */)), ...M2]; const dropped = V1.M.filter((m) => !M.includes(m)).map((m) => m[0]);
  if (process.argv[2] === '--check') { let bad = 0; for (const [name, find, repl] of M) { if (src.split(find).length !== 2) { bad++; console.log(`pattern found ${src.split(find).length - 1} times: ${name}`); continue; } try { await compile(src.replace(find, repl)); } catch (e) { bad++; console.log(`does not compile: ${name}: ${String(e.message).slice(0, 200)}`); } } console.log(`${M.length} mutants (${M2.length} new for this wallet), ${bad} problems; mutants of the restricted wallet that do not apply here: ${dropped.length}`); process.exit(bad ? 1 : 0); }
  await V1.drive(src, M, { compile, run }); })();
