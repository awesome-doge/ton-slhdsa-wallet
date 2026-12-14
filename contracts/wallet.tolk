// ton-slhdsa-wallet: one contract, one address, one signature scheme, no elliptic curve; what an order can do is what a
// Wallet V5 order can do (any messages, any send mode but "destroy", StateInit, up to 255 per order).
//   Signature: SLH-DSA-SHA2-128s (FIPS 205), pure mode, empty context. Stateless: the signer keeps no state whose loss or rollback harms security.
//   An order is carried out in TWO transactions.
//   1. The signed order arrives, by external message [ticket | ^order | ^signature] or carried by anyone in an internal
//      message [op 0x70717734 | ^order | ^signature]. Verifying costs about eighty-three times the gas a contract has before it
//      accepts a message, so an external message first shows a ticket (the next preimage of a hash chain, one hash to
//      check); the ticket is spent and committed, the message accepted, and only then the signature verified. The order's
//      sequence number is consumed, and the wallet sends ONE message to its own address carrying the order's actions.
//   2. That message arrives (sender = this wallet). The action list is checked and installed. The check refuses any
//      message addressed to the wallet itself, so the only messages the wallet ever sends itself are the hand-overs of
//      verified orders: an order cannot smuggle a second list inside its own actions. The second transaction writes no state.
//   Why two: a failing action phase undoes the whole transaction, a committed ticket included, and the same external
//   message could then be included again and again, each time charging a full verification. Whatever the actions contain,
//   they can only fail the second transaction; the first, with its spent ticket and consumed order, stands.
// Research prototype.
tolk 1.5

import "@stdlib/gas-payments"
import "@stdlib/exotic-cells"

const MAX_VALIDITY = 600        // an order is good for ten minutes at most
const PENDING_LIFE = 604800     // a proposed key can be confirmed for seven days
const GAS_VERIFY = 1000000      // an external message is refused unless the balance covers three times this much gas
const OP_CARRIED = 0x70717734
const OP_RUN = 0x70717735        // the wallet's message to itself: run these actions
const HANDOVER_GAS = 500000        // what the second transaction may need: 255 actions take about 383,000
const ACTION_SEND_MSG = 0x0ec3c86d

const ERR_KEY_SAME = 118
const ERR_SEND = 119    // thrown by the restricted wallet only
const ERR_TICKET = 120
const ERR_SEQNO = 121
const ERR_VALIDITY = 122
const ERR_SIGNATURE = 123
const ERR_KIND = 124
const ERR_FLOOR = 125
const ERR_NEED = 126
const ERR_NO_PENDING = 127
const ERR_CODE_BY_EXTERNAL = 129
const ERR_ACTIONS = 130            // the action list is not a list of at most 255 send-message actions
const ERR_DESTROY_MODE = 131       // a send mode with +32 (delete the account when it is empty)
const ERR_TO_SELF = 132            // an action sends a message to the wallet itself

// ---- storage -------------------------------------------------------------------------------------------------------
// root: head(256) used(32) tag(64) ^rest. The path before acceptance reads and rewrites the root only.

struct Rest {
    key: uint256
    seqno: uint32
    pendingKey: uint256
    pendingUntil: uint32
}

struct Storage {
    ticketHead: uint256
    ticketsUsed: uint32
    ticketTag: uint64
    rest: Cell<Rest>
}

fun Storage.load(): Storage {
    return Storage.fromCell(contract.getData());
}

fun Storage.save(self) {
    contract.setData(self.toCell());
}

// ---- SHA-256 over several pieces, and the two hash shapes of FIPS 205 for SHA2 category 1 ---------------------------

@pure
fun globalId(): int
    asm "GLOBALID"

@pure
fun sha1(b: builder): int    // SHA-256 of one builder (not SHA-1)
    asm "1 PUSHINT HASHEXT_SHA256"

@pure
fun sha4(p: slice, a: builder, b: builder, c: builder): int
    asm "4 PUSHINT HASHEXT_SHA256"

@pure
fun sha7(p: slice, a: builder, b0: builder, b1: builder, b2: builder, b3: builder, b4: builder): int
    asm "7 PUSHINT HASHEXT_SHA256"

// the next 16-byte element of the signature; the signature continues through the first reference of each cell.
// Not marked pure: it consumes the slice and throws when the signature is too short.
fun slice.nextElement(mutate self): int
    asm "128 LDUQ <{ PLDREF CTOS 128 LDU }> PUSHCONT IFNOT SWAP"

// WOTS+ chain: apply F (15 - d) times to x, the hash address counting up from d.
// Stack in the loop: pre hb x i. Each turn copies pre and hb, then x and i, builds [i:32 | x:128], hashes the three
// pieces pre | hb | [i x], keeps the upper 128 bits as the new x, and counts i up. Ten instructions a turn; this loop
// runs about 1,870 times in a verification and is where most of the gas goes.
@pure
fun chain(pre: slice, hb: builder, x: int, d: int): int
    asm "15 PUSHINT OVER SUB <{ s3 s2 PUSH2 s3 s2 PUSH2 NEWC 32 STU 128 STU 3 PUSHINT HASHEXT_SHA256 128 RSHIFT# s2 POP INC }> PUSHCONT REPEAT DROP NIP NIP"

// F and H: Trunc16(SHA-256(PK.seed || 48 zero bytes || ADRSc || M))
@pure
fun hashF(pre: slice, head: int, w3: int, x: int): int
    asm(pre x w3 head) "NEWC 144 STU 32 STU 128 STU 2 PUSHINT HASHEXT_SHA256 128 RSHIFT#"

@pure
fun hashH(pre: slice, head: int, w3: int, l: int, r: int): int
    asm(pre r l w3 head) "NEWC 144 STU 32 STU 128 STU 128 STU 2 PUSHINT HASHEXT_SHA256 128 RSHIFT#"

// ---- SLH-DSA-SHA2-128s verification ---------------------------------------------------------------------------------

// seven consecutive WOTS+ chains, their end points packed into one builder
@inline
fun wotsGroup(sig: slice, pre: slice, hk: int, dd: int, sh: int): (slice, builder) {
    var b = beginCell();
    repeat (7) {
        val x = sig.nextElement();
        b = b.storeUint(chain(pre, beginCell().storeUint(hk, 144), x, (dd >> sh) & 15), 128);
        sh -= 4;
        hk += 1;
    }
    return (sig, b);
}

@inline_ref
fun wotsPk(sig: slice, pre: slice, m: int, layer: int, tree: int, kp: int): (slice, int) {
    val base = ((layer << 64) | tree) << 8;
    val hk = ((base << 32) | kp) << 32;
    // the checksum: 15 * 32 minus the sum of the 32 message nibbles
    var s = (m & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f) + ((m >> 4) & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f);
    s = (s & 0x00ff00ff00ff00ff00ff00ff00ff00ff) + ((s >> 8) & 0x00ff00ff00ff00ff00ff00ff00ff00ff);
    s = ((s * 0x00010001000100010001000100010001) >> 112) & 0xffff;
    val dd = (m << 12) | (480 - s);
    var b0: builder; var b1: builder; var b2: builder; var b3: builder; var b4: builder;
    (sig, b0) = wotsGroup(sig, pre, hk, dd, 136);
    (sig, b1) = wotsGroup(sig, pre, hk + 7, dd, 108);
    (sig, b2) = wotsGroup(sig, pre, hk + 14, dd, 80);
    (sig, b3) = wotsGroup(sig, pre, hk + 21, dd, 52);
    (sig, b4) = wotsGroup(sig, pre, hk + 28, dd, 24);
    val a = beginCell().storeUint(((base | 1) << 32) | kp, 112).storeUint(0, 64);
    return (sig, sha7(pre, a, b0, b1, b2, b3, b4) >> 128);
}

@inline_ref
fun xmssNode(sig: slice, pre: slice, m: int, layer: int, tree: int, leaf: int): (slice, int) {
    var node: int;
    (sig, node) = wotsPk(sig, pre, m, layer, tree, leaf);
    var head = (((((layer << 64) | tree) << 8) | 2) << 64) | 1;
    var idx = leaf;
    repeat (9) {
        val a = sig.nextElement();
        if ((idx & 1) != 0) { node = hashH(pre, head, idx >> 1, a, node); } else { node = hashH(pre, head, idx >> 1, node, a); }
        idx >>= 1;
        head += 1;
    }
    return (sig, node);
}

@inline_ref
fun forsPk(sig: slice, pre: slice, md: int, tree: int, kp: int): (slice, int) {
    val base = ((((tree << 8) | 3) << 32) | kp) << 32;
    var b1 = beginCell();
    var b2 = beginCell();
    var i = 0;
    var sh = 156;
    repeat (14) {
        var ind = (md >> sh) & 4095;
        var tidx = (i << 12) + ind;
        var node = hashF(pre, base, tidx, sig.nextElement());
        var head = base | 1;
        repeat (12) {
            val a = sig.nextElement();
            tidx >>= 1;
            if ((ind & 1) != 0) { node = hashH(pre, head, tidx, a, node); } else { node = hashH(pre, head, tidx, node, a); }
            ind >>= 1;
            head += 1;
        }
        if (i < 7) { b1 = b1.storeUint(node, 128); } else { b2 = b2.storeUint(node, 128); }
        i += 1;
        sh -= 12;
    }
    val a = beginCell().storeUint((((tree << 8) | 4) << 32) | kp, 112).storeUint(0, 64);
    return (sig, sha4(pre, a, b1, b2) >> 128);
}

// FIPS 205 Algorithm 20, pure mode, empty context, 32-byte message
@inline_ref
fun slhVerify(pkSeed: int, pkRoot: int, msg: int, sig: slice): bool {
    val pre = beginCell().storeUint(pkSeed, 128).storeUint(0, 256).storeUint(0, 128).endCell().beginParse();
    val r = sig.nextElement();
    val inner = sha1(beginCell().storeUint(r, 128).storeUint(pkSeed, 128).storeUint(pkRoot, 128).storeUint(0, 16).storeUint(msg, 256));
    val dg = sha1(beginCell().storeUint(r, 128).storeUint(pkSeed, 128).storeUint(inner, 256).storeUint(0, 32)) >> 16;
    val md = dg >> 72;
    var tree = (dg >> 16) & ((1 << 54) - 1);
    var leaf = dg & 511;
    var node: int;
    (sig, node) = forsPk(sig, pre, md, tree, leaf);
    var layer = 0;
    repeat (7) {
        (sig, node) = xmssNode(sig, pre, node, layer, tree, leaf);
        leaf = tree & 511;
        tree >>= 9;
        layer += 1;
    }
    return node == pkRoot;
}

// ---- orders ---------------------------------------------------------------------------------------------------------

// what is signed: the hash of (network, this address, the order); the order's first byte is its kind
@inline
fun signedMessage(order: cell): int {
    return beginCell().storeInt(globalId(), 32).storeAddress(contract.getAddress()).storeRef(order).endCell().hash();
}

// the value of the hand-over: it travels to this same address and pays for the second transaction's gas at this chain's price
@inline
fun handoverValue(): int {
    return calculateGasFee(contract.getAddress().getWorkchain(), HANDOVER_GAS);
}

@inline
fun floorFee(): int {
    return calculateGasFee(contract.getAddress().getWorkchain(), GAS_VERIFY);
}

// ---- the second transaction: check the action list and install it -------------------------------------------------------

fun setTvmRegisterC5(actionList: cell): void
    asm "c5 POP"

fun cell.beginParseAllowExotic(self): slice
    asm "XCTOS" "DROP"

// Only send-message actions (no code change, no reserve, no library), at most 255, and never the mode that deletes the
// account: a deleted account can be redeployed from its original data, and its tickets and first orders live again.
// Every internal message must have no source written in (the node fills it in) and a standard destination that is not
// this wallet: a message from the wallet to itself is, by this rule, always the hand-over of a verified order.
@inline_ref
fun runActions(actions: cell) {
    val (myWorkchain, myHash) = contract.getAddress().getWorkchainAndHash();
    var count = 0;
    var cs = actions.beginParseAllowExotic();
    while (!cs.isEmpty()) {
        assert ((cs.remainingBitsCount() == 40) & (cs.remainingRefsCount() == 2)) throw ERR_ACTIONS;
        val prev = cs.loadRef();
        assert (cs.loadUint(32) == ACTION_SEND_MSG) throw ERR_ACTIONS;
        assert ((cs.loadUint(8) & 32) == 0) throw ERR_DESTROY_MODE;
        var ms = cs.loadRef().beginParse();
        if (ms.loadUint(1) == 0) {                          // an internal message; anything else goes outside the chain
            ms.skipBits(3);                                 // ihr_disabled, bounce, bounced
            assert (ms.loadUint(2) == 0) throw ERR_ACTIONS; // src: addr_none
            assert (ms.loadUint(3) == 4) throw ERR_ACTIONS; // dest: addr_std, no anycast
            val wc = ms.loadInt(8);
            val hash = ms.loadUint(256);
            assert (!((wc == myWorkchain) & (hash == myHash))) throw ERR_TO_SELF;
        }
        count += 1;
        assert (count <= 255) throw ERR_ACTIONS;
        cs = prev.beginParseAllowExotic();
    }
    setTvmRegisterC5(actions);
}

// ---- the first transaction ---------------------------------------------------------------------------------------------

// An order is used up only by a transaction that runs to the end: there is one save, the last statement.
@inline_ref
fun runOrder(order: cell, sigCell: cell, byExternal: bool) {
    var st = Storage.load();
    var rest = st.rest.load();
    var os = order.beginParse();
    val kind = os.loadUint(8);
    assert (os.loadUint(32) == rest.seqno) throw ERR_SEQNO;
    val validUntil = os.loadUint(32);
    assert ((validUntil >= blockchain.now()) & (validUntil <= blockchain.now() + MAX_VALIDITY)) throw ERR_VALIDITY;
    var signer: int = rest.key;
    if (kind == 2) {
        assert ((rest.pendingKey != 0) & (blockchain.now() <= rest.pendingUntil)) throw ERR_NO_PENDING;
        signer = rest.pendingKey;
    }
    assert (slhVerify(signer >> 128, signer & ((1 << 128) - 1), signedMessage(order), sigCell.beginParse())) throw ERR_SIGNATURE;

    if (kind == 0) {
        // The order declares what the balance must hold for the hand-over (its value and forwarding fee); with less, the
        // order fails here and stays valid. On top of that, this transaction's own gas.
        val need = os.loadCoins();
        val value = handoverValue();
        assert (need >= value) throw ERR_NEED;
        assert (contract.getOriginalBalance() >= need + floorFee()) throw ERR_NEED;
        // One message, to this very address, in the one standard form; the actions travel as an ordinary reference.
        val m = beginCell().storeUint(0x10, 6).storeAddress(contract.getAddress()).storeCoins(value)
            .storeUint(0, 1 + 4 + 4 + 64 + 32 + 1).storeUint(1, 1)
            .storeRef(beginCell().storeUint(OP_RUN, 32).storeRef(os.loadRef()).endCell());
        sendRawMessage(m.endCell(), 3);
    } else if (kind == 1) {
        val newKey = os.loadUint(256);          // zero withdraws a proposal
        assert (newKey != rest.key) throw ERR_KEY_SAME;
        rest.pendingKey = newKey;
        rest.pendingUntil = newKey != 0 ? blockchain.now() + PENDING_LIFE : 0;
    } else if (kind == 2) {
        rest.key = rest.pendingKey;
        rest.pendingKey = 0;
        rest.pendingUntil = 0;
    } else if (kind == 5) {
        st.ticketHead = os.loadUint(256);
        st.ticketTag = os.loadUint(64);
        st.ticketsUsed = 0;
    } else if (kind == 6) {
        // new code can fail in the action phase (account size limits), which would undo the spent ticket: internal entry only
        assert (!byExternal) throw ERR_CODE_BY_EXTERNAL;
        contract.setCodePostponed(os.loadRef());
    } else {
        throw ERR_KIND;
    }
    rest.seqno += 1;
    st.rest = rest.toCell();
    st.save();
}

fun onExternalMessage(inMsgBody: slice) {
    var st = lazy Storage.load();
    val ticket = inMsgBody.loadUint(256);
    assert (sha1(beginCell().storeUint(ticket, 256)) == st.ticketHead) throw ERR_TICKET;
    assert (contract.getOriginalBalance() >= 3 * floorFee()) throw ERR_FLOOR;
    st.ticketHead = ticket;
    st.ticketsUsed += 1;
    st.save();
    commitContractDataAndActions();          // the ticket stays spent whatever happens next
    acceptExternalMessage();
    runOrder(inMsgBody.loadRef(), inMsgBody.loadRef(), true);
}

// bounced messages are filtered out by the compiler (the default policy)
fun onInternalMessage(in: InMessage) {
    var body = in.body;
    if (body.remainingBitsCount() < 32) { return; }             // a plain deposit
    val op = body.loadUint(32);
    if (op == OP_RUN) {
        if (in.senderAddress != contract.getAddress()) { return; }   // only this wallet can ask itself to run actions: from anyone else it is a deposit
        runActions(body.loadRef());
        return;
    }
    if (op != OP_CARRIED) { return; }                           // anything else is a deposit too
    runOrder(body.loadRef(), body.loadRef(), false);
}

// ---- get-methods ------------------------------------------------------------------------------------------------------

get fun seqno(): int { return Storage.load().rest.load().seqno; }
get fun tickets_used(): int { return Storage.load().ticketsUsed; }
get fun ticket_head(): int { return Storage.load().ticketHead; }
get fun ticket_tag(): int { return Storage.load().ticketTag; }
get fun pq_public_key(): int { return Storage.load().rest.load().key; }
get fun pending_key(): int { return Storage.load().rest.load().pendingKey; }
get fun pending_until(): int { return Storage.load().rest.load().pendingUntil; }
get fun get_public_key(): int { return 0; }     // there is no Ed25519 key
