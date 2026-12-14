// ton-slhdsa-wallet, restricted design: one contract, one address, one signature scheme, no elliptic curve.
//   Signature: SLH-DSA-SHA2-128s (FIPS 205), pure mode, empty context. Stateless: the signer keeps no state whose loss or rollback harms security.
//   Entry 1, external message: [ticket | ^order | ^signature]. Verifying costs about eighty-three times the gas a contract
//     has before it accepts a message, so the message first shows a ticket: the next preimage of a hash chain, one
//     hash to check. The ticket is spent and committed, the message accepted, and only then the signature verified.
//     A ticket carries no authority: one seen in transit can make the wallet pay for one failed verification.
//   Entry 2, internal message from anyone: [op 0x70717734 | ^order | ^signature]. No ticket.
// Research prototype.
tolk 1.5

import "@stdlib/gas-payments"
import "@stdlib/exotic-cells"

const MAX_VALIDITY = 600        // an order is good for ten minutes at most
const PENDING_LIFE = 604800     // a proposed key can be confirmed for seven days
const GAS_VERIFY = 1000000      // an external message is refused unless the balance covers three times this much gas
const OP_CARRIED = 0x70717734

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

// WOTS+ chain: apply F (15 - d) times to x, the hash address counting up from d
@pure
fun chain(pre: slice, hb: builder, x: int, d: int): int
    asm "15 PUSHINT OVER SUB <{ s3 s2 PUSH2 s2 PUSH NEWC 32 STU s4 PUSH SWAP 128 STU 3 PUSHINT HASHEXT_SHA256 128 RSHIFT# s2 POP INC }> PUSHCONT REPEAT DROP NIP NIP"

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

@inline
fun floorFee(): int {
    return calculateGasFee(contract.getAddress().getWorkchain(), GAS_VERIFY);
}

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
        // the balance must cover what the signer said the order needs, on top of this transaction's own gas
        assert (contract.getOriginalBalance() >= os.loadCoins() + floorFee()) throw ERR_NEED;
        repeat (os.remainingRefsCount()) {
            // A failing action undoes the whole transaction, the spent ticket included. So the order never supplies a
            // message: it names a destination, an amount and a body, and the message is built here, in its one standard form.
            var a = os.loadRef().beginParse();
            val mode = a.loadUint(8);
            // mode 3: the amount, fees on top. mode 130: everything that is left, and so only as the last entry.
            assert ((mode == 3) | ((mode == 130) & (os.remainingRefsCount() == 0))) throw ERR_SEND;
            val bounce = a.loadUint(1);
            assert (a.loadUint(3) == 4) throw ERR_SEND;               // addr_std, no anycast
            val wc = a.loadInt(8);
            assert ((wc == 0) | (wc == -1)) throw ERR_SEND;
            val dest = a.loadUint(256);
            val amount = a.loadCoins();
            var m = beginCell().storeUint(bounce != 0 ? 0x18 : 0x10, 6).storeUint(4, 3).storeInt(wc, 8).storeUint(dest, 256)
                .storeCoins(amount).storeUint(0, 1 + 4 + 4 + 64 + 32 + 1);
            if (a.remainingRefsCount() != 0) {
                val body = a.loadRef();
                val (_, special) = body.beginParseSpecial();     // a library or proof cell as the body is dropped by the node without an error
                assert (!special) throw ERR_SEND;
                m = m.storeUint(1, 1).storeRef(body);
            } else {
                m = m.storeUint(0, 1);
            }
            sendRawMessage(m.endCell(), mode);
        }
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
    if (body.loadUint(32) != OP_CARRIED) { return; }            // anything else is a deposit too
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
