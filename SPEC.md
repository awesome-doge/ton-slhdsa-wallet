# ton-slhdsa-wallet: specification

Status: research prototype. Run in the emulator (global version 14) and on TON testnet (global version 18; see
`docs/TESTNET.md`). Never on mainnet. The format is not frozen.

Amounts without a unit are in GRAM (the network's coin, formerly called Toncoin).

## 1. Overview

A TON wallet whose authority rests on no elliptic curve: one contract, one address, one balance, one signature scheme.
An order can do what a Wallet V5 order can do: any messages (with StateInit, any body), any send mode except "delete the
account", up to 255 messages per order. The signer holds its secrets and the wallet's address, and keeps nothing whose
loss or rollback harms security.

**Signature scheme.** SLH-DSA-SHA2-128s (FIPS 205): n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, w = 16; pure mode
with an empty context (the signed bytes are `0x00 0x00 || M`). Public key 32 bytes (`PK.seed || PK.root`), signature
7,856 bytes. `M` is always 32 bytes.

**Contract.** `contracts/wallet.tolk`, written in Tolk 1.5 and compiled with `@ton/tolk-js` 1.5.0. The innermost hash
loops are inline TVM assembly. The tests and the testnet runs name the compiled code by its hash: code hash
`QgNOoE0+fgre1sSJWf9spc9ey2+aEMD7r8Uxylu03TU=`.

**Storage.** Root cell `ticket_head(256) tickets_used(32) ticket_tag(64) ^rest`; `rest` is `key(256) seqno(32)
pending_key(256) pending_until(32)`. `pending_key = 0` means no key is proposed, and then `pending_until = 0`.

**Get-methods.** `seqno`, `tickets_used`, `ticket_head`, `ticket_tag`, `pq_public_key`, `pending_key`, `pending_until`,
`get_public_key` (returns 0). They answer what is stored: `pending_key` of a proposal that has expired is still the
proposed key, so a reader compares `pending_until` with the time.

**Tickets.** Verifying a signature costs about eighty-three times the gas a contract has before it accepts an external
message, so the wallet accepts first. To keep that from being a free way to burn its balance, an external message must
show a ticket: the next preimage of a SHA-256 chain whose head is in storage. A chain holds 4,096 tickets, `v[4096] =
SHA-256("ticket" || secret || tag)`, `v[i] = SHA-256(v[i+1])`; the contract holds `v[0]` and the tag. A ticket carries
no authority; section 8 states what its holder can do.

## 2. How an order is carried out: two transactions

**Transaction 1: the signed order arrives**, by one of two entries.

- *External message* `ticket(256) ^order ^signature`. `SHA-256(ticket) == ticket_head`, else 120. The balance must be at
  least 3 × GETGASFEE(1,000,000) at the wallet's own chain's price (0.2 on the basechain today), else 125. The wallet
  stores `ticket_head = ticket`, `tickets_used += 1`, commits, accepts the message, and only then validates the order
  (section 3). 1,737 gas are used before acceptance, of the 10,000 a contract has before it accepts. If validation
  fails, the ticket is spent, gas is paid, and nothing else changes.
- *Carried order*: an internal message `0x70717734 ^order ^signature` from any sender, not bounced. No ticket is needed;
  the carrier pays. A failure changes nothing in the wallet's data. The carrier's message bounces if it was sent
  bounceable and enough of its value is left after gas; otherwise its value stays in the wallet. A message that brings
  the StateInit to an undeployed wallet deploys it even if the order fails.

Any other internal message is a deposit. The operation number is compared in all 32 bits.

For a transfer order the wallet then sends ONE message to its own address, the *hand-over*: `int_msg_info, no bounce,
dest = this address, value = V, body = ^[0x70717735 ^actions]`, mode 3, where V is the fee of 500,000 gas at the
wallet's own chain's price (about 0.033 on the basechain, 5 on the masterchain). The contract builds it in one fixed
form. The sequence number is saved by the last statement of the transaction.

**Transaction 2: the hand-over arrives.** If its sender is not this wallet's own address, or it is bounced, it is a
deposit. Otherwise the action list is checked and put into the action register. The list is walked from its last action
back to its first, and for each action the checks are made in this order:

1. it is a send-message action (`0x0ec3c86d`, exactly 40 bits and 2 references), else 130;
2. its mode has no +32, else 131;
3. if the message is internal: no source is written in (`addr_none`) and the destination is a standard address without
   anycast, else 130; and the destination is not this wallet, else 132;
4. the list has at most 255 actions, else 130.

So of two faults the one nearer the end of the list decides the code, and the count is judged last. The mode is judged
before the message is opened: +32 on a message cell that cannot be read gives 131. A message cell that is empty, cut off
before the end of its destination, or special makes the walk fail with 9, with one exception: a library cell whose
library is published is followed and judged by what the library holds. (The node follows only a few distinct library
cells in one transaction; from the next one on, a published library cell fails the walk with 9. That limit is the node's
and is not tested here.) In every refusal nothing is sent. The second transaction writes nothing to storage.

**What the walk does not judge.** It reads the first bit of every message and, for an internal one, as far as the end of
its destination. Everything after that is the node's to judge: a message cut off after its destination, one whose amount
is not an amount, one with the StateInit or extra-currency bit set and no reference all pass the walk. The node sends a
message only if it finds it valid; otherwise it skips the action under +2 where its rules let +2 skip, or fails the
action phase, and then nothing of the list is sent and the order is spent. Seen in `test/boundary.js` on the emulator
(global version 14): result 34 for a message in a form the node does not send, 35 for a source that is another account's
address, 36 for a destination in a workchain other than 0 and -1, 37 for want of balance. +2 does not skip everything: a
log message with +64 or +128 fails the action phase with 34 under +2 as well.

**Why two transactions.** A failing action phase undoes its whole transaction, a committed ticket included, and the same
external message could then be included again and again, each time charging the wallet one failed verification (about
0.06). Here an order's actions can fail only the second transaction. The full argument is in `docs/DESIGN.md`, section
4.

**Why no message to the wallet itself.** The second transaction trusts a hand-over because the wallet sent it. If an
order's actions could send the wallet a message, an order could carry a second action list inside the first: a signer
would show one harmless message while the wallet did something else, and the limit of 255 would mean nothing. With the
rule, the only messages the wallet ever sends itself are the hand-overs of verified orders.

## 3. Orders

An order is a cell `kind(8) seqno(32) valid_until(32) ...`.

| Kind | Body | Signed by | Effect |
|---|---|---|---|
| 0 | `need(coins) ^actions` | current key | transfer: the hand-over of section 2. `need` is what the balance must hold for it |
| 1 | `new_key(256)` | current key | `pending_key = new_key`, `pending_until = now + 7 days`; zero withdraws a proposal |
| 2 | (empty) | pending key | `key = pending_key`; the proposal is cleared |
| 5 | `head(256) tag(64)` | current key | new ticket chain, `tickets_used = 0` |
| 6 | `^code` | current key | replace the code; the storage layout must be kept. Carried orders only: 129 by external message |

Kinds 3 and 4 are not assigned; like every other unknown kind they give 124.

**Signed message.** `M = cell_hash( cell(global_id(int32) || my_address || ^order) )`. The kind is the first byte of the
order, so it is signed with it; so are the network and the wallet's address.

**Validation**, in this order:

1. `order.seqno == seqno`, else 121.
2. `now <= valid_until <= now + 600`, else 122.
3. Kind 2 requires `pending_key != 0` and `now <= pending_until`, else 127, and is verified against `pending_key`; every
   other kind against `key`. A bad signature gives 123, a truncated one 9.
4. The kind's effect. An unknown kind gives 124; a proposed key equal to the current key 118; for a transfer, `need >=
   V` (the hand-over's value, section 2) and `balance >= need + GETGASFEE(1,000,000)`, else 126.
5. One save, the last statement: the effect's state and `seqno + 1`.

There is no commit after verification, so an order is used up only by a transaction whose compute phase runs to its end.
A refused order (126 included) stays valid until it expires.

**Transfer orders.** `actions` is an OutList as the node defines it: each action is `^previous 0x0ec3c86d mode(8)
^message`, and the empty cell ends the list. The balance is the one the code sees when it starts: for a carried order it
includes the value the carrier brought.

**Exit codes.**

| Code | Meaning |
|---|---|
| 9 | a cell could not be read: a truncated signature, a missing reference, an unreadable message cell in the action list |
| 118 | the proposed key equals the current key |
| 120 | wrong ticket |
| 121 | wrong sequence number |
| 122 | expired, or valid for more than 600 s |
| 123 | bad signature |
| 124 | unknown kind |
| 125 | balance below the floor (external message) |
| 126 | `need` below V, or balance below `need` plus the gas fee |
| 127 | no proposed key, or the proposal has expired |
| 129 | new code by external message |
| 130 | not a list of at most 255 well-formed send-message actions |
| 131 | a mode with +32 |
| 132 | a message to the wallet itself |

**Details of the format.**

- Kind 2 has no waiting time: it is accepted from the transaction after the proposal until the proposal expires.
- Kind 6 sets the new code at the end of its own transaction: that transaction runs wholly on the old code, and the next
  message to the wallet is handled by the new code. The wallet does not look at the code it is given.
- Data after what a kind reads (after `^actions` in a transfer; after the key, the head and tag, or the code cell in
  kinds 1, 5 and 6; anything in kind 2) is not judged by the contract. The order's hash covers it, so it cannot be
  changed after signing.
- An external message is read as a ticket and two references. One that carries the right ticket and fewer than two
  references is accepted all the same: the ticket is spent and the message then fails (9); nothing is sent and the
  sequence number stays. Bits after the ticket and further references are not read. A carried order is read as its
  operation number and two references in the same way. The library builds none of these forms.
- A transfer order with no action-list reference, validly signed, fails with 9 and is not used up; it can never run.
- The signature is 491 elements of 16 bytes, read through the first reference of each cell. The layout is not canonical:
  a cell may hold any whole number of elements (the library puts seven), and what follows the 491st element is ignored.
  An element split across two cells and an empty cell between two elements are refused (9). A signature packed otherwise
  than the library packs it verifies the same bytes and costs more gas (two elements to a cell: a few per cent more). An
  external message is not signed, so whoever relays one can repack its signature; nothing but that gas is gained by it.
- The sequence number does not wrap. At 4,294,967,295 an order is verified and then fails (exit 5); the wallet carries
  out no order after it.

**Known limit of kind 5.** The contract does not judge the head a new-chain order names. An order naming the present
head, or the head of a chain used before, is accepted like any other: the head is set to it and the count of tickets
goes back to 0. By external message that moves the head *back*, so tickets already shown are accepted once more, and
each lets its holder make the wallet pay for one failed verification (about 0.06). No order takes effect twice by it and
no funds move. It takes an order signed by the owner. The signer library builds new chains under a fresh random tag
only, signs no kind-5 order whose head lies on its present chain, and signs none whose head is not the one its own
ticket secret gives under the tag the order names. What it cannot recognise is an *earlier* chain of its own secret: an
order built by hand that names the head and tag of one is signed.

## 4. Differences from Wallet V5

- **Stricter action list.** Compared with the compiled Wallet V5 (the comparison is not part of this repository), this
  wallet refuses, and Wallet V5 accepts, a mode with +32, a message to the wallet itself, a written-in source, a
  non-standard destination, and a message cell that is truncated, empty or special. Wallet V5 hands those to the node,
  which skips them under +2 and sends the rest; this wallet refuses the whole list (a published library cell excepted,
  section 2).
- **A spent order is not retried.** An order can be used up while its actions do nothing: an action the balance cannot
  cover is skipped (with +2) or fails the second transaction (without); a list the wallet refuses sends nothing. When
  Wallet V5's action phase fails it keeps its sequence number and the order can be retried; here the order is spent.
- **Between an order's two transactions other things can happen.** The first transaction of the next order can be
  processed before the second transaction of this one; the two action lists still run in the order of their orders.
  Pending actions also run after a key change or a ticket-chain change that lands in between; after a code change they
  are handled by the new code, whatever that does with them.
- **Mode +64** carries what is left of the hand-over's value (measured: up to 0.033 on the basechain, between 1.2 and 5
  on the masterchain; less with more actions), not the value of the message that brought the order.
- **No mode +32.** A deleted account can be redeployed from its original data by anyone, and then all its published
  tickets are good again, and so is any of its first orders that has not yet expired.
- **No extensions** (plug-in contracts that act without a signature) and no "signature allowed" switch.
- **No Ed25519 key:** encrypted comments and `ton_proof` are unavailable.
- **An order cannot send funds to the wallet's own address.**

## 5. The signer library

`src/account.js` builds, reads and signs orders; it extends `restricted/account.js`, which holds the parts the two
wallets share (keys, ticket chains, signing). `src/slh.js` is SLH-DSA.

- **State.** The signer reads `seqno` and `ticket_tag` from the contract and keeps the address, which cannot be
  recomputed after a key or chain change. The ticket to show is found by looking the contract's `ticket_head` up in the
  signer's own chain; if it is not there the signer refuses to build an external message. The last two tickets of a
  chain are kept for installing the next chain.
- **Tags.** A chain's tag is 8 random bytes drawn when the chain is created. The one exception is the first chain of a
  wallet made from a mnemonic (section 6), whose tag is derived so that the address can be computed again.
- **Expiry.** Default validity 300 s; more than 600 is refused. An account given a clock refuses to build an order whose
  expiry the contract would refuse.
- **`need`.** Set to V plus a fifth (in case the gas price has risen since it was read), plus twice the hand-over's
  forwarding fee, plus 0.01. Gas and forwarding prices are meant to be read from the chain and passed in; the library
  has a built-in table as a fallback. Each field of a price table, and each option of an account, is read once: what is
  judged is what is kept.
- **Releasing a ticket is an approval.** A signer must release one ticket per approval the user gives and never on a
  host's request alone: a host free to ask could walk the whole chain of 4,096 from one signed order.
- **New chains and new keys** must be derived or displayed by the signer itself, never taken from a host: a chain built
  by someone else gives them unlimited tickets.
- **What an application must do.** Show the sequence number and the expiry before signing, and, after a send it cannot
  confirm, not sign a replacement until that expiry has passed (claim C5). Nothing in this repository enforces it.

**Reading an order (`describe`).** The reader decodes an order into what it will make the wallet do, checks the form of
every message against the rules of the node that it knows (listed in the header of `describe`), and reports *refusals*
(the wallet or the node will not run this) and *cautions* (a message may not be sent as shown). It is a check of form
and no more: a message that passes it can still fail to be sent for want of balance, for its size, or under a rule that
is not on that list. A caution is given for:

- a `need` below the hand-over value at the gas prices the reading was given; a reading given no prices judges `need` at
  the built-in ones and always carries a caution saying so, so it is never clean;
- a message without +1 whose amount may not cover its fee; extra currencies; a second +64; a message after one with
  +128;
- a code change whose new code is a special cell: the wallet would take a library cell (and then work only while a
  library with that hash is published) or a proof or pruned cell (and then not work again).

The reader refuses what no message can carry: an order of more than 8,192 cells or 2,097,152 bits; an order more than
280 cells deep; a Merkle proof, a Merkle update or a pruned cell anywhere in a transfer order; and an order whose
messages are together more than one transaction may send (20,480 cells or 5,242,880 bits, from global version 15; the
emulator does not apply it; seen on testnet in run 2, `docs/TESTNET.md`). A node carries a message up to 512 cells deep,
but the emulator stops on the hand-over of an order 305 or more deep, so above that the reading could not be held
against what is sent; 280 leaves room for a list of 255 payments. The first count of an order's cells is made on the
cell objects it is given: an order in which equal cells are separate objects can be refused where the same bytes built
with one shared object are read. It errs on the side of refusing.

**Limits of the library, left as they are.** `signBest` signs up to 1,024 times and keeps the cheapest signature. That
favours cheap paths, so two signatures share a bottom leaf more often than under a uniform choice: 244 times as often at
1,024 tries. At that rate the wallet stands where a uniform signer would after about 16 times as many signatures (the
factor for two signatures on one leaf; it is larger for three and four), far inside FIPS 205's bound for any wallet. The
hash of a reading names the order and not the wallet it was read for. `src/slh.js` by itself checks neither the types
nor the lengths of its inputs; the signer library always passes it buffers of the right length. It is not constant-time.
A signature with extra elements appended after a valid one is accepted by the contract.

## 6. Keys from a mnemonic

`src/keys.js` is not part of the contract: it is one way for a signer to get its secrets, so that 24 words are the
backup. The labels are not final.

| Value | How | Depends on |
|---|---|---|
| seed (64 bytes) | TON's mnemonic-to-seed (HMAC-SHA512, then PBKDF2-HMAC-SHA512, 100,000 rounds) with the salt `TON PQ wallet seed v1`; words trimmed and in lower case | words, password |
| master of the signing keys | HMAC-SHA512(seed, `slh-dsa-sha2-128s/<account>`), 32 bytes; key number i is seeded with SHA-256(`slh1`, master, i) and SHA-256(`slh2`, master, i) | account |
| ticket secret | HMAC-SHA512(seed, `tickets/<account>/<network>/<workchain>`), 32 bytes | account, network, workchain |
| first ticket tag (public) | HMAC-SHA512(seed, `first tag/<account>/<network>/<workchain>/<code hash>`), 8 bytes | account, network, workchain, code |

- **A new wallet** uses key 0 and the first tag, so its address follows from the words, the account number, the network,
  the workchain and the code. The wallets of one mnemonic on two networks or under two codes have different addresses
  and unrelated first ticket chains.
- **To sign for an existing wallet** the signer needs the words (and password, and account number), the network, the
  wallet's address, and two values anyone can read from the contract: the ticket tag and the public key. The address
  cannot be recomputed from the code the wallet has now if the code was ever replaced, only from the code it was created
  with.
- **The key on the contract** must be one of the first keys of the mnemonic (17 are tried unless told otherwise).
  Restoring refuses when none matches: a wrong password that slips through the mnemonic's own one-byte check, a wrong
  account number and a key not derived from the mnemonic all end there. A key change should propose the mnemonic's next
  key. Making one key takes about a third of a second in this implementation.
- **What restoring does not check.** The address, the network, the tag, the public key and the head are taken on the
  caller's word. A contract with other code and a copy of the wallet's data answers the wallet's get-methods at another
  address; a signer restored there shows the tickets of the real wallet's chain. Given the code the wallet was created
  with (`createdWith`), restoring computes the address again and refuses another one; without it the result is marked
  `addressVerified: false`, and the address must come from a source the user trusts.
- **The ticket secret cannot be changed.** Every chain the wallet will ever install is computed from it and the chain's
  public tag. Someone who has learnt the ticket secret, and not the words, can make the wallet pay for one failed
  verification per message, also after a key change and after a new chain, until the wallet accepts no external message;
  a carried order, paid by its carrier, still runs. The remedy is a new wallet from new words.
- **A StateInit is valid on any network.** Someone can deploy a testnet wallet's StateInit on mainnet at the same
  address; the tickets shown on testnet are then good there. The owner's signature still decides every order.
- **The code cell** is copied when the call is made: a caller that reuses the buffer a cell was read from while the call
  waits gets the wallet of the code as it stood at the call.

**Secrets in memory.** Every block of bytes `src/keys.js` and the signer library ask for while a call runs is wiped when
the call returns or refuses, if it held the words, the password, an entropy, the seed or the key master. A seeded key
and an account have a `wipe()`; after it they refuse to sign, to build a message or a new chain, and to give out the
ticket secret. An account holds a copy of its key (`copy()`), so wiping an account leaves the caller's key whole and the
reverse. A key without a `copy()` (a platform key, a device) cannot be copied: the account keeps its `sign` function and
nothing else.

What the tests can see is bounded: they take a block to hold a secret when a quarter of the secret's bytes (eight at
least; three quarters of a secret that is text) stand in their places at some offset. A copy that keeps fewer bytes, or
a transformed copy, is not seen. Not wiped: the PBKDF2 results of the validity tests of a mnemonic (one-way images of an
entropy); the plain byte arrays the signature code works in and the text keys of a live ticket chain's index, which last
until the engine frees them; the words and the password as the JavaScript strings the caller passed; whatever the engine
copied while it ran.

The derivation rests on PBKDF2-HMAC-SHA512 being one-way and HMAC-SHA512 being a PRF; no test shows either.

## 7. Threat model and claims

The attacker is assumed to have:

- a quantum computer that breaks every elliptic-curve and RSA key, and Grover-speed search on hashes;
- all chain data and all messages in transit before inclusion; the ability to send any message with any value, and to
  drop, delay or reorder the owner's messages;
- control of the host's view of the chain (it may lie to the signer about `seqno`, `ticket_head`, `ticket_tag` and the
  time), but not the signer's secrets;
- the choice of which kind an order is presented as. The contents of an order the owner approves are the owner's.

Claims the tests attack:

- **C1.** Funds move, the key changes, or the code changes only with an SLH-DSA signature by the right key over that
  exact order, kind, address and network.
- **C2.** No signed order has its effect twice, on either entry, including after a key, ticket-chain or code
  replacement.
- **C3.** No content of an order, and no behaviour of the second transaction, can make the first transaction's ticket or
  sequence number come back: the same external message is never accepted twice, and an order never takes effect twice.
  One exception to the first half, the known limit of kind 5 in section 3: after a new-chain order signed by the owner
  that names a head already used, tickets shown before are accepted again, and so is an external message that carried
  one; its order is then refused (121) before any signature is verified, nothing is sent, the sequence number stays, and
  the wallet pays the fee of that short run, under a quarter of the fee of the accepted run.
- **C4.** The wallet cannot be locked out by its own operation: a mistyped new key (it never confirms, and expires), an
  order of the wrong kind, an exhausted or lost ticket chain (a carried order still works), a zero balance (likewise).
- **C5.** A host that lies about chain state cannot forge an order and cannot make a signed order take effect twice. It
  can do what it can do to any wallet: hold a signed order back, report failure, and obtain a second signature for the
  same payment; both then execute if the first is still inside its validity. The bound is the validity window, at most
  600 s; a device without a clock must display the expiry.
- **C6.** A signature for one kind of order is never accepted for another kind.
- **C7.** A transfer order is used up only by a first transaction that runs to its last instruction. When it is used up,
  the hand-over has been sent, provided `need` was not understated and the order is one the node will carry in a
  message: in the emulator the hand-over of an order of some thousands of cells, or of a list with Merkle proofs nested
  three or more deep, is skipped by the action phase, and the order is used up with nothing sent. The reader refuses
  those forms (section 5), so an order built or checked with the signer library is not one of them.
- **C8.** A proposed key that is not confirmed within seven days, or is withdrawn, or is overwritten, can never take
  over.
- **C9.** The wallet runs an action list only when the list arrives in a message from the wallet itself, and the wallet
  sends itself a message only as the hand-over of a verified order. So each handed-over list runs at most once, and
  nothing an order's actions do can make the wallet run another list.
- **C10.** The wallet's code, data and existence cannot be changed through an action list: only send-message actions
  pass, never with +32. Code changes only by kind 6; the key only by kinds 1 and 2. The second transaction changes no
  storage.
- **C11.** What a signer decodes from an order's action list is all that the order can make the wallet send: at most 255
  messages. In two directions:
  - *Nothing is sent that a reading without refusals did not show:* every message sent is one the reading shows, with
    its destination, amount, extra currencies, bounce flag, StateInit and body. Where the reading names a refusal, the
    wallet runs nothing.
  - *What a reading without refusals and without cautions shows is sent exactly,* unless the balance is short. This is a
    statement about readings that were given gas prices, and it holds when those are the chain's; the library cannot
    check that they are.

## 8. Known limits

- TON's validators and consensus use Ed25519. Nothing at wallet level changes that.
- Security level: NIST category 1.
- Kind 6 lets the key holder install any code. A new key proposed in kind 1 is as dangerous as a payment: an application
  must display it.
- **A ticket seen in transit** lets anyone make the wallet pay for one failed verification: about 0.06 for a message of
  honest size. The external message is not signed, so its sender chooses its size and the wallet pays the import fee of
  all of it: 0.087 for a message of 60,943 bytes on the emulator. External messages are limited to 65,535 bytes by the
  node. An attacker who sees every external message in transit and wins every race can keep spending the owner's
  tickets; carried orders remain.
- **A withdrawal of a proposed key** can be raced by the proposed key's holder while it is in transit.
- **A `need` set too low**, or a carried order with too little value, lets the node skip the hand-over: the order is
  used up and nothing runs. For an external message the balance floor leaves room for the hand-over at today's prices by
  a margin, not by construction.
- **A second transaction that runs out of gas loses the actions.** The hand-over buys 500,000 gas on either chain; 255
  actions need about 383,000.
- **Storage rent.** The network freezes and then deletes an account that cannot pay for its storage; a wallet emptied
  with mode 128 and left empty is in that state. In one emulator measurement at the prices of 2026-12 a masterchain
  wallet was frozen by day 3 and deleted between day 720 and day 900; a basechain wallet was frozen between year 20 and
  year 40 and not deleted within 70 years. After a deletion anyone can deploy the original StateInit at the address
  again: the key is then the first key, also when the owner had replaced it, and the first chain's published tickets are
  good again. Whoever replaced a key because the old one was exposed must not leave the wallet empty.
- **Masterchain.** A wallet on the masterchain works, at masterchain prices (the hand-over alone costs about 5).
- **Emulator only.** A published library cell as a message of the list, and new code that is a Merkle proof, were tried
  on the emulator and not on a node.
- On a real node the wallet has run only in the testnet runs of `docs/TESTNET.md`.

## 9. Gas and fees

- **First transaction.** Measured by `test/facts.js` (100 signatures from fixed keys, @ton/sandbox 0.44.0) for a
  transfer order sent by external message: gas of the first transaction = 364,650 + 247.1 x (chain steps), within 500 (a
  chain step is one turn of the verifier's inner WOTS+ hash loop). That is a statement about this sample, not a bound.
  The action list does not enter it; another kind of order has another constant. Honest signatures take 1,870 steps on
  average (standard deviation 80), so about 827,000 gas; the 1,000,000 limit corresponds to about 2,570 steps.
- **Second transaction.** It used 5,874 gas for three messages and 383,370 gas for 255 (fee 0.0038 and 0.0312,
  emulator).
- **Per order,** about 0.06 on the basechain.

## 10. Evidence

Everything runs on `@ton/sandbox` (global version 14). `npm install` first.

| Command | What it holds |
|---|---|
| `npm test` | The contract: 172 checks (174 when `MULTISIG_BUILD` points at a build of the official multisig v2) |
| `npm run test:restricted` | The restricted wallet: 122 checks (123 with the multisig build) |
| `npm run test:library` | The signer library: 203 checks |
| `npm run test:keys` | The mnemonic derivation, recomputed with plain HMAC and PBKDF2: 76 checks |
| `npm run test:keys-chain` | The derivation against the contract: 8 checks |
| `npm run test:boundary` | Every refusal and its exit code, from this text and not from the contract: 1,543 checks |
| `npm run test:shown` | Claim C11: a corpus of hostile forms, 20,000 generated action lists on two chains, 40 sent the whole way by signed orders |
| `npm run test:cli` | The command-line wallet against the contract, offline: 23 checks |
| `npm run test:figures` | The figures of this document, computed again: 9 checks |

Mutation tests (`test/mutants/`) change the contract, the library and the derivation one place at a time and require a
named check to fail for each change: 136 hand-written and 524 generated mutants of the contract, 366 of the library, 198
of the derivation. The runners are `test/mutants/mutants.js`, `mechmut.js --run`, `boundary-mutants.js`,
`mutants-library.js`, `mutants-keys.js`, `restricted/mutants.js` and `node test/shown.js --mutants`; a full run takes
hours. `npm run mutants:check` confirms that every hand-written contract mutant still applies.

CI runs every command of the table except `test:boundary` and `test:shown`, which are long, and then `npm run
mutants:check`; it runs no mutants. `node test/tokens.js <jetton build> <nft build>` runs jetton and NFT flows against
contracts built elsewhere; it is not run in CI.

Names in the tests: the restricted wallet is `v1` and this wallet `v2`; claims C3 and C7 appear as `C3'` and `C7'`; `S2`
means section 2 of this document; prefixes such as `A19` or `R17` are identifiers of groups of checks.
