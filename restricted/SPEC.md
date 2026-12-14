# The restricted wallet

An earlier, smaller design of the same wallet. It is kept for two reasons: the signer library of the current wallet
(`../src/account.js`) extends this one's (`account.js`), and its contract is the simplest statement of the parts the two
share. The specification is `../SPEC.md`; this page lists only what differs.

Status: research prototype; run in the emulator and on testnet (`../docs/TESTNET.md`, runs 1 to 3).

## What is the same

The signature scheme, the storage layout, tickets, the two entries, the signed message, order validation, and the orders
of kind 1 (propose a key), 2 (confirm it), 5 (new ticket chain) and 6 (new code). The storage is the same, so either
contract can take the other's code by an order of kind 6; see "Moving between the two" below.

## What differs: the transfer order

Here a transfer order does not carry an action list. It names up to four payments, and the contract builds each message
itself, in one transaction:

| Kind | Body | Effect |
|---|---|---|
| 0 | `need(coins)`, then up to four references, each `mode(8) bounce(1) dest(addr_std) amount(coins) [^body]` | one internal message per entry |

- Mode 3, or 130 on the last entry. Destination in workchain 0 or -1, no anycast. No StateInit, so the wallet cannot
  deploy another contract. The body, if any, is an ordinary cell. A mode or message type that is not allowed gives exit
  code 119, which the current wallet never gives.
- The balance must be at least `need` + GETGASFEE(1,000,000), else 126 and the order stays valid. With +2 a send the
  balance cannot cover would be skipped silently; `need` makes that case fail before anything is saved. The library sets
  it, for every entry, to the amount plus twice the forwarding fee, plus 0.01.
- There is no second transaction and no hand-over.

**Why the contract builds the messages.** A failing action undoes the whole transaction, the spent ticket included, and
the same external message can then be included again, each time charging a verification. A list of the message forms
that make an action fail cannot be completed, so here an order supplies no message: it names a destination, an amount and
a body, and the contract writes the message in its one standard form. The current wallet removes the restriction by
running the actions in a second transaction instead (`../docs/DESIGN.md`, section 4).

## Claims

C1, C2, C4, C5, C6 and C8 are as in `../SPEC.md`. Two are worded for this design:

- **C3.** A ticket seen in transit lets the attacker make the wallet pay for at most one failed transaction per ticket,
  each costing at most the gas limit plus the import fee of the message; the wallet cannot be drained by replaying or
  failing messages, including through action-phase failures. Measured at the worst case that could be built, a 65 KB
  message whose signature was ground to use all 1,000,000 gas: 0.139, against a balance floor of 0.2.
- **C7.** A signed order is used up only by a transaction that runs to its last instruction; and when it is used up,
  every send in it was covered by the balance, provided `need` was not understated and the order's bodies are within the
  node's per-transaction size limit (20,480 cells or 5,242,880 bits, which the library checks and the contract does not).
  The current wallet does not give the second half.

## Limits particular to this design

- An order that fails stays valid until it expires and can be carried again by anyone, at the carrier's cost.
- On the masterchain one verification costs about 9 and the balance floor is about 30.
- Gas: 0.82M to 0.96M of the 1,000,000 limit per transaction (the current wallet's verifier is shorter).
- Message bodies deeper than about 300 cells could not be tested in the emulator.

## Moving between the two

This contract lets an order send the wallet a message; the current one treats a message from the wallet to itself as a
hand-over. So a wallet moves from this code to the current one only when no message from the wallet to itself is
outstanding (this library refuses to build one). Going the other way with a hand-over in flight loses that order's
actions: this contract takes it for a deposit. Claim C9 of `../SPEC.md` is for a wallet that has run only the current
code.

## Evidence

`npm run test:restricted`: 122 checks (123 with a build of the official multisig v2). `node restricted/mutants.js`: 84
mutants of the contract.
