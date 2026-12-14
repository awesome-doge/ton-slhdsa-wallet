# Design

Numbers marked *measured* were measured in the emulator at global version 14, or on testnet at version 18 where said.
Those about this wallet are reproduced by this repository's tests; those about other schemes (section 2), the native
instruction (section 6) and the related prototype (section 7) were measured with code that is not in this repository.
*Read* means read from the node's source (release v2026.11, commit 9914358); *computed* means derived from
the two.

## 1. Constraints that cannot be designed around

- A wallet application that knows only Ed25519 cannot authorise a quantum-safe spend. If it could, the account would be
  as weak as Ed25519. So deposits can come from any wallet or exchange, but spending needs a signer that knows the new
  scheme.
- Existing v3 and v4 wallet addresses cannot be converted in place. A Wallet V5 can be, by registering a post-quantum
  contract as its only extension and disabling its signature (section 5, option C).

## 2. Choice of signature scheme

| Scheme | Standard | Category | Signature | Gas to verify in TVM | Hashes to sign | Signer state | Runs in TVM today |
|---|---|---|---|---|---|---|---|
| LMS H10/W4 | RFC 8554, SP 800-208 | n/a (SHA-256, n = 32) | 2,508 B | 157k to 204k (*measured*) | about 560 | **yes** | yes |
| SLH-DSA-SHA2-128s | FIPS 205 | 1 | 7,856 B | about 827k (*measured*) | 2,188,249 (*measured*) | no | yes |
| SLH-DSA-SHA2-128f | FIPS 205 | 1 | 17,088 B | 2.30M to 2.49M (*measured*) | 111,607 (*measured*) | no | no: over the 1,000,000 limit |
| SLH-DSA 192s / 256s | FIPS 205 | 3 / 5 | 16,224 / 29,792 B | over the limit (*computed*) | more | no | no |
| ML-DSA, Falcon | FIPS 204 / FIPS 206 (draft) | 2 / 1 | 2,420 / 666 B | far over the limit | n/a | no | no: one Keccak-f permutation costs 1,198,413 gas (*measured*, a straightforward implementation) |

The stateful schemes verify five times cheaper but are unsafe here: a host that misreports chain state to a signer
restored from backup makes it sign two orders with one one-time key. That is the nature of a stateful scheme, not a
contract bug.

SLH-DSA-SHA2-128s is the only stateless, standardised, hash-only scheme whose verification fits in one TVM transaction.

## 3. Verifying after accepting: the ticket

An external message gets 10,000 gas before the contract accepts it; verification needs about 827,000. So the wallet
accepts first. To keep that from being a free way to burn the wallet's balance, the message must show a ticket: the next
preimage of a SHA-256 chain whose head is in storage. One hash to check (1,737 gas for the whole path before acceptance,
*measured*). The ticket is spent and committed before acceptance.

Consequences, all stated in `SPEC.md`: a ticket seen in transit can be used once by anyone to make the wallet pay for
one failed transaction (about 0.06 at honest size; 0.087 *measured* for a message of 60,943 bytes); a balance floor (three
verifications' worth of gas) keeps that bounded; a chain holds 4,096 tickets and is replaced by an order; an order
carried by anyone in an internal message needs no ticket.

## 4. Why an order takes two transactions

*Read:* if the action phase of a transaction fails without being skipped, every state change of that transaction is
undone, including state the contract committed. For a wallet that verifies before accepting, that costs a few thousand
gas per replay. For this wallet it would return the spent ticket and let the same message be included again at about
0.06 each time.

The restricted wallet (`restricted/`) dealt with this by letting an order name only a destination, an amount and a body,
and building each message itself. A list of the dangerous message forms cannot be shown complete, and it is not
stable: a message whose amount is in a non-shortest encoding fails the action phase in the emulator at version 14 and is
skipped by the node at version 18.

This wallet removes the dependency. Transaction 1 verifies, consumes the sequence number and sends one message, in a
fixed form the contract builds, to the wallet's own address, carrying the order's action list. Transaction 2 runs the
list. Whatever the list contains can fail only transaction 2.

Transaction 2 trusts the message because the wallet sent it. To keep that sound, the walk over the action list refuses
any message addressed to the wallet itself: the only messages the wallet ever sends itself are then the hand-overs of
verified orders. Recording hand-overs in storage instead does not work: records left behind by failed actions could be
used later, and could grow until the account size limit made transaction 1 fail, bringing replay back.

### Action-phase exits that +2 does not skip (*read* from the node source)

| Exit | When | Reachable by transaction 1 |
|---|---|---|
| The message is not a valid MessageRelaxed | an unparsable message without +2; with +2 the node skips it at preprocessing | no: fixed form, mode 3 |
| Header or amount fails validation | e.g. an amount in a non-shortest encoding (version-dependent, see above) | no: the amount is written by the contract |
| A log message with a mode other than 2 or 3 | | no: no log messages |
| The generated message fails the final check | a bad header | no |
| The account's state exceeds its size limit (result 50) | after SETCODE to oversized code | only by a code-change order, which is accepted as a carried order only |

## 5. Alternatives considered

| | A. Restricted wallet | **B. One contract, two transactions (this wallet)** | C. Wallet V5 with a PQ contract as its only extension | D. One transaction, validate everything |
|---|---|---|---|---|
| Replay and drain | safe, by restriction | safe | safe; a converted wallet that is destroyed and redeployed gets its Ed25519 key back | cannot be shown complete |
| What an order can do | up to 4 plain messages | as Wallet V5 | as Wallet V5 | as Wallet V5 |
| Balances to manage | 1 | 1 | 2 | 1 |
| Converts an existing wallet in place | no | no | yes (V5 only, two steps) | no |
| New code to trust | the wallet | the wallet | the PQ extension contract only | a validator that must track the node |
| Gas | fits | fits | fits | does not fit: after a costly signature too little gas remains to validate a long action list in the same transaction |

C remains the right answer for someone who must keep an existing Wallet V5 address; it is not built here.

## 6. What a change to TVM would and would not buy

Nothing in this repository needs a change to TVM. The wallet works on mainnet's current TVM.

A change would make it better in two separate steps:

1. **A native verification instruction.** Fee close to an ordinary wallet's; the fast-signing parameter set (128f) and
   the category 3 and 5 sets become usable; a wallet on the masterchain becomes practical. Tickets stay, because:
2. **Reaching the signature before acceptance.** A 7,856-byte signature is at least 62 cells; loading cells alone costs
   6,200 gas at today's price for 128s and more than 13,000 for 128f, against a credit of 10,000 (*measured* for a
   contract loop: 23,560 and 51,008). So either the credit is raised (it is a field of ConfigParam 20/21, not a constant
   in the node) or the instruction is priced flat, traversal included. Only then can a wallet verify before it accepts,
   and the ticket, the balance floor and the second transaction all become unnecessary.

The wallet can replace its own code in place, so a wallet deployed today can take either step later without moving
funds.

Step 1 has been built and measured; the patch is not in this repository, so the figures of this paragraph cannot be
reproduced from it. A reference implementation of the instruction for 128s, as a patch against the node source, verifies
a signature natively in about the time an Ed25519 check takes on a processor with SHA-256 instructions (74 against 72
microseconds on the one machine measured; 321 with hardware SHA-256 turned off).

A wallet using it is this wallet with the verification step alone changed: it reads the global version and uses the
instruction where it exists, the contract code where it does not. So the move is one code-change order, before or after
the network changes (but not before the instruction's number and meaning are final: a different instruction at that
number would decide what the wallet accepts), and nothing about the signer changes. What the measurement confirms about
step 2: with the instruction, the first transaction costs 36,665 gas, of which 7,000 is loading the signature (71 cells
as the signer library lays it out: 70 loads after the first), so the credit of 10,000 is still out of reach and the
ticket stays.

## 7. Related work: verifying before acceptance with one-time keys

Verifying before acceptance without changing TVM is possible with a non-standard, stateful scheme. The prototype at
`github.com/EmelyanenkoK/pqc-wallet` (one commit, 2026-12-04) builds Winternitz chains out of TON cells: a chain step is
a cell holding one reference, the signer cuts each chain with a pruned branch, and the contract reads 45 cell depths
with `CDEPTH` instead of hashing. The node hashes the cells when it reads the message, outside the gas meter, so the
whole check runs in under the 10,000 gas available before acceptance (9,711 for the transfer-capable contract,
*measured* on a build of it): no ticket, one transaction, 12,205 gas in all, and a fee of 0.0124 for a payment against
about 0.06 here.

What it gives up: the keys are one-time (1,008 commands per tree; rotation is not implemented) and the signer must never
sign twice with one key (*computed*: with two signatures under one key a forgery takes about 2^48 tries at the median,
with three about 2^27). The scheme is its author's own and unanalysed, as its README says. It sends one message per
command, needs a funded internal message to load every four keys, and its margin under the gas credit is a few hundred
gas. *Measured* on that build at global versions 14 and 17: a command whose message has an amount in a non-shortest
encoding fails the action phase, and the same external message is accepted again and again (5 of 5, about 0.012 each);
at version 18 the node skips the action instead. This is the replay that section 4 is about.

A stateless scheme and a stateful one answer different needs. A key that is registered once and used years later, across
devices and restores, is where a stateful scheme is most exposed and a stateless one is not.

## 8. What is forced, and what is not optimal

For the constraints "no change to TVM" and "a standard, stateless scheme", the structure appears close to forced
(without the second constraint it is not: section 7): a stateless hash-based scheme (one candidate fits), acceptance
before verification (so a cheap pre-check, so tickets), and isolation of the action phase from the consumed order (so
two transactions, or a restricted order). It is not finished, and it is not optimal in several known ways:

- **Gas.** The inner loop costs about 247 gas a step. The per-chain glue is still compiler-generated (about 30
  instructions a chain, 245 chains): hand-written assembly could save an estimated 5 to 7 percent more, at the cost of
  rewriting the most sensitive loop by hand. Reading signature elements with a fixed layout instead of a generic reader
  could save about 3 percent. Neither is done.
- **The first transaction's margin.** About 827,000 of 1,000,000 gas on average; 850,067 was the highest of 15 on
  testnet with the present code. The limit corresponds to about nine standard deviations above the mean number of chain
  steps, so an honest signature does not reach it, but the margin exists by measurement, not by construction.
- **A spent order is not retried** (`SPEC.md`, section 4).
- **Category 1 only.**
- **No signer.** Key storage, backup, a hardware wallet (an estimated two minutes a signature on a secure element,
  derived from another project's published figure, not measured here) and TON Connect are all missing.
- **Argued from source in places.** Everything above global version 14 that could not be reproduced on testnet is argued
  from the node source.
