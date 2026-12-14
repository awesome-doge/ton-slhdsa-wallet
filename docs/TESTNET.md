# Testnet runs

Five automated runs on the TON testnet (global version 18; the local emulator is at version 14), with throwaway wallets
funded with test coins. The raw outputs are in `testnet/`. The scripts drive a local test tool that is not part of this
repository. In the outputs a step is a letter (the wallet) and a number; "home" and "the page's wallet" are the funding
wallet; "v1" is the restricted wallet and "v2" the current one; "draft 3" and "draft 4" are earlier versions of the
restricted wallet that are not in this repository. Ticket, carried order and `need` are defined in `SPEC.md`.

| Run | Date | Wallet | Steps as expected | Notes |
|---|---|---|---|---|
| 1 | 2026-12-05 | restricted | 15 of 16 | One step could not be delivered (its message exceeded the external-message size limit) and was redone in run 2. Step A3 did not test what its label says: it wrote 0.01 in three bytes, which is the shortest encoding. Redone correctly in run 3 |
| 2 | 2026-12-05 | restricted | 40 of 40 | Refusals with every exit code, ticket chain, key change, forwarding fees, deep and large messages, carried orders, bounces |
| 3 | 2026-12-05 | restricted | 20 of 20 | A true non-shortest amount; key and ticket edge cases; a race for one ticket; the balance floor |
| 4 | 2026-12-06 | current, earlier verifier | 17 of 19 | In two steps the script's expectation was wrong and the wallet was not (below) |
| 5 | 2026-12-06 | current, present code | 19 of 19 | The same 19 steps; the code hash in the output is the hash of `contracts/wallet.tolk` as it stands |

## The current wallet (runs 4 and 5)

- **Two transactions, as designed.** For a plain transfer the first transaction used 864,021 gas in run 4 and 827,859 in
  run 5; the second 2,878 (fee 0.0002). The replay of the external message is refused.
- **Gas.** First transactions over 15 orders: 843,432 to 909,372 in run 4, 801,720 to 850,067 in run 5 (the verifier's
  inner loop was shortened between the two). Second transactions: 1,560 to 383,370 in both.
- Three messages with a body, a masterchain destination, bounce on and off and modes 3 and 1 leave the second
  transaction as asked. A message with a StateInit deploys a contract; the wallet creates a multisig v2 whose two
  signers are wallets of this kind.
- **255 messages in one order** all leave the second transaction: 383,370 gas, fee 0.0312, the emulator's figures
  exactly. (Run 4's script expected exactly 0.255 at the receiving address and found 0.254999994: an address with no
  contract is charged storage.)
- **The emulator and the node disagree on one action-phase case.** A message whose amount is in a non-shortest encoding
  fails the action phase in the emulator at version 14 (result 34) and is skipped by the node at version 18. Run 4's
  script expected the emulator's behaviour. Either way nothing is sent, the order and ticket stay spent, and the replay
  is refused: the design does not depend on which of the two the node does.
- A log message with mode 66 fails the second transaction's action phase (34). A payment larger than the balance without
  +2 fails it too (37). A message to the wallet itself carrying another list is refused (132); a mode with +32 after a
  payment is refused (131) and the payment is not made; an action that replaces the code is refused (130). After each:
  the replay is refused, there is exactly one message from the wallet to itself, and the code is unchanged.
- Two orders pushed one after the other are processed as first, second, first, second: the node took the second external
  message at once, yet each action list ran in the order of its order.
- An order carried by another wallet of this kind uses no ticket. Mode 128 sends the whole balance and the account
  stays.

## The restricted wallet (runs 1 to 3)

- A send the balance cannot cover, with `need` understated to zero: action result 0, one skipped, the order used up, the
  replay refused as a duplicate. Nothing was rolled back.
- From global version 15 a transaction's outgoing messages are limited in total. Four sends sharing a 5,461-cell body
  (21,848 cells against the limit of 20,480): three sent, one skipped and counted, no failed action. This was known
  before only from the node's source.
- A body 400 cells deep is sent; one 600 deep is refused on arrival.
- The forwarding fee charged equals the library's estimate to the nanogram, to the basechain (1,613,334) and to the
  masterchain (242,000,000).
- Every refusal gave its exit code and changed nothing but the ticket: 119 (four forms), 121, 122 (two), 123 (three),
  124, 126, 127, 129. A wrong sequence number or expiry is refused before verification for about 0.005; a bad signature
  after it for about 0.062.
- New ticket chain, key proposal, forged confirmation, withdrawal, two-step key change, code replacement delivered by
  another wallet, carried orders (executed; refused when repeated; left valid when the carrier gave too little gas, then
  executed), bounces, deposits.
- Proposing the current key gives 118; the current key signing a confirmation gives 123; the replaced key gives 123; a
  ticket of a replaced chain makes no transaction; two valid orders racing for one ticket give exactly one transaction.
- Failing messages: one of about 53 KB that fails at the last step of verification cost 0.0888; a 63,272-byte one
  0.0942.
- At a balance of 0.2030 the wallet's first message makes no transaction (the import fee, about 0.0059, comes off before
  the floor is checked); after a top-up it deploys and pays.
- Gas of 19 successful external messages: 835,759 to 927,978, median 872,670. An honest signature deliberately repacked
  one element per cell was accepted at 970,704.

## Not covered

A wallet on the masterchain; expiry of a proposed key (seven days); exhaustion of a ticket chain; sustained racing for
tickets; a code replacement between an order's two transactions; an actual out-of-gas after acceptance; for the current
wallet, the orders of kind 1, 2, 5 and 6 (their code is shared with the restricted wallet, where they were run).

## The command-line wallet

`testnet/cli.txt` is one session of `cli/wallet.js` on 2026-12-15: a wallet from 24 new words, funded with 2 GRAM, then
deploy, send, renew, send again, an amount over the balance (stopped), and status. Each order made two transactions, both
with exit 0, at about 0.06 GRAM for the first.

## One mainnet session

On 2026-12-15 the command-line wallet was used once on mainnet, from a fresh copy of this repository: a wallet from 24
new words, funded with 0.5 GRAM, then `deploy`, one `send` of 0.1 GRAM with a comment and, four hours later, one
`renew`. The code hash at the address is the one section 1 of `SPEC.md` gives.

| Order | First transaction | Second transaction |
|---|---|---|
| deploy | exit 0, 791,053 gas, fee 0.058687052 | exit 0, action phase 0, 1,380 gas, no message, fee 0.000092001 |
| send 0.1 | exit 0, 824,276 gas, fee 0.059804907 | exit 0, action phase 0, 2,878 gas, 1 message sent, 0 skipped, fee 0.000214089 |
| renew | exit 0, 814,969 gas, fee 0.059095051 | none: a new ticket chain sends nothing |

The amount arrived at the destination. The figures were read back from the chain through TON Center and equal what the
tool printed. After `renew` the wallet's data held the new chain's head and tag, zero tickets used and sequence number
3. Nothing else has been done on mainnet: no key change, no code change.
