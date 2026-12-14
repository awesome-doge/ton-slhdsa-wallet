# ton-slhdsa-wallet

A TON wallet contract authorised by **SLH-DSA-SHA2-128s** (FIPS 205, hash-based) signatures instead of Ed25519,
verified in contract code. No change to TVM is needed.

> **Research prototype.** The contract and the tool below have been run in the emulator, on testnet, and once on mainnet
> (one deployment, one transfer and one new ticket chain). Use it at your own risk: do not put funds you cannot afford to lose behind this code.

## How it works

Verifying one signature costs about 827,000 gas, but a contract has only 10,000 before it must accept an external
message. So the wallet accepts first, after checking a one-hash *ticket* (the next preimage of a hash chain) that keeps
strangers from burning its balance. It then verifies the signature and sends the order's actions to itself; a second
transaction runs them, so a failing action can never undo the spent ticket. Details: `SPEC.md`. Reasons:
`docs/DESIGN.md`.

## Numbers

| Per order | Ed25519 wallet | This wallet |
|---|---|---|
| Signature | 64 bytes | 7,856 bytes |
| Gas, first transaction (limit 1,000,000 per transaction) | a few thousand | about 827,000 |
| Fee per order (GRAM) | about 0.003 | about 0.06 |
| Transactions per order | 1 | 2 |

## Use it

Node 25 or later. Start on testnet (test GRAM from a faucet such as `@testgiver_ton_bot`).

    npm install
    node cli/wallet.js new --network testnet      # 24 new words, shown once, and a wallet file
    #  ... send funds to the address it prints ...
    node cli/wallet.js deploy
    node cli/wallet.js send <address> 0.5 --comment "hello"
    node cli/wallet.js status

Every command that signs asks for the 24 words at a hidden prompt; they are never stored. Before signing, the tool reads
the wallet's state and the network's prices from the chain, shows what the order will do, and asks. An order costs about
0.06 GRAM and makes two transactions. A ticket chain lasts 4,096 orders; `renew` starts the next one. If a message does
not arrive, `resume` sends the same message again and signs nothing new. `node cli/wallet.js help` lists every option.

The network is read through TON Center; set `TONCENTER_API_KEY` to go faster than one request a second.

**Mainnet.** `--network mainnet` takes the same commands and asks for the word MAINNET before each signature. Begin
with `deploy --dry-run` and a small amount. What you risk:
a fault in the contract or in this tool, lost words (nobody can restore them), and a wallet left empty, which the network
deletes after a time (`SPEC.md`, section 8).

## Test

    npm test              # the contract: 172 checks, about a minute and a half
    npm run test:cli      # the command-line wallet against the contract, offline

The other test files and what each holds are listed in `SPEC.md`, section 10.

## Layout

| Path | Contents |
|---|---|
| `contracts/wallet.tolk` | The wallet contract |
| `cli/` | The command-line wallet (`wallet.js`) and its network layer (`net.js`) |
| `src/` | The signer library (`account.js`), mnemonic and key derivation (`keys.js`), SLH-DSA (`slh.js`), the compiler call (`compile.js`) |
| `test/` | The checks; `test/mutants/` holds the mutation tests |
| `restricted/` | An earlier, smaller wallet. Its signer library is the base of `src/account.js` |
| `SPEC.md` | The specification: formats, the two transactions, the claims the tests attack, known limits |
| `docs/DESIGN.md` | Why the wallet is built this way, and what was measured |
| `docs/TESTNET.md`, `testnet/` | The testnet runs and their outputs, and the mainnet session |
| `SECURITY.md` | How to report a problem |

## License

Apache-2.0 (`LICENSE`, `NOTICE`).
