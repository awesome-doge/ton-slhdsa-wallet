# Security

This is a research prototype. The contract and the command-line wallet have been run in the emulator, on testnet, and once on mainnet (one deployment,
one transfer and one new ticket chain). Use them at your own risk: do not put funds you cannot afford to lose behind them.

## Reporting a problem

Please report a vulnerability privately, through this repository's **Security** tab ("Report a vulnerability"), and not
in a public issue. A script that reproduces the problem is the most useful report.

Of most interest: an order the wallet runs without a valid signature, an order run twice, funds leaving without the
owner's order, a reading of an order that differs from what is sent, and a secret left in memory after `wipe()`.

## What is already known

`SPEC.md` lists the known limits and what was left as it is.
