# QuietLedger

Personal finance desktop app for Debian 13 and Ubuntu 24.04 or newer. It runs entirely on your own machine with no external server. Windows support is planned.

## Status

Version 1.0.0, the first stable release. Tested on Kubuntu 26.04 and checked to install and start on Debian 13 and Ubuntu 24.04.

QuietLedger is provided as is, without warranty, under the GPL. Keep your own backups.

## Install

Download `quietledger_1.0.0_amd64.deb` and `SHA256SUMS` from the [1.0.0 release](https://github.com/TheCaptainDumbass-TCD/QuietLedger-Rust/releases/tag/v1.0.0), then check and install it:

```sh
sha256sum -c SHA256SUMS
sudo apt install ./quietledger_1.0.0_amd64.deb
```

`sha256sum -c` must print `quietledger_1.0.0_amd64.deb: OK`. If it does not, do not install the file.

## Features

Working now:

- Debts with a payoff plan, with or without rolling cleared payments into the next debt
- Recurring expenses grouped into what is always needed and what can go away, each with a monthly total
- Savings accounts and an emergency fund view
- Investments with Fidelity positions CSV import
- Precious metals (gold, silver, platinum and palladium) with spot prices and manual entry
- Optional delayed prices for metals, stocks and funds, only after you allow it
- Overview with net worth
- Encrypted database, unlocked with a passphrase and an optional authenticator app. Recovery codes can be copied or saved as a text file
- Unlock with a YubiKey or other FIDO2 security key: a touch opens the ledger, with the passphrase kept as a fallback. Add a second key as a spare
- User guide in the app
- Opens backups from the QuietLedger Android app: passphrase backups, and automatic sealed backups when you choose the server key file they were sealed for. The Android app is still in development with no release date yet. Its source code is on [GitHub](https://github.com/TheCaptainDumbass-TCD/QuietLedger-Android) for anyone who wants to test it.

Planned:

- Precious metals invoice import
- Windows build

## Screenshots

Every name and number below is made up demo data.

**Overview:** net worth, assets, what you owe and what you need each month.

![Overview](docs/screenshots/01-overview.png)

**Debts:** balances, rates and payments for every debt.

![Debts](docs/screenshots/02-debts.png)

**Payoff plan:** smallest balance first, with and without rolling cleared payments into the next debt.

![Payoff plan](docs/screenshots/03-payoff-plan.png)

**Recurring expenses:** bills grouped into what is always needed and what can go away.

![Recurring expenses](docs/screenshots/04-recurring-expenses.png)

**Savings:** accounts with goals and interest rates.

![Savings](docs/screenshots/05-savings.png)

**Emergency fund:** how many months your savings would cover.

![Emergency fund](docs/screenshots/06-emergency-fund.png)

**Investments:** holdings from a Fidelity positions CSV, with optional delayed prices.

![Investments](docs/screenshots/07-investments.png)

**Precious metals:** purchases, spot prices and market value.

![Precious metals](docs/screenshots/08-precious-metals.png)

**Import:** see what a backup holds before anything changes.

![Import](docs/screenshots/09-import.png)

**Settings:** security keys, authenticator app, passphrase and online prices.

![Settings](docs/screenshots/10-settings.png)

**User guide:** how each screen works and how to keep your data safe.

![User guide](docs/screenshots/13-user-guide.png)

**Dark mode:** system, light or dark.

![Dark overview](docs/screenshots/11-overview-dark.png)

![Dark recurring expenses](docs/screenshots/12-recurring-expenses-dark.png)

## Try it with demo data

`samples/demo-ledger.qlbk` is a backup full of made-up debts, bills, savings, investments and metals. In the app, open Import and export, choose the file and enter the passphrase `quietledger-demo`.

To build it again:

```sh
cargo run -p quietledger --example demo_backup -- samples/demo-ledger.qlbk
```

## Build

```sh
cargo test --workspace
```

## License

GPL-3.0-or-later. Copyright (C) 2026 Dennis Ayotte.
