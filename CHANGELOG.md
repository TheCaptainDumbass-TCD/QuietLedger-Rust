# Changelog

QuietLedger follows semantic versioning. Versions below 1.0.0 are pre-release builds.

## Unreleased

## 0.2.1

- Opens the phone's automatic sealed backups after you choose the server's private key file. The key is read only to open the backup and is not saved
- New app icon, a bold ledger book that reads at taskbar size
- The About card in Settings shows the license and has an Open on GitHub button for the source code
- Test builds have their own version number so apt upgrades them in place, and their unlock screen can remember the passphrase. Release builds always ask for it

## 0.2.0

- Demo backup with made-up data in `samples/demo-ledger.qlbk`
- Recurring expenses are split into Always needed and Can go away, with blocks for housing, utilities, auto, insurance and health, services, subscriptions, credit cards and loans. Each has a monthly total, and a mortgage is shown with housing
- Emergency fund amounts stay on one line beside each bar
- Platinum and palladium in the metals list
- Recovery codes can be copied or saved as a text file
- Refresh prices on Precious metals and Investments fetches delayed prices after asking once, with an on and off switch in Settings

## 0.1.0

- Money, frequency and category types matching the Android app
- Reads and writes Android backup files, passphrase and sealed
- Payoff projection and ledger totals, checked against a real backup
- Encrypted database with a passphrase vault, authenticator app codes and recovery codes
- Fidelity positions CSV import
- Desktop app with screens for the overview, debts, payoff plan, recurring expenses, savings, emergency fund, investments, precious metals, import and export and settings
- Debian package
