# Changelog

QuietLedger follows semantic versioning. Versions below 1.0.0 are pre-release builds.

## Unreleased

## 1.1.6

Security update.

- Sealed backups use rsa 0.10, which fixes the Marvin timing attack RUSTSEC-2023-0071. Backups are read and written the same way as before
- sha2 is updated to 0.11.3, since 0.11.2 was withdrawn from crates.io
- A vault file with key derivation settings far above normal is refused as damaged, instead of trying to use them
- Dates and times now use jiff instead of chrono, which is no longer maintained
- A cargo-deny policy checks crate sources, licenses and advisories

## 1.1.5

With a security key added, the passphrase alone no longer opens the ledger.

- Every copy of the ledger key needs the passphrase and a security key with its PIN. Someone who learns the passphrase cannot open the ledger, even with a copy of the data folder outside QuietLedger
- Adding the first key changes the key that encrypts the ledger and gives you 8 recovery codes. A code and the passphrase replace a lost key. A code and a key replace a forgotten passphrase. Each code works once
- Recovery codes are now 16 characters, so they hold up when the passphrase is known
- I lost my key and I forgot my passphrase are on the unlock screen. A forgotten passphrase is no longer replaced in Settings after a key unlock
- Changing the passphrase always needs the current one
- A key whose PIN does not change its secret cannot be added, since its PIN would not protect the ledger. Adding a key takes three touches
- Keys added in 1.1.4 opened the ledger without the passphrase. They are removed the first time 1.1.5 opens the ledger, and the key that encrypts the ledger changes, so an old copy of the vault file with those keys no longer opens it. Add each key again in Settings
- Without a security key, the authenticator code guards only QuietLedger's own unlock screen. Settings and the guide now say so

## 1.1.4

Security keys now need their PIN.

- Unlocking with a security key asks for the key's PIN as well as a touch. The ledger key is wrapped with the secret the key gives only after it checks its PIN, so a key without its PIN, or a device that pretends to be one, cannot open the ledger
- Keys added before 1.1.4 opened the ledger with a touch alone. They are removed the first time 1.1.4 opens the ledger, so add each key again in Settings. A key must have a PIN set
- A forgotten passphrase is replaced after unlocking with a key and its PIN. The separate PIN check from 1.1.3 is gone
- Keeping a key after a passphrase change or key removal asks for its PIN
- A saved payoff plan in a backup is limited to 100,000 records, and a backup may hold at most 64 MB once unpacked

## 1.1.3

Security fixes from a code review.

- The authenticator settings and recovery codes are sealed with the ledger's key. A vault file that was edited or swapped for an older copy is refused
- Each authenticator code works once. After 3 wrong codes each try waits longer, and 10 wrong codes lock the ledger again
- A new authenticator can only be set up after the current one is turned off with a code from it
- Changing the passphrase needs the current passphrase, or the security key's PIN when it is forgotten, even after a key unlock
- Removing a security key needs the passphrase
- Changing the passphrase or removing a key changes the key that encrypts the ledger. Each key to keep is touched once. An old vault file, an old passphrase or a removed key can no longer open the ledger
- Restore reads only the files chosen in its own dialogs, checks the ledger is open first and refuses oversized files before reading them
- Backups are limited to 100,000 records per list while they are read, and amounts above one trillion dollars or rates above 1,000% are refused
- Totals and the payoff plan no longer crash on extreme amounts or a debt whose interest is more than its payment
- Fidelity imports are limited to 5 MB, and an unusual character in the download time no longer crashes the import
- Price lookups use HTTPS only and never follow a redirect
- The Windows security key code checks the version and every pointer Windows returns
- The Windows build pins each GitHub Actions step to an exact commit

## 1.1.2

Security fixes.

- Tauri is updated to 2.13, which moves the Linux window toolkit to glib 0.22 and fixes GHSA-wrw7-89jp-8q8g
- On Linux the open and save dialogs are now the desktop's own file picker
- Salts and nonces for backups and the vault come straight from the system random generator in one step
- The developer tools no longer print figures from a backup. The backup check compares totals and prints only whether each one matches

## 1.1.1

Security update and a website link.

- The encrypted database library is updated to SQLCipher 4.20.0 with SQLite 3.54.1, which fixes CVE-2026-119375
- About in Settings has an Open the website button next to Open on GitHub
- GitHub checks the code with CodeQL on every change
- A test checks that a ledger made by 1.1.0 still opens

## 1.1.0

QuietLedger for Windows 11, with the same features as the Debian version.

- Windows setup that installs for your own user with no admin rights, and an MSI that installs for all users
- Security keys on Windows go through the Windows security key service, so they work without admin rights. Windows shows its own window for the touch and asks for the key's PIN there
- The installers are built on GitHub Actions and listed in SHA256SUMS with the Debian package
- The installers are not code signed yet, so Windows may warn about an unknown publisher

## 1.0.0

First stable release, for Debian and Ubuntu.

- User guide in the app, under User guide in the sidebar
- Ledgers made by 0.1.0 and later keep opening, checked by a test with a vault from 0.2.1
- No pre-release note in the app, since this is a stable release
- The release has a SHA256SUMS file to check the download

## 0.2.2

- Unlock with a YubiKey or other FIDO2 security key. Add it in Settings with your passphrase and the key's PIN, then a touch opens the ledger with no passphrase. The authenticator code is still asked for when it is on
- Use my passphrase instead on the unlock screen for when the key is not with you
- After unlocking with a key you can set a new passphrase without the old one. Add a second key as a spare, and remove keys you no longer use
- The create ledger screen warns that a forgotten passphrase with no security key can only be recovered from your own backup, and shows a pre-release note on test and alpha builds
- Test builds always start on the key screen once a key is added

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
