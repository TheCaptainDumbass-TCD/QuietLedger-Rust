# Contributing to QuietLedger

Read this before changing code.

## Project

QuietLedger is a standalone personal finance desktop app for Debian 13 and Ubuntu, with Windows to follow. It runs entirely on the local machine with no external server. It brings the QuietLedger Android app to the desktop and opens its backup files.

- Author and maintainer: Dennis Ayotte <dennis@thecaptaindumbass.com>
- License: GPL-3.0-or-later
- Package name: `quietledger`, app ID `dev.quietwire.quietledger`
- Stack: Tauri 2 desktop shell, Leptos (Rust/WebAssembly) UI, SQLCipher encrypted SQLite storage

## Ground rules

- Real financial data never goes in a repository. Tests and samples use made up figures only.
- Never print a private key, passphrase or backup contents to a terminal or log.
- Open no listening port. Connect out only to the price hosts in `crates/ql-core/src/online.rs`, only after the user allows online prices, and send nothing but the symbol.
- Ask before every outbound or destructive action. Never assume the user agrees.
- The backup format is shared with the Android app. Never change it without changing both.

## UI rules

- A button with nothing to do is disabled, grayed out and has a tooltip that says why.
- Destructive actions need typed confirmation.
- Money is never shown from a floating point value. Amounts are whole cents.
- Every change must look right in both light and dark themes.

## Writing rules

These apply to docs, UI text, commit messages, changelog entries and package metadata.

- No em dashes or en dashes. Use commas, colons or separate sentences.
- No Oxford commas: write "A, B and C".
- American spelling: color, labeled, gray.
- Plain words and short sentences. User facing text says what will happen and why.

## Layout

| Crate | Purpose |
|---|---|
| `ql-core` | Money, frequencies, categories, backup schema, payoff projection and ledger totals |
| `ql-backup` | Reads and writes `.qlbk` backups, passphrase (format 1) and sealed (format 2) |
| `ql-store` | SQLCipher storage, migrations, import and export |
| `ql-auth` | Vault file with the wrapped database key, authenticator app codes and recovery codes |
| `ql-import` | Fidelity positions CSV import |
| `ql-quotes` | Delayed metal and security prices from the allowed price hosts |
| `quietledger` | Tauri 2 desktop shell and commands |
| `ql-ui` | Leptos user interface |

## Build and test

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
cargo check -p ql-ui --target wasm32-unknown-unknown
cd crates/quietledger && cargo tauri build
```

The package is written to `target/release/bundle/deb/`.

`tauri-plugin-dialog` is built with only its `xdg-portal` feature, so on Linux the open and save dialogs are the desktop's own file picker. Its default `gtk3` feature still pulls in GTK 0.18, which cannot be linked next to the GTK 0.19 that Tauri 2.13 uses.

Test builds can skip the passphrase screen. Build them with the script, which turns on the `dev-unlock` feature:

```sh
./scripts/build-test-deb.sh
```

Each test build gets its own version, such as `0.2.0-dev.202611281600`, so `sudo apt install` upgrades the last one in place. The next release sorts above every test build and replaces it.

The unlock screen in a test build has a Remember on this test build checkbox, checked by default. After a successful unlock it saves the passphrase to `~/.config/dev.quietwire.quietledger/dev-passphrase` with mode 600 and reads it back. On the next launch the app unlocks from that file. It refuses the file if other users can read it. Delete the file to be asked again. An authenticator code is still asked for. The app shows an amber test build banner. Never release a package built with this feature. Release builds and tags are always built without it.

## Database

SQLCipher with `user_version` migrations in `crates/ql-store/src/migrations`. Add a new numbered file and list it in `MIGRATIONS`. Never edit a migration that has shipped. QuietLedger refuses a database newer than it understands.

## A test must be able to fail

Reintroduce the bug and watch the test fail before trusting it. Catch the specific error a refusal should raise, never any error.

## Releases

Semantic versioning, 0.x until the first public release, which will be 1.0.0. Every release gets a new version and a tag.

1. Bump `version` in the root `Cargo.toml`.
2. Add a section to `CHANGELOG.md`.
3. Add a `<release>` entry to `crates/quietledger/dev.quietwire.quietledger.metainfo.xml`.
4. Run the tests, clippy and the WebAssembly check.
5. Commit, create an annotated tag `vX.Y.Z` and build the `.deb`.
6. Push `main` and the tag, then confirm both on the remote.
