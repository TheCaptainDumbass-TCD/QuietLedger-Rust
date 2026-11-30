use leptos::prelude::*;

fn section(title: &'static str, items: &'static [&'static str]) -> impl IntoView {
    view! {
        <div class="card guide">
            <h2>{title}</h2>
            <ul>{items.iter().map(|i| view! { <li>{*i}</li> }).collect_view()}</ul>
        </div>
    }
}

const START: &[&str] = &[
    "QuietLedger keeps your ledger in one encrypted file on this computer. It has no account, no cloud and no bank logins.",
    "The first time it opens, choose a passphrase of at least 10 characters. It encrypts the ledger and is asked for each time the app opens.",
    "There is no way to reset a forgotten passphrase unless you have added a security key. If you forget the passphrase and lose every key, only a restore from your own backup gets your data back.",
    "Make a backup on Import and export after your first changes and keep a copy off this computer.",
    "To try the app with made-up data, open samples/demo-ledger.qlbk from the source code on Import and export. Its passphrase is quietledger-demo.",
];

const UNLOCK: &[&str] = &[
    "Passphrase: with no security key added, type the passphrase and click Unlock.",
    "Security key: add a YubiKey or other FIDO2 key in Settings with your passphrase and the key's PIN, then touch it twice when it blinks. The key must have a PIN set. On Windows, Windows shows its own window for the touch and asks for the key's PIN there. After that the app asks for the key's PIN and a touch when it opens.",
    "Keys added before 1.1.4 opened the ledger with a touch alone. 1.1.4 removes them the first time it opens, so add each key again in Settings.",
    "Spare key: add a second key the same way and keep it somewhere safe. Either key opens the ledger. Only one key can be plugged in while you add one.",
    "Use my passphrase instead: on the unlock screen, for when the key is not with you. The passphrase always keeps working.",
    "Forgot the passphrase: unlock with your key and its PIN, then set a new one in Settings under Change passphrase. The old one is not needed after a key unlock.",
    "Changing the passphrase or removing a key changes the key that encrypts the ledger. Touch each security key you want to keep when asked. Any key you skip is removed. An old copy of the vault file stops working.",
    "Authenticator app: turn it on in Settings and scan the code. After the passphrase or the key, the app asks for the 6 digit code. Each code works once. After a few wrong codes each try waits longer, and 10 wrong codes lock the ledger again.",
    "To change to a new authenticator, turn the current one off with a code from it, then set up the new one.",
    "Recovery codes: you get 8 when you turn on the authenticator. Each one replaces a code once if you lose your phone. Save them in your password manager or print them.",
    "Lock: the Lock button at the bottom of the sidebar closes the ledger right away.",
];

const SCREENS: &[&str] = &[
    "Overview: net worth, monthly bills, debts, savings and how long the emergency fund lasts.",
    "Debts: each card, loan or mortgage with its balance, APR, minimum payment and scheduled payment. Mark a debt paid off and closed when it is done.",
    "Payoff plan: pays the smallest balance first. Interest is added each month before the payment. Add an extra monthly amount and click Recalculate to see the new debt free date. With rolling over, a cleared debt's payment moves to the next one.",
    "Recurring expenses: bills grouped into Always needed and Can go away, with blocks for housing, utilities, auto, insurance and health, services, subscriptions, credit cards and loans. Each block shows a monthly total.",
    "Savings: each account with its institution, purpose, APY and goal.",
    "Emergency fund: how many months your savings cover your debt payments and bills, with targets for 1, 3 and 6 months.",
    "Investments: positions imported from Fidelity.",
    "Precious metals: gold, silver, platinum and palladium purchases with vendor, weight, quantity and price. Set a spot price by hand or use Refresh prices. Without a spot price, metals count at what you paid.",
];

const BACKUPS: &[&str] = &[
    "Export a backup: Import and export writes everything to one encrypted file under a backup passphrase. Anyone with the file and that passphrase can read your ledger, so use a strong one.",
    "Open a backup: choose the file and enter its passphrase. You see what is in it before anything changes. Restoring replaces everything in your ledger, so you type REPLACE to confirm.",
    "Phone backups: backups from the QuietLedger Android app open the same way. A sealed automatic backup also needs the server's private key file. The key is only read to open the backup and is not saved.",
    "Fidelity: in Fidelity, open Positions and choose Download. On Investments, import that CSV file. Each account in the file replaces what is stored for that account, and other accounts are left alone.",
];

const PRIVACY: &[&str] = &[
    "QuietLedger connects to nothing unless you turn on online prices. It asks the first time you click Refresh prices, and you can change it in Settings.",
    "With online prices on, it fetches delayed prices from api.gold-api.com for metals and query1.finance.yahoo.com for stocks and funds. Only the metal or ticker symbol is sent.",
    "The ledger stays encrypted in the data folder shown in Settings. Back it up yourself. Nothing is copied anywhere else.",
];

#[component]
pub fn Guide() -> impl IntoView {
    view! {
        <h1>"User guide"</h1>
        <p class="muted">"How QuietLedger works and how to keep your data safe."</p>
        {section("Getting started", START)}
        {section("Unlocking", UNLOCK)}
        {section("Screens", SCREENS)}
        {section("Backups and imports", BACKUPS)}
        {section("Prices and privacy", PRIVACY)}
    }
}
