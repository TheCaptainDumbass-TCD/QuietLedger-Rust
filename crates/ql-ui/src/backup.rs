use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api::{self, BackupPreview, PickedBackup};
use crate::common::Modal;
use crate::fmt::{date, money};
use crate::Ctx;

const MIN_BACKUP_PASSPHRASE: usize = 10;
const REPLACE_WORD: &str = "REPLACE";

#[component]
pub fn Backup() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let path = RwSignal::new(None::<PickedBackup>);
    let key_path = RwSignal::new(None::<String>);
    let sealed = move || path.get().is_some_and(|p| p.sealed);
    let open_pass = RwSignal::new(String::new());
    let preview = RwSignal::new(None::<BackupPreview>);
    let typed = RwSignal::new(String::new());
    let export_pass = RwSignal::new(String::new());
    let export_confirm = RwSignal::new(String::new());

    let choose = move |_| {
        spawn_local(async move {
            match api::pick_backup().await {
                Ok(Some(p)) => path.set(Some(p)),
                Ok(None) => {}
                Err(e) => ctx.error.set(Some(e)),
            }
        });
    };
    let choose_key = move |_| {
        spawn_local(async move {
            match api::pick_server_key().await {
                Ok(Some(k)) => key_path.set(Some(k)),
                Ok(None) => {}
                Err(e) => ctx.error.set(Some(e)),
            }
        });
    };
    let open = move |_| {
        let Some(p) = path.get_untracked() else { return };
        let (pass, key) = if p.sealed {
            (String::new(), key_path.get_untracked())
        } else {
            (open_pass.get_untracked(), None)
        };
        ctx.busy.set(Some("Decrypting the backup. This takes a few seconds.".into()));
        ctx.error.set(None);
        spawn_local(async move {
            let out = api::open_backup(p.path, pass, key).await;
            ctx.busy.set(None);
            match out {
                Ok(p) => {
                    typed.set(String::new());
                    preview.set(Some(p));
                }
                Err(e) => ctx.error.set(Some(e)),
            }
        });
    };
    let open_reason = move || {
        if ctx.busy.get().is_some() {
            Some("Wait for the current task to finish.")
        } else if path.get().is_none() {
            Some("Choose a backup file first.")
        } else if sealed() {
            key_path.get().is_none().then_some("This backup is sealed. Choose the server key file first.")
        } else if open_pass.get().is_empty() {
            Some("Enter the passphrase the backup was made with.")
        } else {
            None
        }
    };
    let export_reason = move || {
        let p = export_pass.get();
        if ctx.busy.get().is_some() {
            Some("Wait for the current task to finish.".to_string())
        } else if p.chars().count() < MIN_BACKUP_PASSPHRASE {
            Some(format!("Use at least {MIN_BACKUP_PASSPHRASE} characters."))
        } else if p != export_confirm.get() {
            Some("The two passphrases do not match.".into())
        } else {
            None
        }
    };
    let export = move |_| {
        let (p, c) = (export_pass.get_untracked(), export_confirm.get_untracked());
        ctx.run("Writing the backup", api::export_backup(p, c), move |saved| {
            if let Some(path) = saved {
                export_pass.set(String::new());
                export_confirm.set(String::new());
                ctx.notice.set(Some(format!("Backup saved and checked: {path}")));
            }
        });
    };

    view! {
        <h1>"Import and export"</h1>
        <div class="grid-2">
            <div class="card">
                <h2>"Open a backup"</h2>
                <p class="muted small">"Opens a passphrase backup made with Back up, Export on the phone or with Export here, or an automatic phone backup sealed to your server's key. You see what is in it before anything changes."</p>
                <div class="toolbar">
                    <button class="btn" on:click=choose>"Choose file"</button>
                    <span class="mono small">{move || path.get().map(|p| p.path).unwrap_or_else(|| "No file chosen".into())}</span>
                </div>
                {move || if sealed() {
                    view! {
                        <p class="small">"This is a sealed automatic backup. Choose the server's private key file to open it. The key is read only to open this backup and is not saved."</p>
                        <div class="toolbar">
                            <button class="btn" on:click=choose_key>"Choose key file"</button>
                            <span class="mono small">{move || key_path.get().unwrap_or_else(|| "No key chosen".into())}</span>
                        </div>
                    }.into_any()
                } else {
                    view! {
                        <input class="input" type="password" placeholder="Backup passphrase"
                            prop:value=move || open_pass.get() on:input=move |ev| open_pass.set(event_target_value(&ev)) />
                    }.into_any()
                }}
                <div class="toolbar">
                    <button class="btn primary" on:click=open disabled=move || open_reason().is_some()
                        title=move || open_reason().unwrap_or_default()>"Open"</button>
                </div>
            </div>
            <div class="card">
                <h2>"Export a backup"</h2>
                <p class="muted small">"Writes everything to one encrypted file the phone app can restore. Anyone with the file and the passphrase can read your ledger."</p>
                <input class="input" type="password" placeholder="New backup passphrase"
                    prop:value=move || export_pass.get() on:input=move |ev| export_pass.set(event_target_value(&ev)) />
                <input class="input" type="password" placeholder="Type it again"
                    prop:value=move || export_confirm.get() on:input=move |ev| export_confirm.set(event_target_value(&ev)) />
                <div class="toolbar">
                    <button class="btn primary" on:click=export disabled=move || export_reason().is_some()
                        title=move || export_reason().unwrap_or_default()>"Export"</button>
                </div>
            </div>
        </div>
        {move || preview.get().map(|p| {
            let replaces = p.replaces_existing;
            let ready = move || !replaces || typed.get().trim() == REPLACE_WORD;
            view! {
                <Modal title="Restore this backup".into()>
                    <p>{format!("Made {} by QuietLedger {}{}.", date(p.exported_at), p.app_version, if p.from_phone { " on the phone" } else { "" })}</p>
                    <table class="table">
                        <tr><td>"Debts"</td><td class="num">{p.debts}</td><td class="num">{money(p.totals.total_owed)}</td></tr>
                        <tr><td>"Recurring expenses"</td><td class="num">{p.expenses}</td><td class="num">{format!("{} a month", money(p.totals.monthly_expenses))}</td></tr>
                        <tr><td>"Savings accounts"</td><td class="num">{p.savings}</td><td class="num">{money(p.totals.total_savings)}</td></tr>
                        <tr><td>"Holdings"</td><td class="num">{p.holdings}</td><td class="num">{money(p.totals.total_investments)}</td></tr>
                        <tr><td>"Metal purchases"</td><td class="num">{p.metal_lots}</td><td class="num">{money(p.totals.metals_value)}</td></tr>
                        <tr><td>"Balance history"</td><td class="num">{p.balance_changes}</td><td></td></tr>
                        <tr class="total"><td>"Net worth"</td><td></td><td class="num">{money(p.totals.net_worth)}</td></tr>
                    </table>
                    {replaces.then(|| view! {
                        <p class="warn">"This replaces everything currently in your ledger. Type "<strong>{REPLACE_WORD}</strong>" to confirm."</p>
                        <input class="input" prop:value=move || typed.get() on:input=move |ev| typed.set(event_target_value(&ev)) />
                    })}
                    <div class="modal-actions">
                        <button class="btn" on:click=move |_| preview.set(None)>"Cancel"</button>
                        <button class=if replaces { "btn danger" } else { "btn primary" } disabled=move || !ready()
                            title=move || if ready() { String::new() } else { format!("Type {REPLACE_WORD} to enable this.") }
                            on:click=move |_| ctx.run("Restoring", api::commit_restore(typed.get_untracked()), move |_| {
                                preview.set(None);
                                path.set(None);
                                key_path.set(None);
                                open_pass.set(String::new());
                                ctx.notice.set(Some("Backup restored.".into()));
                            })>"Restore"</button>
                    </div>
                </Modal>
            }
        })}
    }
}
