use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api::{self, AppInfo, TotpSetup};
use crate::common::Modal;
use crate::Ctx;

const MIN_PASSPHRASE: usize = 10;

#[component]
pub fn Settings() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let info = expect_context::<RwSignal<AppInfo>>();
    let setup = RwSignal::new(None::<TotpSetup>);
    let code = RwSignal::new(String::new());
    let codes = RwSignal::new(None::<Vec<String>>);
    let codes_status = RwSignal::new(None::<Result<String, String>>);
    let current = RwSignal::new(String::new());
    let new = RwSignal::new(String::new());
    let confirm = RwSignal::new(String::new());
    let has_totp = move || ctx.auth.with(|a| a.has_totp);
    let online = move || ctx.data.with(|d| d.as_ref().and_then(|d| d.online_prices));

    let begin = move |_| {
        spawn_local(async move {
            match api::totp_begin().await {
                Ok(s) => {
                    code.set(String::new());
                    setup.set(Some(s));
                }
                Err(e) => ctx.error.set(Some(e)),
            }
        });
    };
    let enable = move |_| {
        let Some(s) = setup.get_untracked() else { return };
        ctx.run("Checking the code", api::totp_enable(s.secret, code.get_untracked()), move |list| {
            setup.set(None);
            code.set(String::new());
            codes.set(Some(list));
            ctx.reload_auth();
        });
    };
    let disable = move |_| {
        ctx.run("Turning off the authenticator", api::totp_disable(code.get_untracked()), move |_| {
            code.set(String::new());
            ctx.reload_auth();
            ctx.notice.set(Some("The authenticator app is no longer needed to unlock.".into()));
        });
    };
    let regenerate = move |_| {
        ctx.run("Making new recovery codes", api::recovery_regenerate(code.get_untracked()), move |list| {
            code.set(String::new());
            codes.set(Some(list));
            ctx.reload_auth();
        });
    };
    let pass_reason = move || {
        if current.get().is_empty() {
            Some("Enter your current passphrase.".to_string())
        } else if new.get().chars().count() < MIN_PASSPHRASE {
            Some(format!("Use at least {MIN_PASSPHRASE} characters."))
        } else if new.get() != confirm.get() {
            Some("The two new passphrases do not match.".into())
        } else {
            None
        }
    };
    let change = move |_| {
        ctx.run("Changing the passphrase", api::change_passphrase(current.get_untracked(), new.get_untracked(), confirm.get_untracked()), move |_| {
            current.set(String::new());
            new.set(String::new());
            confirm.set(String::new());
            ctx.notice.set(Some("Passphrase changed.".into()));
        });
    };
    let code_missing = move || code.get().trim().is_empty();

    view! {
        <h1>"Settings"</h1>
        <div class="grid-2">
            <div class="card">
                <h2>"Authenticator app"</h2>
                <Show when=has_totp fallback=move || view! {
                    <p class="muted small">"Ask for a 6 digit code from an authenticator app after your passphrase. You get 8 recovery codes in case you lose the phone."</p>
                    <button class="btn primary" on:click=begin>"Set up"</button>
                }>
                    <p>{move || format!("On. {} recovery codes left.", ctx.auth.with(|a| a.recovery_codes_left))}</p>
                    <input class="input" placeholder="Current code" prop:value=move || code.get() on:input=move |ev| code.set(event_target_value(&ev)) />
                    <div class="toolbar">
                        <button class="btn" on:click=regenerate disabled=code_missing
                            title=move || if code_missing() { "Enter a current code first." } else { "" }>"New recovery codes"</button>
                        <button class="btn danger" on:click=disable disabled=code_missing
                            title=move || if code_missing() { "Enter a current code first." } else { "" }>"Turn off"</button>
                    </div>
                </Show>
            </div>
            <div class="card">
                <h2>"Security key"</h2>
                <p class="muted small">"A YubiKey or other FIDO2 key will be able to help unlock the ledger, so the passphrase alone is not enough."</p>
                <button class="btn" disabled title="Security keys are coming in a later version.">"Add security key"</button>
            </div>
            <div class="card">
                <h2>"Change passphrase"</h2>
                <input class="input" type="password" placeholder="Current passphrase" prop:value=move || current.get() on:input=move |ev| current.set(event_target_value(&ev)) />
                <input class="input" type="password" placeholder="New passphrase" prop:value=move || new.get() on:input=move |ev| new.set(event_target_value(&ev)) />
                <input class="input" type="password" placeholder="Type it again" prop:value=move || confirm.get() on:input=move |ev| confirm.set(event_target_value(&ev)) />
                <div class="toolbar">
                    <button class="btn primary" on:click=change disabled=move || pass_reason().is_some() || ctx.busy.get().is_some()
                        title=move || pass_reason().unwrap_or_default()>"Change"</button>
                </div>
            </div>
            <div class="card">
                <h2>"Online prices"</h2>
                <p class="muted">{move || match online() {
                    Some(true) => "On. Refresh prices on Precious metals and Investments fetches delayed prices.",
                    Some(false) => "Off. QuietLedger does not connect to any price site.",
                    None => "Not set yet. QuietLedger asks the first time you use Refresh prices.",
                }}</p>
                <p class="muted small">{format!("Sites used: {} for metals and {} for stocks and funds.", ql_core::online::METAL_PRICE_HOST, ql_core::online::SECURITY_PRICE_HOST)}</p>
                <button class="btn" disabled=move || ctx.busy.get().is_some()
                    on:click=move |_| { let allow = online() != Some(true); ctx.run("Saving", api::set_online_prices(allow), |_| ()) }>
                    {move || if online() == Some(true) { "Turn off" } else { "Turn on" }}</button>
            </div>
            <div class="card">
                <h2>"About"</h2>
                <table class="table">
                    <tr><td>"Version"</td><td>{move || info.get().version}</td></tr>
                    <tr><td>"Build"</td><td class="mono">{move || info.get().commit}</td></tr>
                    <tr><td>"Platform"</td><td>{move || info.get().platform}</td></tr>
                    <tr><td>"Data folder"</td><td class="mono small">{move || info.get().data_dir}</td></tr>
                    <tr><td>"License"</td><td>"GPL-3.0-or-later"</td></tr>
                    <tr><td>"Source code"</td><td class="mono small">{move || info.get().source}</td></tr>
                </table>
                <div class="toolbar">
                    <button class="btn" on:click=move |_| ctx.run("Opening the browser", api::open_source_page(), |_| ())>"Open on GitHub"</button>
                </div>
                <p class="muted small">"QuietLedger connects to nothing unless online prices are on. Your data stays in the data folder, encrypted."</p>
            </div>
        </div>
        {move || setup.get().map(|s| view! {
            <Modal title="Set up an authenticator app".into()>
                <p class="small">"Scan this with your authenticator app, or type the setup key into it."</p>
                <div class="qr" inner_html=s.qr_svg.clone()></div>
                <p class="mono fingerprint">{s.secret.clone()}</p>
                <input class="input" placeholder="Code from the app" prop:value=move || code.get() on:input=move |ev| code.set(event_target_value(&ev)) />
                <div class="modal-actions">
                    <button class="btn" on:click=move |_| setup.set(None)>"Cancel"</button>
                    <button class="btn primary" on:click=enable disabled=code_missing
                        title=move || if code_missing() { "Enter the code the app shows." } else { "" }>"Turn on"</button>
                </div>
            </Modal>
        })}
        {move || codes.get().map(|list| view! {
            <Modal title="Recovery codes".into()>
                <p class="small">"Each code unlocks the ledger once if you lose your authenticator. Write them down or print them now. They will not be shown again."</p>
                <div class="codes mono">{list.clone().into_iter().map(|c| view! { <span>{c}</span> }).collect_view()}</div>
                <p class="muted small">"You can paste them into a note in your password manager or authenticator app. Clipboard history apps may keep a copy, so clear it afterward."</p>
                {move || codes_status.get().map(|r| match r {
                    Ok(m) => view! { <p class="ok small">{m}</p> }.into_any(),
                    Err(e) => view! { <p class="error">{e}</p> }.into_any(),
                })}
                <div class="modal-actions">
                    <button class="btn" on:click={
                        let list = list.clone();
                        move |_| {
                            let list = list.clone();
                            spawn_local(async move {
                                codes_status.set(Some(api::copy_recovery_codes(list).await.map(|_| "Copied.".to_string())));
                            });
                        }
                    }>"Copy"</button>
                    <button class="btn" on:click={
                        let list = list.clone();
                        move |_| {
                            let list = list.clone();
                            spawn_local(async move {
                                match api::save_recovery_codes(list).await {
                                    Ok(Some(path)) => codes_status.set(Some(Ok(format!("Saved to {path}")))),
                                    Ok(None) => {}
                                    Err(e) => codes_status.set(Some(Err(e))),
                                }
                            });
                        }
                    }>"Save as text file"</button>
                    <button class="btn primary" on:click=move |_| { codes_status.set(None); codes.set(None) }>"I saved them"</button>
                </div>
            </Modal>
        })}
    }
}
