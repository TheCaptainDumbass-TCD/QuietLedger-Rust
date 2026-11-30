use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api::{self, AppInfo, KeyInfo, TotpSetup};
use crate::common::{is_pre_release, Field, Modal, PRE_RELEASE_NOTE};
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
    let needs_key = move || ctx.auth.with(|a| a.needs_key);
    let keys = RwSignal::new(Vec::<KeyInfo>::new());
    let key_label = RwSignal::new(String::new());
    let key_pass = RwSignal::new(String::new());
    let key_pin = RwSignal::new(String::new());
    let on_windows = move || info.with(|i| i.platform.starts_with("windows"));
    let keep_pin = RwSignal::new(String::new());
    let keys_dropped = move || ctx.auth.with(|a| a.keys_dropped.clone());
    let removing = RwSignal::new(None::<KeyInfo>);
    let remove_pass = RwSignal::new(String::new());
    let to_keep = RwSignal::new(None::<Vec<KeyInfo>>);
    let kept = RwSignal::new(Vec::<String>::new());
    let done_note = RwSignal::new(String::new());
    let finish = move || {
        ctx.run("Changing the database key", api::finish_rotation(), move |list| {
            keys.set(list);
            to_keep.set(None);
            ctx.reload_auth();
            ctx.notice.set(Some(done_note.get_untracked()));
        });
    };
    let start_keep = move |list: Vec<KeyInfo>, note: &str| {
        done_note.set(note.to_string());
        kept.set(Vec::new());
        if list.is_empty() {
            finish();
        } else {
            to_keep.set(Some(list));
        }
    };
    spawn_local(async move {
        if let Ok(list) = api::security_keys().await {
            keys.set(list);
        }
    });
    let add_key = move |_| {
        let fut = api::add_security_key(key_pass.get_untracked(), key_label.get_untracked(), key_pin.get_untracked());
        ctx.run("Touch your security key each time it blinks. It needs three touches.", fut, move |added| {
            let spare = added.keys.len() == 1;
            keys.set(added.keys);
            key_label.set(String::new());
            key_pass.set(String::new());
            key_pin.set(String::new());
            if !added.recovery_codes.is_empty() {
                codes.set(Some(added.recovery_codes));
            }
            ctx.reload_auth();
            ctx.notice.set(Some(if spare {
                "Security key added. From now on, unlocking needs the passphrase and the key. Add a second key as a spare and keep it somewhere safe.".into()
            } else {
                "Security key added.".into()
            }));
        });
    };
    let remove_key = move |_| {
        let Some(k) = removing.get_untracked() else { return };
        ctx.run("Checking the passphrase", api::remove_security_key(k.credential_id, remove_pass.get_untracked()), move |list| {
            removing.set(None);
            remove_pass.set(String::new());
            start_keep(list, "Security key removed.");
        });
    };
    let keep_key = move |id: String| {
        ctx.run("Touch this key when it blinks.", api::keep_security_key(id.clone(), keep_pin.get_untracked()), move |_| {
            keep_pin.set(String::new());
            kept.update(|k| k.push(id));
        });
    };
    let cancel_keep = move |_| {
        to_keep.set(None);
        spawn_local(async move {
            let _ = api::cancel_rotation().await;
        });
    };
    let key_reason = move || {
        if key_pass.get().is_empty() {
            Some("Enter your passphrase first.".to_string())
        } else if !on_windows() && key_pin.get().is_empty() {
            Some("Enter the key's PIN. QuietLedger needs a key with a PIN set.".to_string())
        } else {
            None
        }
    };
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
        ctx.run("Making new recovery codes", api::recovery_regenerate(code.get_untracked(), key_pass.get_untracked()), move |list| {
            code.set(String::new());
            key_pass.set(String::new());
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
        let fut = api::change_passphrase(current.get_untracked(), new.get_untracked(), confirm.get_untracked());
        ctx.run("Checking the passphrase", fut, move |list| {
            current.set(String::new());
            new.set(String::new());
            confirm.set(String::new());
            start_keep(list, "Passphrase changed.");
        });
    };
    let code_missing = move || code.get().trim().is_empty();

    view! {
        <h1>"Settings"</h1>
        <div class="grid-2">
            <div class="card">
                <h2>"Authenticator app"</h2>
                <Show when=has_totp fallback=move || view! {
                    <p class="muted small">"Ask for a 6 digit code from an authenticator app after unlocking. You get 8 recovery codes in case you lose the phone."</p>
                    <Show when=move || !needs_key()>
                        <p class="notice small">"Without a security key, the code guards only QuietLedger's own unlock screen. Anyone with your passphrase and a copy of the data folder can read the ledger without it. Add a security key so the passphrase alone opens nothing."</p>
                    </Show>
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
                <p class="muted small">"With a YubiKey or other FIDO2 key added, unlocking needs the passphrase and the key with its PIN, so the passphrase alone opens nothing, even outside QuietLedger. The key must have a PIN set. Adding the first key changes the database key and gives you 8 recovery codes. A code and the passphrase replace a lost key. A code and a key replace a forgotten passphrase. Add a second key as a spare."</p>
                <p class="notice small">"If you lose the passphrase and every recovery code, or every key and every recovery code, only a restore from your own backup gets your data back."</p>
                {move || keys_dropped().map(|note| view! { <p class="notice small">{note}</p> })}
                <Show when=move || !keys.with(|k| k.is_empty())>
                    <table class="table">
                        <For each=move || keys.get() key=|k| (k.credential_id.clone(), k.label.clone()) let:k>
                            <tr>
                                <td>{k.label.clone()}</td>
                                <td class="right">
                                    <button class="btn small danger" disabled=move || ctx.busy.get().is_some()
                                        on:click={let k = k.clone(); move |_| { remove_pass.set(String::new()); removing.set(Some(k.clone())) }}>"Remove"</button>
                                </td>
                            </tr>
                        </For>
                    </table>
                </Show>
                <Field label="Name" value=key_label placeholder="YubiKey 5" />
                <input class="input" type="password" placeholder="Your passphrase" prop:value=move || key_pass.get() on:input=move |ev| key_pass.set(event_target_value(&ev)) />
                <Show when=move || !on_windows() fallback=|| view! {
                    <p class="muted small">"Windows shows its own window for the touch and asks for the key's PIN there. The key needs a PIN set."</p>
                }>
                    <input class="input" type="password" placeholder="Key PIN" prop:value=move || key_pin.get() on:input=move |ev| key_pin.set(event_target_value(&ev)) />
                </Show>
                <div class="toolbar">
                    <button class="btn primary" on:click=add_key disabled=move || key_reason().is_some() || ctx.busy.get().is_some()
                        title=move || key_reason().unwrap_or_default()>"Add security key"</button>
                    <Show when=move || needs_key() && !has_totp()>
                        <button class="btn" on:click=regenerate disabled=move || key_pass.get().is_empty() || ctx.busy.get().is_some()
                            title=move || if key_pass.get().is_empty() { "Enter your passphrase first." } else { "" }>"New recovery codes"</button>
                    </Show>
                </div>
                <Show when=needs_key>
                    <p class="muted small">{move || format!("{} recovery codes left.", ctx.auth.with(|a| a.recovery_codes_left))}</p>
                </Show>
            </div>
            <div class="card">
                <h2>"Change passphrase"</h2>
                <input class="input" type="password" placeholder="Current passphrase" prop:value=move || current.get() on:input=move |ev| current.set(event_target_value(&ev)) />
                <p class="muted small">"Forgot it? Lock, then choose I forgot my passphrase. That needs a security key and a recovery code."</p>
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
                    <tr><td>"Website"</td><td class="mono small">{move || info.get().website}</td></tr>
                </table>
                <div class="toolbar">
                    <button class="btn" on:click=move |_| ctx.run("Opening the browser", api::open_source_page(), |_| ())>"Open on GitHub"</button>
                    <button class="btn" on:click=move |_| ctx.run("Opening the browser", api::open_website(), |_| ())>"Open the website"</button>
                </div>
                <p class="muted small">"QuietLedger connects to nothing unless online prices are on. Your data stays in the data folder, encrypted."</p>
                <Show when=move || info.with(|i| is_pre_release(&i.version))>
                    <p class="notice small">{PRE_RELEASE_NOTE}</p>
                </Show>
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
        {move || removing.get().map(|k| view! {
            <Modal title=format!("Remove {}", k.label)>
                <p class="small">"Enter your passphrase to remove this key. The database key changes, so this key and any old copy of the vault file stop working. You then touch each other key you want to keep."</p>
                <Show when=move || keys.with(|k| k.len() == 1)>
                    <p class="notice small">"This is your last key. After it is removed, the passphrase alone opens the ledger again."</p>
                </Show>
                <input class="input" type="password" placeholder="Your passphrase" prop:value=move || remove_pass.get() on:input=move |ev| remove_pass.set(event_target_value(&ev)) />
                <div class="modal-actions">
                    <button class="btn" on:click=move |_| removing.set(None)>"Cancel"</button>
                    <button class="btn danger" on:click=remove_key disabled=move || remove_pass.get().is_empty() || ctx.busy.get().is_some()
                        title=move || if remove_pass.get().is_empty() { "Enter your passphrase first." } else { "" }>"Remove"</button>
                </div>
            </Modal>
        })}
        {move || to_keep.get().map(|list| view! {
            <Modal title="Keep your security keys".into()>
                <p class="small">"The database key is about to change. Touch each key you want to keep using. Any key you skip is removed and has to be added again."</p>
                <Show when=move || !on_windows() fallback=|| view! {
                    <p class="muted small">"Windows asks for each key's PIN in its own window."</p>
                }>
                    <input class="input" type="password" placeholder="PIN of the key you touch next" prop:value=move || keep_pin.get() on:input=move |ev| keep_pin.set(event_target_value(&ev)) />
                </Show>
                <table class="table">
                    {list.into_iter().map(|k| {
                        let id = k.credential_id.clone();
                        let is_kept = move || kept.with(|v| v.contains(&id));
                        let id = k.credential_id.clone();
                        view! {
                            <tr>
                                <td>{k.label.clone()}</td>
                                <td class="right">
                                    <Show when=is_kept fallback=move || {
                                        let id = id.clone();
                                        view! {
                                            <button class="btn small"
                                                disabled=move || ctx.busy.get().is_some() || (!on_windows() && keep_pin.get().is_empty())
                                                title=move || if !on_windows() && keep_pin.get().is_empty() { "Enter the key's PIN first." } else { "" }
                                                on:click=move |_| keep_key(id.clone())>"Touch to keep"</button>
                                        }
                                    }>
                                        <span class="ok small">"Kept"</span>
                                    </Show>
                                </td>
                            </tr>
                        }
                    }).collect_view()}
                </table>
                <div class="modal-actions">
                    <button class="btn" on:click=cancel_keep disabled=move || ctx.busy.get().is_some()>"Cancel"</button>
                    <button class="btn primary" on:click=move |_| finish() disabled=move || ctx.busy.get().is_some()
                        title="Keys you did not touch are removed.">"Finish"</button>
                </div>
            </Modal>
        })}
        {move || codes.get().map(|list| view! {
            <Modal title="Recovery codes".into()>
                <p class="small">"Each code works once in place of an authenticator code. With a security key added, a code and the passphrase replace a lost key, and a code and a key replace a forgotten passphrase. Any older codes no longer work. Write them down or print them now. They will not be shown again."</p>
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
