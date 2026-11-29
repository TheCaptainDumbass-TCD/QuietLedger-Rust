use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api;
use crate::common::Check;
use crate::theme::{Theme, ThemeSwitcher};
use crate::Ctx;

const MIN_PASSPHRASE: usize = 10;

#[component]
pub fn LockScreen(theme: RwSignal<Theme>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let pass = RwSignal::new(String::new());
    let confirm = RwSignal::new(String::new());
    let code = RwSignal::new(String::new());
    let working = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let remember = RwSignal::new(true);
    let dev_build = move || ctx.auth.with(|a| a.dev_build);
    let exists = move || ctx.auth.with(|a| a.ledger_exists);
    let wants_code = move || ctx.auth.with(|a| a.state == "code");

    let submit = move || {
        if working.get_untracked() {
            return;
        }
        working.set(true);
        error.set(None);
        let p = pass.get_untracked();
        let c = confirm.get_untracked();
        let k = code.get_untracked();
        let step = (exists(), wants_code());
        let keep = dev_build() && remember.get_untracked();
        spawn_local(async move {
            let out = match step {
                (false, _) => api::create_ledger(p, c).await.map(|_| ()),
                (true, false) => api::unlock(p, keep).await.map(|_| ()),
                (true, true) => api::verify_code(k).await.map(|_| ()),
            };
            working.set(false);
            match out {
                Ok(()) => {
                    pass.set(String::new());
                    confirm.set(String::new());
                    code.set(String::new());
                    ctx.reload_auth();
                }
                Err(e) => error.set(Some(e)),
            }
        });
    };

    let create_reason = move || {
        let p = pass.get();
        if p.chars().count() < MIN_PASSPHRASE {
            Some(format!("Use at least {MIN_PASSPHRASE} characters."))
        } else if p != confirm.get() {
            Some("The two passphrases do not match.".to_string())
        } else {
            None
        }
    };
    let blocked = move || {
        working.get()
            || if !exists() {
                create_reason().is_some()
            } else if wants_code() {
                code.get().trim().is_empty()
            } else {
                pass.get().is_empty()
            }
    };
    let title = move || {
        if !exists() {
            "Create your ledger"
        } else if wants_code() {
            "Enter your code"
        } else {
            "Unlock QuietLedger"
        }
    };

    view! {
        <div class="lock">
            <form class="card lock-card" on:submit=move |ev| { ev.prevent_default(); submit(); }>
                <div class="brand">"QuietLedger"</div>
                <h1>{title}</h1>
                <Show when=move || !exists()>
                    <p class="muted small">
                        "Your ledger is encrypted on this computer with a key protected by this passphrase. "
                        "There is no way to recover it if you forget the passphrase, so keep a copy somewhere safe."
                    </p>
                </Show>
                <Show when=move || !wants_code() fallback=move || view! {
                    <p class="muted small">"Enter the 6 digit code from your authenticator app, or one of your recovery codes."</p>
                    <input class="input" autofocus autocomplete="one-time-code" placeholder="123456"
                        prop:value=move || code.get() on:input=move |ev| code.set(event_target_value(&ev)) />
                }>
                    <input class="input" type="password" autofocus placeholder="Passphrase"
                        prop:value=move || pass.get() on:input=move |ev| pass.set(event_target_value(&ev)) />
                    <Show when=move || !exists()>
                        <input class="input" type="password" placeholder="Type it again"
                            prop:value=move || confirm.get() on:input=move |ev| confirm.set(event_target_value(&ev)) />
                    </Show>
                </Show>
                <Show when=move || exists() && !wants_code() && dev_build()>
                    <Check label="Remember on this test build" value=remember />
                    <p class="muted small">"Test build. With Remember checked, the next launch skips this screen. Release builds always ask."</p>
                </Show>
                {move || error.get().or_else(|| ctx.error.get()).map(|e| view! { <p class="error">{e}</p> })}
                <button class="btn primary" type="submit" disabled=blocked
                    title=move || if exists() { String::new() } else { create_reason().unwrap_or_default() }>
                    {move || if working.get() { "Working" } else if exists() { "Unlock" } else { "Create ledger" }}
                </button>
                <div class="lock-footer"><ThemeSwitcher theme=theme /></div>
            </form>
        </div>
    }
}
