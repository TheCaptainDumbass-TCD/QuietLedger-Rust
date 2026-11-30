use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api;
use crate::api::AppInfo;
use crate::common::{is_pre_release, Check, PRE_RELEASE_NOTE};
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
    let understood = RwSignal::new(false);
    let use_passphrase = RwSignal::new(false);
    let key_started = RwSignal::new(false);
    let key_waiting = RwSignal::new(false);
    let key_pin = RwSignal::new(String::new());
    let info = expect_context::<RwSignal<AppInfo>>();
    let on_windows = move || info.with(|i| i.platform.starts_with("windows"));
    let pre_release = move || info.with(|i| is_pre_release(&i.version));
    let dev_build = move || ctx.auth.with(|a| a.dev_build);
    let has_key = move || ctx.auth.with(|a| a.has_security_key);
    let exists = move || ctx.auth.with(|a| a.ledger_exists);
    let wants_code = move || ctx.auth.with(|a| a.state == "code");
    let key_mode = move || exists() && !wants_code() && has_key() && !use_passphrase.get();

    let start_key = move || {
        if key_waiting.get_untracked() {
            return;
        }
        key_waiting.set(true);
        error.set(None);
        spawn_local(async move {
            let out = api::unlock_with_key(key_pin.get_untracked()).await;
            key_waiting.set(false);
            match out {
                Ok(_) => {
                    key_pin.set(String::new());
                    ctx.reload_auth()
                }
                Err(_) if use_passphrase.get_untracked() => {}
                Err(e) => error.set(Some(e)),
            }
        });
    };
    Effect::new(move |_| {
        if key_mode() && on_windows() && !key_started.get_untracked() {
            key_started.set(true);
            start_key();
        }
    });

    let submit = move || {
        if key_mode() {
            return start_key();
        }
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
        } else if !understood.get() {
            Some("Check the box to confirm you understand.".to_string())
        } else {
            None
        }
    };
    let blocked = move || {
        working.get()
            || if !exists() {
                create_reason().is_some()
            } else if key_mode() {
                key_waiting.get() || (!on_windows() && key_pin.get().is_empty())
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
                        "If you forget the passphrase and have no security key added, it cannot be reset. "
                        "Only a restore from your own backup gets your data back."
                    </p>
                    <Show when=pre_release>
                        <p class="notice small">{PRE_RELEASE_NOTE}</p>
                    </Show>
                </Show>
                <Show when=move || !wants_code() fallback=move || view! {
                    <p class="muted small">"Enter the 6 digit code from your authenticator app, or one of your recovery codes."</p>
                    <input class="input" autofocus autocomplete="one-time-code" placeholder="123456"
                        prop:value=move || code.get() on:input=move |ev| code.set(event_target_value(&ev)) />
                }>
                    <Show when=key_mode fallback=move || view! {
                        <input class="input" type="password" autofocus placeholder="Passphrase"
                            prop:value=move || pass.get() on:input=move |ev| pass.set(event_target_value(&ev)) />
                        <Show when=move || !exists()>
                            <input class="input" type="password" placeholder="Type it again"
                                prop:value=move || confirm.get() on:input=move |ev| confirm.set(event_target_value(&ev)) />
                            <Check label="I understand" value=understood />
                        </Show>
                    }>
                        <Show when=move || !on_windows()>
                            <input class="input" type="password" autofocus placeholder="Security key PIN"
                                prop:value=move || key_pin.get() on:input=move |ev| key_pin.set(event_target_value(&ev)) />
                        </Show>
                        <p>{move || if key_waiting.get() {
                            "Touch your security key now. It blinks while it waits."
                        } else if on_windows() {
                            "Insert your security key, then click Unlock. Windows asks for the key's PIN and a touch."
                        } else {
                            "Insert your security key, enter its PIN, then click Unlock and touch the key when it blinks."
                        }}</p>
                    </Show>
                </Show>
                <Show when=move || exists() && !wants_code() && !key_mode() && dev_build()>
                    <Check label="Remember on this test build" value=remember />
                    <p class="muted small">"Test build. With Remember checked, the next launch skips this screen. Release builds always ask."</p>
                </Show>
                {move || error.get().or_else(|| ctx.error.get()).map(|e| view! { <p class="error">{e}</p> })}
                <button class="btn primary" type="submit" disabled=blocked
                    title=move || if exists() { String::new() } else { create_reason().unwrap_or_default() }>
                    {move || if key_mode() && key_waiting.get() { "Waiting for the key" } else if working.get() { "Working" } else if exists() { "Unlock" } else { "Create ledger" }}
                </button>
                <Show when=move || exists() && !wants_code() && has_key()>
                    <button class="btn subtle" type="button" disabled=move || working.get()
                        on:click=move |_| {
                            error.set(None);
                            use_passphrase.update(|p| *p = !*p);
                            if !use_passphrase.get_untracked() && on_windows() {
                                start_key();
                            }
                        }>
                        {move || if use_passphrase.get() { "Use my security key instead" } else { "Use my passphrase instead" }}
                    </button>
                </Show>
                <div class="lock-footer"><ThemeSwitcher theme=theme /></div>
            </form>
        </div>
    }
}
