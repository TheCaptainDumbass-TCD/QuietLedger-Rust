use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api;
use crate::api::AppInfo;
use crate::common::{is_pre_release, Check, PRE_RELEASE_NOTE};
use crate::theme::{Theme, ThemeSwitcher};
use crate::Ctx;

const MIN_PASSPHRASE: usize = 10;

#[derive(Clone, Copy, PartialEq)]
enum KeyStep {
    /// Passphrase, then the key's PIN and a touch.
    Key,
    /// Passphrase and a recovery code, for a lost key.
    LostKey,
    /// Key, its PIN and a recovery code, then a new passphrase.
    Forgot,
}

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
    let step = RwSignal::new(KeyStep::Key);
    let key_pin = RwSignal::new(String::new());
    let info = expect_context::<RwSignal<AppInfo>>();
    let on_windows = move || info.with(|i| i.platform.starts_with("windows"));
    let pre_release = move || info.with(|i| is_pre_release(&i.version));
    let dev_build = move || ctx.auth.with(|a| a.dev_build);
    let needs_key = move || ctx.auth.with(|a| a.needs_key);
    let exists = move || ctx.auth.with(|a| a.ledger_exists);
    let wants_code = move || ctx.auth.with(|a| a.state == "code");
    let keyed = move || exists() && !wants_code() && needs_key();
    let mode = move || if keyed() { Some(step.get()) } else { None };
    let uses_key = move || matches!(mode(), Some(KeyStep::Key | KeyStep::Forgot));

    let submit = move || {
        if working.get_untracked() {
            return;
        }
        working.set(true);
        error.set(None);
        let p = pass.get_untracked();
        let c = confirm.get_untracked();
        let k = code.get_untracked();
        let pin = key_pin.get_untracked();
        let state = (exists(), wants_code(), mode());
        let keep = dev_build() && remember.get_untracked();
        spawn_local(async move {
            let out = match state {
                (false, _, _) => api::create_ledger(p, c).await.map(|_| ()),
                (true, true, _) => api::verify_code(k).await.map(|_| ()),
                (true, false, None) => api::unlock(p, keep).await.map(|_| ()),
                (true, false, Some(KeyStep::Key)) => api::unlock_with_key(p, pin).await.map(|_| ()),
                (true, false, Some(KeyStep::LostKey)) => api::unlock_with_recovery(p, k).await.map(|_| ()),
                (true, false, Some(KeyStep::Forgot)) => api::reset_passphrase(k, p, c, pin).await.map(|_| ()),
            };
            working.set(false);
            match out {
                Ok(()) => {
                    pass.set(String::new());
                    confirm.set(String::new());
                    code.set(String::new());
                    key_pin.set(String::new());
                    step.set(KeyStep::Key);
                    ctx.reload_auth();
                }
                Err(e) => error.set(Some(e)),
            }
        });
    };

    let new_pass_reason = move || {
        let p = pass.get();
        if p.chars().count() < MIN_PASSPHRASE {
            Some(format!("Use at least {MIN_PASSPHRASE} characters."))
        } else if p != confirm.get() {
            Some("The two passphrases do not match.".to_string())
        } else {
            None
        }
    };
    let reason = move || -> Option<String> {
        let pin_missing = !on_windows() && key_pin.get().is_empty();
        if !exists() {
            new_pass_reason().or_else(|| (!understood.get()).then(|| "Check the box to confirm you understand.".to_string()))
        } else if wants_code() {
            code.get().trim().is_empty().then(|| "Enter a code.".to_string())
        } else {
            match mode() {
                None => pass.get().is_empty().then(|| "Enter your passphrase.".to_string()),
                Some(KeyStep::Key) if pass.get().is_empty() => Some("Enter your passphrase.".into()),
                Some(KeyStep::Key) if pin_missing => Some("Enter the security key's PIN.".into()),
                Some(KeyStep::LostKey) if pass.get().is_empty() => Some("Enter your passphrase.".into()),
                Some(KeyStep::LostKey | KeyStep::Forgot) if code.get().trim().is_empty() => Some("Enter a recovery code.".into()),
                Some(KeyStep::Forgot) if pin_missing => Some("Enter the security key's PIN.".into()),
                Some(KeyStep::Forgot) => new_pass_reason(),
                Some(_) => None,
            }
        }
    };
    let blocked = move || working.get() || reason().is_some();
    let title = move || match (exists(), wants_code(), mode()) {
        (false, _, _) => "Create your ledger",
        (_, true, _) => "Enter your code",
        (_, _, Some(KeyStep::LostKey)) => "Lost security key",
        (_, _, Some(KeyStep::Forgot)) => "Reset your passphrase",
        _ => "Unlock QuietLedger",
    };
    let key_hint = move || {
        if working.get() && uses_key() {
            if on_windows() {
                "Follow the Windows Security window. It asks for the key's PIN and a touch."
            } else {
                "Touch your security key now. It blinks while it waits."
            }
        } else if on_windows() {
            "Insert your security key, then click the button. Windows asks for the key's PIN and a touch."
        } else {
            "Insert your security key and enter its PIN. Touch the key when it blinks."
        }
    };
    let switch = move |to: KeyStep| {
        error.set(None);
        pass.set(String::new());
        confirm.set(String::new());
        code.set(String::new());
        step.set(to);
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
                {move || match (exists(), wants_code(), mode()) {
                    (_, true, _) => view! {
                        <p class="muted small">"Enter the 6 digit code from your authenticator app, or one of your recovery codes."</p>
                        <input class="input" autofocus autocomplete="one-time-code" placeholder="123456"
                            prop:value=move || code.get() on:input=move |ev| code.set(event_target_value(&ev)) />
                    }.into_any(),
                    (false, _, _) | (true, false, None) => view! {
                        <input class="input" type="password" autofocus placeholder="Passphrase"
                            prop:value=move || pass.get() on:input=move |ev| pass.set(event_target_value(&ev)) />
                        <Show when=move || !exists()>
                            <input class="input" type="password" placeholder="Type it again"
                                prop:value=move || confirm.get() on:input=move |ev| confirm.set(event_target_value(&ev)) />
                            <Check label="I understand" value=understood />
                        </Show>
                    }.into_any(),
                    (_, _, Some(KeyStep::Key)) => view! {
                        <input class="input" type="password" autofocus placeholder="Passphrase"
                            prop:value=move || pass.get() on:input=move |ev| pass.set(event_target_value(&ev)) />
                        <Show when=move || !on_windows()>
                            <input class="input" type="password" placeholder="Security key PIN"
                                prop:value=move || key_pin.get() on:input=move |ev| key_pin.set(event_target_value(&ev)) />
                        </Show>
                        <p class="small">{key_hint}</p>
                    }.into_any(),
                    (_, _, Some(KeyStep::LostKey)) => view! {
                        <p class="muted small">"Enter your passphrase and one of your recovery codes. The code is used up. Then remove the lost key in Settings."</p>
                        <input class="input" type="password" autofocus placeholder="Passphrase"
                            prop:value=move || pass.get() on:input=move |ev| pass.set(event_target_value(&ev)) />
                        <input class="input mono" placeholder="Recovery code"
                            prop:value=move || code.get() on:input=move |ev| code.set(event_target_value(&ev)) />
                    }.into_any(),
                    (_, _, Some(KeyStep::Forgot)) => view! {
                        <p class="muted small">"Your security key and one of your recovery codes set a new passphrase. The code is used up. The database key changes, and other keys must be added again."</p>
                        <input class="input mono" autofocus placeholder="Recovery code"
                            prop:value=move || code.get() on:input=move |ev| code.set(event_target_value(&ev)) />
                        <input class="input" type="password" placeholder="New passphrase"
                            prop:value=move || pass.get() on:input=move |ev| pass.set(event_target_value(&ev)) />
                        <input class="input" type="password" placeholder="Type it again"
                            prop:value=move || confirm.get() on:input=move |ev| confirm.set(event_target_value(&ev)) />
                        <Show when=move || !on_windows()>
                            <input class="input" type="password" placeholder="Security key PIN"
                                prop:value=move || key_pin.get() on:input=move |ev| key_pin.set(event_target_value(&ev)) />
                        </Show>
                        <p class="small">{key_hint}</p>
                    }.into_any(),
                }}
                <Show when=move || exists() && !wants_code() && !needs_key() && dev_build()>
                    <Check label="Remember on this test build" value=remember />
                    <p class="muted small">"Test build. With Remember checked, the next launch skips this screen. Release builds always ask."</p>
                </Show>
                {move || error.get().or_else(|| ctx.error.get()).map(|e| view! { <p class="error">{e}</p> })}
                <button class="btn primary" type="submit" disabled=blocked title=move || reason().unwrap_or_default()>
                    {move || match (exists(), mode()) {
                        _ if working.get() && uses_key() => "Waiting for the key",
                        _ if working.get() => "Working",
                        (false, _) => "Create ledger",
                        (_, Some(KeyStep::Forgot)) => "Set new passphrase",
                        _ => "Unlock",
                    }}
                </button>
                <Show when=keyed>
                    <div class="toolbar">
                        <Show when=move || step.get() != KeyStep::Key>
                            <button class="btn subtle" type="button" disabled=move || working.get()
                                on:click=move |_| switch(KeyStep::Key)>"Unlock with my security key"</button>
                        </Show>
                        <Show when=move || step.get() != KeyStep::LostKey>
                            <button class="btn subtle" type="button" disabled=move || working.get()
                                on:click=move |_| switch(KeyStep::LostKey)>"I lost my key"</button>
                        </Show>
                        <Show when=move || step.get() != KeyStep::Forgot>
                            <button class="btn subtle" type="button" disabled=move || working.get()
                                on:click=move |_| switch(KeyStep::Forgot)>"I forgot my passphrase"</button>
                        </Show>
                    </div>
                </Show>
                <div class="lock-footer"><ThemeSwitcher theme=theme /></div>
            </form>
        </div>
    }
}
