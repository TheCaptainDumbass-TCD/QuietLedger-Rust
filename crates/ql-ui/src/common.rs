//! Form pieces shared by the panels.

use leptos::prelude::*;
use ql_core::Frequency;

use crate::fmt::{money_input, parse_money};
use crate::Ctx;

/// Shown on every alpha, beta and test build. Stable releases drop it.
pub const PRE_RELEASE_NOTE: &str = "Pre-release software. This is an unfinished alpha. It may have bugs, change without notice or lose data. It is provided as is, without warranty, and you use it at your own risk. Keep your own backups.";

/// A 0.x version or one with a suffix such as -dev or -beta is not a stable release.
pub fn is_pre_release(version: &str) -> bool {
    version.starts_with("0.") || version.contains('-')
}

#[component]
pub fn Field(label: &'static str, value: RwSignal<String>, #[prop(optional)] placeholder: &'static str) -> impl IntoView {
    view! {
        <label class="form-row">
            <span>{label}</span>
            <input class="input" placeholder=placeholder
                prop:value=move || value.get() on:input=move |ev| value.set(event_target_value(&ev)) />
        </label>
    }
}

#[component]
pub fn Check(label: &'static str, value: RwSignal<bool>) -> impl IntoView {
    view! {
        <label class="form-row check">
            <input type="checkbox" prop:checked=move || value.get()
                on:change=move |ev| value.set(event_target_checked(&ev)) />
            <span>{label}</span>
        </label>
    }
}

/// A drop down of (stored value, label) pairs. Keeps an unknown stored value selectable.
#[component]
pub fn Choice(label: &'static str, value: RwSignal<String>, options: Vec<(String, String)>) -> impl IntoView {
    let mut options = options;
    let current = value.get_untracked();
    if !current.is_empty() && !options.iter().any(|(k, _)| *k == current) {
        options.push((current.clone(), current));
    }
    view! {
        <label class="form-row">
            <span>{label}</span>
            <select class="input" prop:value=move || value.get() on:change=move |ev| value.set(event_target_value(&ev))>
                {options.into_iter().map(|(k, l)| {
                    let selected = k == value.get_untracked();
                    view! { <option value=k selected=selected>{l}</option> }
                }).collect_view()}
            </select>
        </label>
    }
}

pub fn frequency_options() -> Vec<(String, String)> {
    Frequency::ALL.iter().map(|f| (f.stored().to_string(), f.label().to_string())).collect()
}

#[component]
pub fn Modal(title: String, children: Children) -> impl IntoView {
    view! {
        <div class="modal-backdrop">
            <div class="modal">
                <h2>{title}</h2>
                {children()}
            </div>
        </div>
    }
}

/// Asks the user to type the item's name before it is deleted.
#[component]
pub fn ConfirmDelete(what: String, name: String, on_confirm: Callback<()>, on_cancel: Callback<()>) -> impl IntoView {
    let typed = RwSignal::new(String::new());
    let target = StoredValue::new(name.clone());
    let matches = move || typed.with(|t| target.with_value(|n| t.trim() == n.trim()));
    view! {
        <Modal title=format!("Delete {what}")>
            <p>"This removes "<strong>{name.clone()}</strong>" from your ledger. It cannot be undone except by restoring a backup."</p>
            <p class="muted small">"Type the name to confirm."</p>
            <input class="input" autofocus prop:value=move || typed.get() on:input=move |ev| typed.set(event_target_value(&ev)) />
            <div class="modal-actions">
                <button class="btn" on:click=move |_| on_cancel.run(())>"Cancel"</button>
                <button class="btn danger" disabled=move || !matches()
                    title=move || if matches() { String::new() } else { "Type the name exactly to enable this.".into() }
                    on:click=move |_| on_confirm.run(())>"Delete"</button>
            </div>
        </Modal>
    }
}

pub fn money_field(minor: i64) -> RwSignal<String> {
    RwSignal::new(money_input(minor))
}

pub fn opt_money_field(minor: Option<i64>) -> RwSignal<String> {
    RwSignal::new(minor.map(money_input).unwrap_or_default())
}

/// Reads a required amount, naming the field when it is not a number.
pub fn read_money(label: &str, raw: &str) -> Result<i64, String> {
    if raw.trim().is_empty() {
        return Ok(0);
    }
    parse_money(raw).ok_or_else(|| format!("{label} is not an amount."))
}

pub fn read_opt_money(label: &str, raw: &str) -> Result<Option<i64>, String> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    parse_money(raw).map(Some).ok_or_else(|| format!("{label} is not an amount."))
}

pub fn read_day(raw: &str) -> Result<Option<i32>, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(None);
    }
    match t.parse::<i32>() {
        Ok(d) if (1..=31).contains(&d) => Ok(Some(d)),
        _ => Err("The due day must be from 1 to 31.".into()),
    }
}

pub fn now_millis() -> i64 {
    js_sys::Date::now() as i64
}

pub const PRICES_OFF: &str = "Online prices are turned off. Turn them on in Settings.";

#[derive(Clone, Copy, PartialEq)]
pub enum PriceKind {
    Metals,
    Investments,
}

/// Fetches delayed prices, asking first if online prices were never allowed.
#[component]
pub fn RefreshPrices(kind: PriceKind) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let asking = RwSignal::new(false);
    let online = move || ctx.data.with(|d| d.as_ref().and_then(|d| d.online_prices));
    let host = match kind {
        PriceKind::Metals => ql_core::online::METAL_PRICE_HOST,
        PriceKind::Investments => ql_core::online::SECURITY_PRICE_HOST,
    };
    let fetch = move || {
        let fut = async move {
            match kind {
                PriceKind::Metals => crate::api::refresh_metal_prices().await,
                PriceKind::Investments => crate::api::refresh_holding_prices().await,
            }
        };
        ctx.run("Fetching prices", fut, move |r: crate::api::PriceReport| {
            let mut msg = format!("Updated {} price{}.", r.updated, if r.updated == 1 { "" } else { "s" });
            if !r.failed.is_empty() {
                msg.push_str(&format!(" Not updated: {}.", r.failed.join(", ")));
            }
            ctx.notice.set(Some(msg));
        });
    };
    view! {
        <button class="btn" disabled=move || ctx.busy.get().is_some() || online() == Some(false)
            title=move || if online() == Some(false) { PRICES_OFF.to_string() } else { format!("Fetch delayed prices from {host}. Only the symbols are sent.") }
            on:click=move |_| if online() == Some(true) { fetch() } else { asking.set(true) }>"Refresh prices"</button>
        <Show when=move || asking.get()>
            <PriceConsent on_close=Callback::new(move |_| asking.set(false)) on_allow=Callback::new(move |_| { asking.set(false); fetch() }) />
        </Show>
    }
}

#[component]
pub fn PriceConsent(on_close: Callback<()>, on_allow: Callback<()>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let decide = move |allow: bool| {
        ctx.run("Saving", crate::api::set_online_prices(allow), move |_| if allow { on_allow.run(()) } else { on_close.run(()) });
    };
    view! {
        <Modal title="Look up prices online?".to_string()>
            <p>"QuietLedger can fetch delayed prices from two free sites:"</p>
            <ul>
                <li><strong>{ql_core::online::METAL_PRICE_HOST}</strong>" for gold, silver, platinum and palladium"</li>
                <li><strong>{ql_core::online::SECURITY_PRICE_HOST}</strong>" (Yahoo Finance) for stocks, ETFs and funds"</li>
            </ul>
            <p>"Only the symbols are sent, like XAU or FXAIX. Amounts, account names and the rest of your ledger stay on this computer. Prices can be 15 minutes or more behind."</p>
            <p class="muted">"You are only asked once. You can change this later in Settings."</p>
            <div class="modal-actions">
                <button class="btn" disabled=move || ctx.busy.get().is_some() on:click=move |_| decide(false)>"Don't allow"</button>
                <button class="btn primary" disabled=move || ctx.busy.get().is_some() on:click=move |_| decide(true)>"Allow"</button>
            </div>
        </Modal>
    }
}
