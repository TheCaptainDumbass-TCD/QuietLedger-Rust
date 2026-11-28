use std::collections::BTreeMap;

use leptos::prelude::*;
use ql_core::payload::Holding;

use crate::api::{self, FidelityPreview};
use crate::common::*;
use crate::fmt::{date, money, money_opt};
use crate::Ctx;

fn quantity(micros: Option<i64>) -> String {
    match micros {
        Some(q) => {
            let whole = q / 1_000_000;
            let frac = (q % 1_000_000).abs();
            let s = format!("{whole}.{frac:06}");
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        }
        None => "none".into(),
    }
}

#[component]
pub fn Investments() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let preview = RwSignal::new(None::<FidelityPreview>);
    let deleting = RwSignal::new(None::<String>);
    let accounts = move || {
        let mut by: BTreeMap<String, Vec<Holding>> = BTreeMap::new();
        for h in ctx.data.with(|d| d.as_ref().map(|d| d.ledger.holdings.clone()).unwrap_or_default()) {
            by.entry(h.account_name.clone()).or_default().push(h);
        }
        by.into_iter().collect::<Vec<_>>()
    };
    let import = move |_| {
        ctx.busy.set(Some("Reading the Fidelity export".into()));
        ctx.error.set(None);
        leptos::task::spawn_local(async move {
            let out = api::pick_fidelity().await;
            ctx.busy.set(None);
            match out {
                Ok(p) => preview.set(p),
                Err(e) => ctx.error.set(Some(e)),
            }
        });
    };
    view! {
        <h1>"Investments"</h1>
        <div class="toolbar">
            <button class="btn primary" on:click=import disabled=move || ctx.busy.get().is_some()
                title="Choose a Positions CSV downloaded from Fidelity. Nothing changes until you confirm.">"Import Fidelity positions"</button>
            <RefreshPrices kind=PriceKind::Investments />
            <span class="spacer"></span>
            <span class="muted">{move || ctx.data.with(|d| d.as_ref().map(|d| format!("{} total", money(d.totals.total_investments))).unwrap_or_default())}</span>
        </div>
        <Show when=move || !accounts().is_empty() fallback=|| view! {
            <p class="card muted">"No investments yet. In Fidelity, open Positions and choose Download, then import that file here."</p>
        }>
            {move || accounts().into_iter().map(|(account, holdings)| {
                let total: i64 = holdings.iter().map(|h| h.current_value_minor).sum();
                let as_of = holdings.iter().map(|h| h.as_of).max().unwrap_or(0);
                let name = account.clone();
                view! {
                    <div class="card">
                        <div class="toolbar">
                            <h2>{account.clone()}</h2>
                            <span class="muted">{format!("as of {}", date(as_of))}</span>
                            <span class="spacer"></span>
                            <strong>{money(total)}</strong>
                            <button class="btn small" on:click=move |_| deleting.set(Some(name.clone()))>"Remove account"</button>
                        </div>
                        <table class="table">
                            <thead><tr><th>"Symbol"</th><th>"Description"</th><th class="num">"Quantity"</th><th class="num">"Price"</th>
                                <th class="num">"Value"</th><th class="num">"Cost basis"</th><th class="num">"Gain or loss"</th></tr></thead>
                            <tbody>
                                {holdings.into_iter().map(|h| view! {
                                    <tr>
                                        <td>{h.symbol.clone()}{h.is_cash.then(|| view! { <span class="pill">"cash"</span> })}</td>
                                        <td>{h.description.clone()}</td>
                                        <td class="num">{quantity(h.quantity_micros)}</td>
                                        <td class="num">{money_opt(h.last_price_minor)}</td>
                                        <td class="num">{money(h.current_value_minor)}</td>
                                        <td class="num">{money_opt(h.cost_basis_minor)}</td>
                                        <td class=move || match h.gain_loss_minor { Some(g) if g < 0 => "num bad", Some(_) => "num good", None => "num" }>
                                            {money_opt(h.gain_loss_minor)}</td>
                                    </tr>
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                }
            }).collect_view()}
        </Show>
        {move || preview.get().map(|p| view! {
            <Modal title="Import Fidelity positions".into()>
                <p>{format!("{} positions in {}, worth {} including {} in cash.",
                    p.positions, p.accounts.join(", "), money(p.total_minor), money(p.cash_minor))}</p>
                {p.downloaded_at.clone().map(|d| view! { <p class="muted small">{format!("Downloaded {d}")}</p> })}
                <p class="muted small">"Each account in this file replaces what is stored for that account. Other accounts are left alone."</p>
                {(!p.skipped.is_empty()).then(|| view! {
                    <p class="muted small">"Skipped:"</p>
                    <ul class="small">{p.skipped.iter().map(|s| view! { <li>{s.clone()}</li> }).collect_view()}</ul>
                })}
                <div class="modal-actions">
                    <button class="btn" on:click=move |_| preview.set(None)>"Cancel"</button>
                    <button class="btn primary" on:click=move |_| ctx.run("Importing", api::commit_fidelity(), move |n| {
                        preview.set(None);
                        ctx.notice.set(Some(format!("Imported {n} positions.")));
                    })>"Import"</button>
                </div>
            </Modal>
        })}
        {move || deleting.get().map(|account| {
            let a = account.clone();
            view! {
                <ConfirmDelete what="account".into() name=account
                    on_cancel=Callback::new(move |_| deleting.set(None))
                    on_confirm=Callback::new(move |_| ctx.run("Removing", api::delete_holdings_account(a.clone()), move |_| deleting.set(None))) />
            }
        })}
    }
}
