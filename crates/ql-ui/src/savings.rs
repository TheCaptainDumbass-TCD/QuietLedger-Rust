use leptos::prelude::*;
use ql_core::categories::{savings_label, SAVINGS_PURPOSES};
use ql_core::payload::SavingsAccount;
use ql_core::Money;

use crate::api;
use crate::common::*;
use crate::fmt::{money, money_opt, parse_percent, percent};
use crate::Ctx;

#[component]
pub fn Savings() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let editing = RwSignal::new(None::<SavingsAccount>);
    let deleting = RwSignal::new(None::<SavingsAccount>);
    let show_closed = RwSignal::new(false);
    let rows = move || {
        ctx.data.with(|d| d.as_ref().map(|d| d.ledger.savings_accounts.clone()).unwrap_or_default())
            .into_iter()
            .filter(|a| show_closed.get() || a.closed_at.is_none())
            .collect::<Vec<_>>()
    };
    view! {
        <h1>"Savings"</h1>
        <div class="toolbar">
            <button class="btn primary" on:click=move |_| editing.set(Some(SavingsAccount {
                purpose: "EMERGENCY".into(), ..SavingsAccount::default()
            }))>"Add account"</button>
            <Check label="Show closed" value=show_closed />
            <span class="spacer"></span>
            <span class="muted">{move || ctx.data.with(|d| d.as_ref().map(|d| format!("{} saved", money(d.totals.total_savings))).unwrap_or_default())}</span>
        </div>
        <Show when=move || !rows().is_empty() fallback=|| view! { <p class="card muted">"No savings accounts yet."</p> }>
            <table class="table card">
                <thead><tr><th>"Name"</th><th>"Institution"</th><th>"Purpose"</th><th class="num">"Balance"</th><th class="num">"APY"</th><th class="num">"Goal"</th><th></th></tr></thead>
                <tbody>
                    {move || rows().into_iter().map(|a| {
                        let edit = a.clone();
                        let del = a.clone();
                        let progress = a.goal_minor.filter(|g| *g > 0).map(|g| format!(" ({}%)", a.current_balance_minor * 100 / g));
                        view! {
                            <tr class=if a.closed_at.is_some() { "closed" } else { "" }>
                                <td>{a.name.clone()}{a.closed_at.map(|_| view! { <span class="pill">"closed"</span> })}</td>
                                <td>{a.institution.clone()}</td>
                                <td>{savings_label(&a.purpose)}</td>
                                <td class="num">{money(a.current_balance_minor)}</td>
                                <td class="num">{percent(a.apy_basis_points)}</td>
                                <td class="num">{money_opt(a.goal_minor)}{progress}</td>
                                <td class="actions">
                                    <button class="btn small" on:click=move |_| editing.set(Some(edit.clone()))>"Edit"</button>
                                    <button class="btn small" on:click=move |_| deleting.set(Some(del.clone()))>"Delete"</button>
                                </td>
                            </tr>
                        }
                    }).collect_view()}
                </tbody>
            </table>
        </Show>
        {move || editing.get().map(|a| view! { <SavingsEditor account=a on_close=Callback::new(move |_| editing.set(None)) /> })}
        {move || deleting.get().map(|a| {
            let id = a.id;
            view! {
                <ConfirmDelete what="account".into() name=a.name.clone()
                    on_cancel=Callback::new(move |_| deleting.set(None))
                    on_confirm=Callback::new(move |_| ctx.run("Deleting", api::delete_savings(id), move |_| deleting.set(None))) />
            }
        })}
    }
}

#[component]
fn SavingsEditor(account: SavingsAccount, on_close: Callback<()>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let title = if account.id == 0 { "Add account".to_string() } else { format!("Edit {}", account.name) };
    let name = RwSignal::new(account.name.clone());
    let institution = RwSignal::new(account.institution.clone());
    let purpose = RwSignal::new(account.purpose.clone());
    let balance = money_field(account.current_balance_minor);
    let apy = RwSignal::new(account.apy_basis_points.map(|b| Money::from_minor(b as i64).plain()).unwrap_or_default());
    let goal = opt_money_field(account.goal_minor);
    let closed = RwSignal::new(account.closed_at.is_some());
    let notes = RwSignal::new(account.notes.clone());
    let error = RwSignal::new(None::<String>);
    let base = StoredValue::new(account);
    let save = move |_| {
        let built = (|| -> Result<SavingsAccount, String> {
            let mut a = base.get_value();
            a.name = name.get_untracked().trim().to_string();
            if a.name.is_empty() {
                return Err("A name is required.".into());
            }
            a.institution = institution.get_untracked().trim().to_string();
            a.purpose = purpose.get_untracked();
            a.current_balance_minor = read_money("Balance", &balance.get_untracked())?;
            let p = apy.get_untracked();
            a.apy_basis_points = if p.trim().is_empty() { None } else { Some(parse_percent(&p).ok_or("APY is not a percentage.")?) };
            a.goal_minor = read_opt_money("Goal", &goal.get_untracked())?;
            a.closed_at = match (closed.get_untracked(), a.closed_at) {
                (true, None) => Some(now_millis()),
                (true, at) => at,
                (false, _) => None,
            };
            a.notes = notes.get_untracked();
            Ok(a)
        })();
        match built {
            Ok(a) => ctx.run("Saving", api::save_savings(a), move |_| on_close.run(())),
            Err(e) => error.set(Some(e)),
        }
    };
    let purposes = SAVINGS_PURPOSES.iter().map(|(k, l)| (k.to_string(), l.to_string())).collect();
    view! {
        <Modal title=title>
            <div class="form">
                <Field label="Name" value=name />
                <Field label="Institution" value=institution />
                <Choice label="Purpose" value=purpose options=purposes />
                <Field label="Balance" value=balance placeholder="0.00" />
                <Field label="APY %" value=apy placeholder="4.10" />
                <Field label="Goal" value=goal placeholder="optional" />
                <Field label="Notes" value=notes />
                <Check label="Closed" value=closed />
            </div>
            {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
            <div class="modal-actions">
                <button class="btn" on:click=move |_| on_close.run(())>"Cancel"</button>
                <button class="btn primary" on:click=save disabled=move || ctx.busy.get().is_some()>"Save"</button>
            </div>
        </Modal>
    }
}
