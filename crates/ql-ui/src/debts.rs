use leptos::prelude::*;
use ql_core::categories::{debt_label, DEBT_CATEGORIES};
use ql_core::payload::Debt;
use ql_core::{Frequency, Money};

use crate::api;
use crate::common::*;
use crate::fmt::{money, parse_percent, percent};
use crate::Ctx;

#[component]
pub fn Debts() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let editing = RwSignal::new(None::<Debt>);
    let deleting = RwSignal::new(None::<Debt>);
    let show_closed = RwSignal::new(false);
    let debts = move || {
        ctx.data.with(|d| d.as_ref().map(|d| d.ledger.debts.clone()).unwrap_or_default())
            .into_iter()
            .filter(|d| show_closed.get() || d.closed_at.is_none())
            .collect::<Vec<_>>()
    };
    view! {
        <h1>"Debts"</h1>
        <div class="toolbar">
            <button class="btn primary" on:click=move |_| editing.set(Some(Debt {
                category: "CREDIT_CARD".into(), payment_frequency: "MONTHLY".into(), ..Debt::default()
            }))>"Add debt"</button>
            <Check label="Show closed" value=show_closed />
            <span class="spacer"></span>
            <span class="muted">{move || ctx.data.with(|d| d.as_ref().map(|d| format!("{} owed, {} a month",
                money(d.totals.total_owed), money(d.totals.monthly_debt_payments))).unwrap_or_default())}</span>
        </div>
        <Show when=move || !debts().is_empty() fallback=|| view! { <p class="card muted">"No debts yet. Add one to see your payoff plan."</p> }>
            <table class="table card">
                <thead><tr><th>"Name"</th><th>"Type"</th><th class="num">"Balance"</th><th class="num">"APR"</th>
                    <th class="num">"Payment"</th><th class="num">"Per month"</th><th></th></tr></thead>
                <tbody>
                    {move || debts().into_iter().map(|d| {
                        let edit = d.clone();
                        let del = d.clone();
                        view! {
                            <tr class=if d.closed_at.is_some() { "closed" } else { "" }>
                                <td>{d.name.clone()}{d.closed_at.map(|_| view! { <span class="pill">"closed"</span> })}</td>
                                <td>{debt_label(&d.category)}</td>
                                <td class="num">{money(d.current_balance_minor)}</td>
                                <td class="num">{percent(d.apr_basis_points)}{d.apr_is_promotional.then_some(" promo")}</td>
                                <td class="num">{money(if d.scheduled_payment_minor > 0 { d.scheduled_payment_minor } else { d.minimum_payment_minor })}
                                    " " <span class="muted">{Frequency::from_stored(&d.payment_frequency).label()}</span></td>
                                <td class="num">{money(d.monthly_payment().minor())}</td>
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
        {move || editing.get().map(|d| view! { <DebtEditor debt=d on_close=Callback::new(move |_| editing.set(None)) /> })}
        {move || deleting.get().map(|d| {
            let id = d.id;
            view! {
                <ConfirmDelete what="debt".into() name=d.name.clone()
                    on_cancel=Callback::new(move |_| deleting.set(None))
                    on_confirm=Callback::new(move |_| ctx.run("Deleting", api::delete_debt(id), move |_| deleting.set(None))) />
            }
        })}
    }
}

#[component]
fn DebtEditor(debt: Debt, on_close: Callback<()>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let title = if debt.id == 0 { "Add debt".to_string() } else { format!("Edit {}", debt.name) };
    let name = RwSignal::new(debt.name.clone());
    let category = RwSignal::new(debt.category.clone());
    let balance = money_field(debt.current_balance_minor);
    let original = opt_money_field(debt.original_balance_minor);
    let minimum = money_field(debt.minimum_payment_minor);
    let scheduled = money_field(debt.scheduled_payment_minor);
    let frequency = RwSignal::new(debt.payment_frequency.clone());
    let apr = RwSignal::new(debt.apr_basis_points.map(|b| Money::from_minor(b as i64).plain()).unwrap_or_default());
    let promo = RwSignal::new(debt.apr_is_promotional);
    let due = RwSignal::new(debt.due_day_of_month.map(|d| d.to_string()).unwrap_or_default());
    let closed = RwSignal::new(debt.closed_at.is_some());
    let notes = RwSignal::new(debt.notes.clone());
    let error = RwSignal::new(None::<String>);
    let base = StoredValue::new(debt);

    let save = move |_| {
        let built = (|| -> Result<Debt, String> {
            let mut d = base.get_value();
            d.name = name.get_untracked().trim().to_string();
            if d.name.is_empty() {
                return Err("A name is required.".into());
            }
            d.category = category.get_untracked();
            d.current_balance_minor = read_money("Balance", &balance.get_untracked())?;
            d.original_balance_minor = read_opt_money("Original balance", &original.get_untracked())?;
            d.minimum_payment_minor = read_money("Minimum payment", &minimum.get_untracked())?;
            d.scheduled_payment_minor = read_money("Scheduled payment", &scheduled.get_untracked())?;
            d.payment_frequency = frequency.get_untracked();
            let a = apr.get_untracked();
            d.apr_basis_points = if a.trim().is_empty() { None } else { Some(parse_percent(&a).ok_or("APR is not a percentage.")?) };
            d.apr_is_promotional = promo.get_untracked();
            d.due_day_of_month = read_day(&due.get_untracked())?;
            d.closed_at = match (closed.get_untracked(), d.closed_at) {
                (true, None) => Some(now_millis()),
                (true, at) => at,
                (false, _) => None,
            };
            d.notes = notes.get_untracked();
            Ok(d)
        })();
        match built {
            Ok(d) => ctx.run("Saving", api::save_debt(d), move |_| on_close.run(())),
            Err(e) => error.set(Some(e)),
        }
    };
    let categories = DEBT_CATEGORIES.iter().map(|(k, l, _)| (k.to_string(), l.to_string())).collect();
    view! {
        <Modal title=title>
            <div class="form">
                <Field label="Name" value=name />
                <Choice label="Type" value=category options=categories />
                <Field label="Balance" value=balance placeholder="0.00" />
                <Field label="Original balance" value=original placeholder="optional" />
                <Field label="Minimum payment" value=minimum placeholder="0.00" />
                <Field label="Scheduled payment" value=scheduled placeholder="what you actually pay" />
                <Choice label="Paid" value=frequency options=frequency_options() />
                <Field label="APR %" value=apr placeholder="19.99" />
                <Check label="Promotional rate" value=promo />
                <Field label="Due day" value=due placeholder="1 to 31" />
                <Field label="Notes" value=notes />
                <Check label="Paid off and closed" value=closed />
            </div>
            <p class="muted small">"The payoff plan uses the scheduled payment when it is set, otherwise the minimum."</p>
            {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
            <div class="modal-actions">
                <button class="btn" on:click=move |_| on_close.run(())>"Cancel"</button>
                <button class="btn primary" on:click=save disabled=move || ctx.busy.get().is_some()>"Save"</button>
            </div>
        </Modal>
    }
}
