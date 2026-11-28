use leptos::prelude::*;
use ql_core::categories::{debt_group, debt_label, expense_group, expense_group_label, expense_label, DEBT_GROUPS, EXPENSE_CATEGORIES, EXPENSE_GROUPS, EXPENSE_SECTIONS};
use ql_core::payload::{Debt, RecurringExpense};
use ql_core::Frequency;

use crate::api;
use crate::common::*;
use crate::fmt::money;
use crate::Ctx;

#[component]
pub fn Expenses() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let editing = RwSignal::new(None::<RecurringExpense>);
    let deleting = RwSignal::new(None::<RecurringExpense>);
    let show_ended = RwSignal::new(false);
    let rows = move || {
        let mut v: Vec<RecurringExpense> = ctx.data.with(|d| d.as_ref().map(|d| d.ledger.recurring_expenses.clone()).unwrap_or_default())
            .into_iter()
            .filter(|e| show_ended.get() || e.is_active)
            .collect();
        v.sort_by(|a, b| expense_group(&a.category).cmp(expense_group(&b.category)).then(a.name.cmp(&b.name)));
        v
    };
    let debts = move || {
        let mut v: Vec<Debt> = ctx.data.with(|d| d.as_ref().map(|d| d.ledger.debts.clone()).unwrap_or_default())
            .into_iter()
            .filter(|d| d.closed_at.is_none() && d.current_balance_minor > 0)
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    };
    view! {
        <h1>"Recurring expenses"</h1>
        <div class="toolbar">
            <button class="btn primary" on:click=move |_| editing.set(Some(RecurringExpense {
                category: "OTHER".into(), frequency: "MONTHLY".into(), is_active: true, ..RecurringExpense::default()
            }))>"Add expense"</button>
            <Check label="Show ended" value=show_ended />
            <span class="spacer"></span>
            <span class="muted">{move || ctx.data.with(|d| d.as_ref().map(|d| format!("Bills {} a month, with debt payments {}", money(d.totals.monthly_expenses), money(d.totals.monthly_need))).unwrap_or_default())}</span>
        </div>
        <Show when=move || !rows().is_empty() || !debts().is_empty() fallback=|| view! { <p class="card muted">"No recurring expenses yet."</p> }>
            {move || {
                let all = rows();
                let owed = debts();
                EXPENSE_SECTIONS.iter().filter_map(|(section, label, note)| {
                    let blocks: Vec<(&'static str, i64, Vec<RecurringExpense>, Vec<Debt>)> = EXPENSE_GROUPS.iter().chain(DEBT_GROUPS).filter(|(_, _, s)| s == section).filter_map(|(key, label, _)| {
                        let ex: Vec<RecurringExpense> = all.iter().filter(|e| expense_group(&e.category) == *key).cloned().collect();
                        let ds: Vec<Debt> = owed.iter().filter(|d| debt_group(&d.category) == *key).cloned().collect();
                        if ex.is_empty() && ds.is_empty() {
                            return None;
                        }
                        let total = ex.iter().filter(|e| e.is_active).map(|e| e.monthly_amount().minor()).sum::<i64>()
                            + ds.iter().map(|d| d.monthly_payment().minor()).sum::<i64>();
                        Some((*label, total, ex, ds))
                    }).collect();
                    if blocks.is_empty() {
                        return None;
                    }
                    let total: i64 = blocks.iter().map(|b| b.1).sum();
                    Some(view! {
                        <div class="section-head">
                            <h2>{*label}</h2>
                            <span class="group-total">{format!("{} a month", money(total))}</span>
                        </div>
                        {(!note.is_empty()).then(|| view! { <p class="muted small section-note">{*note}</p> })}
                        {blocks.into_iter().map(|(l, t, ex, ds)| block_view(l, t, ex, ds, editing, deleting)).collect_view()}
                    })
                }).collect_view()
            }}
        </Show>
        {move || editing.get().map(|e| view! { <ExpenseEditor expense=e on_close=Callback::new(move |_| editing.set(None)) /> })}
        {move || deleting.get().map(|e| {
            let id = e.id;
            view! {
                <ConfirmDelete what="expense".into() name=e.name.clone()
                    on_cancel=Callback::new(move |_| deleting.set(None))
                    on_confirm=Callback::new(move |_| ctx.run("Deleting", api::delete_expense(id), move |_| deleting.set(None))) />
            }
        })}
    }
}

fn block_view(
    label: &'static str,
    total: i64,
    expenses: Vec<RecurringExpense>,
    debts: Vec<Debt>,
    editing: RwSignal<Option<RecurringExpense>>,
    deleting: RwSignal<Option<RecurringExpense>>,
) -> impl IntoView {
    view! {
        <div class="card group-card">
            <div class="group-head">
                <h3>{label}</h3>
                <span class="group-total">{format!("{} a month", money(total))}</span>
            </div>
            <table class="table">
                <thead><tr><th>"Name"</th><th>"Category"</th><th class="num">"Amount"</th><th class="num">"Per month"</th><th>"Due"</th><th></th></tr></thead>
                <tbody>
                    {expenses.into_iter().map(|e| {
                        let edit = e.clone();
                        let del = e.clone();
                        view! {
                            <tr class=if e.is_active { "" } else { "closed" }>
                                <td>{e.name.clone()}{(!e.is_active).then(|| view! { <span class="pill">"ended"</span> })}</td>
                                <td>{expense_label(&e.category)}</td>
                                <td class="num">{money(e.amount_minor)}" "<span class="muted">{Frequency::from_stored(&e.frequency).label()}</span></td>
                                <td class="num">{money(e.monthly_amount().minor())}</td>
                                <td>{e.due_day_of_month.map(|d| d.to_string()).unwrap_or_else(|| "none".into())}</td>
                                <td class="actions">
                                    <button class="btn small" on:click=move |_| editing.set(Some(edit.clone()))>"Edit"</button>
                                    <button class="btn small" on:click=move |_| deleting.set(Some(del.clone()))>"Delete"</button>
                                </td>
                            </tr>
                        }
                    }).collect_view()}
                    {debts.into_iter().map(|d| view! {
                        <tr>
                            <td>{d.name.clone()}<span class="pill">"debt"</span></td>
                            <td>{format!("{}, {} left", debt_label(&d.category), money(d.current_balance_minor))}</td>
                            <td class="num">{money(d.scheduled_payment_minor)}" "<span class="muted">{Frequency::from_stored(&d.payment_frequency).label()}</span></td>
                            <td class="num">{money(d.monthly_payment().minor())}</td>
                            <td>{d.due_day_of_month.map(|n| n.to_string()).unwrap_or_else(|| "none".into())}</td>
                            <td class="actions muted small" title="Debts are changed on the Debts screen.">"On Debts"</td>
                        </tr>
                    }).collect_view()}
                </tbody>
            </table>
        </div>
    }
}

#[component]
fn ExpenseEditor(expense: RecurringExpense, on_close: Callback<()>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let title = if expense.id == 0 { "Add expense".to_string() } else { format!("Edit {}", expense.name) };
    let name = RwSignal::new(expense.name.clone());
    let category = RwSignal::new(expense.category.clone());
    let amount = money_field(expense.amount_minor);
    let frequency = RwSignal::new(expense.frequency.clone());
    let due = RwSignal::new(expense.due_day_of_month.map(|d| d.to_string()).unwrap_or_default());
    let active = RwSignal::new(expense.is_active);
    let notes = RwSignal::new(expense.notes.clone());
    let error = RwSignal::new(None::<String>);
    let base = StoredValue::new(expense);
    let save = move |_| {
        let built = (|| -> Result<RecurringExpense, String> {
            let mut e = base.get_value();
            e.name = name.get_untracked().trim().to_string();
            if e.name.is_empty() {
                return Err("A name is required.".into());
            }
            e.category = category.get_untracked();
            e.amount_minor = read_money("Amount", &amount.get_untracked())?;
            e.frequency = frequency.get_untracked();
            e.due_day_of_month = read_day(&due.get_untracked())?;
            e.ended_at = match (active.get_untracked(), e.ended_at) {
                (false, None) => Some(now_millis()),
                (false, at) => at,
                (true, _) => None,
            };
            e.is_active = active.get_untracked();
            e.notes = notes.get_untracked();
            Ok(e)
        })();
        match built {
            Ok(e) => ctx.run("Saving", api::save_expense(e), move |_| on_close.run(())),
            Err(e) => error.set(Some(e)),
        }
    };
    let mut sorted: Vec<_> = EXPENSE_CATEGORIES.iter().collect();
    sorted.sort_by_key(|(_, _, g)| EXPENSE_GROUPS.iter().position(|(k, _, _)| k == g));
    let categories = sorted.into_iter().map(|(k, l, g)| (k.to_string(), format!("{}: {l}", expense_group_label(g)))).collect();
    view! {
        <Modal title=title>
            <div class="form">
                <Field label="Name" value=name />
                <Choice label="Category" value=category options=categories />
                <Field label="Amount" value=amount placeholder="0.00" />
                <Choice label="Paid" value=frequency options=frequency_options() />
                <Field label="Due day" value=due placeholder="1 to 31" />
                <Field label="Notes" value=notes />
                <Check label="Still paying this" value=active />
            </div>
            {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
            <div class="modal-actions">
                <button class="btn" on:click=move |_| on_close.run(())>"Cancel"</button>
                <button class="btn primary" on:click=save disabled=move || ctx.busy.get().is_some()>"Save"</button>
            </div>
        </Modal>
    }
}
