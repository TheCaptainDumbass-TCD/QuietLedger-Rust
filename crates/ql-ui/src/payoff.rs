use leptos::prelude::*;
use ql_core::payload::PayoffPlan;

use crate::common::read_money;
use crate::fmt::{money, money_input, months};
use crate::Ctx;

#[component]
pub fn PayoffPanel() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let extra = RwSignal::new(if ctx.extra.get_untracked() > 0 { money_input(ctx.extra.get_untracked()) } else { String::new() });
    let error = RwSignal::new(None::<String>);
    let apply = move |_| match read_money("Extra payment", &extra.get_untracked()) {
        Ok(v) if v >= 0 => {
            error.set(None);
            ctx.extra.set(v);
            ctx.refresh();
        }
        Ok(_) => error.set(Some("The extra payment cannot be negative.".into())),
        Err(e) => error.set(Some(e)),
    };
    let snap = move || ctx.data.get();
    view! {
        <h1>"Payoff plan"</h1>
        <p class="muted">"Smallest balance first. Interest is added each month before the payment. When a debt clears, its payment can roll over to the next one."</p>
        <div class="toolbar">
            <label class="form-row inline"><span>"Extra each month"</span>
                <input class="input" placeholder="0.00" prop:value=move || extra.get() on:input=move |ev| extra.set(event_target_value(&ev)) /></label>
            <button class="btn" on:click=apply>"Recalculate"</button>
            {move || error.get().map(|e| view! { <span class="error">{e}</span> })}
        </div>
        {move || snap().map(|s| view! {
            <div class="card">
                <p>{if s.payoff.with_rollover.is_debt_free {
                    "You have no open debt.".to_string()
                } else {
                    let saved = s.months_saved.filter(|m| *m > 0).map(|m| format!("{} sooner", months(Some(m)))).unwrap_or_else(|| "no sooner".into());
                    format!("Rolling payments over pays it off {saved} and saves {} in interest.", money(s.interest_saved_minor))
                }}</p>
            </div>
            <div class="grid-2">
                <Plan title="With rollover" plan=s.payoff.with_rollover.clone() />
                <Plan title="Without rollover" plan=s.payoff.without_rollover.clone() />
            </div>
        })}
    }
}

#[component]
fn Plan(title: &'static str, plan: PayoffPlan) -> impl IntoView {
    let headline = if plan.is_debt_free {
        "Debt free now".to_string()
    } else if plan.clears_completely {
        format!("Debt free in {} ({})", months(plan.months_to_debt_free), plan.debt_free_date.clone().unwrap_or_default())
    } else {
        "Some debt never clears".to_string()
    };
    view! {
        <div class="card">
            <h2>{title}</h2>
            <p class=if plan.clears_completely { "good" } else { "warn" }>{headline}</p>
            <table class="table">
                <tr><td>"Starting monthly outlay"</td><td class="num">{money(plan.starting_monthly_outlay_minor)}</td></tr>
                <tr><td>"Total paid"</td><td class="num">{money(plan.total_paid_minor)}</td></tr>
                <tr><td>"Total interest"</td><td class="num">{money(plan.total_interest_minor)}</td></tr>
            </table>
            <table class="table">
                <thead><tr><th>"#"</th><th>"Debt"</th><th class="num">"Balance"</th><th>"Paid off"</th><th class="num">"Interest"</th></tr></thead>
                <tbody>
                    {plan.debts.into_iter().map(|d| view! {
                        <tr>
                            <td>{d.payoff_order.map(|o| o.to_string()).unwrap_or_default()}</td>
                            <td>{d.name}</td>
                            <td class="num">{money(d.balance_minor)}</td>
                            <td>{match (d.payoff_date, d.unpayable_reason) {
                                (_, Some(r)) => view! { <span class="warn">{r}</span> }.into_any(),
                                (Some(date), None) => view! { <span>{format!("{date}, {}", months(d.months_to_payoff))}</span> }.into_any(),
                                (None, None) => view! { <span class="muted">"none"</span> }.into_any(),
                            }}</td>
                            <td class="num">{money(d.interest_paid_minor)}</td>
                        </tr>
                    }).collect_view()}
                </tbody>
            </table>
        </div>
    }
}
