use leptos::prelude::*;

use crate::fmt::{money, money_opt, months};
use crate::Ctx;

#[component]
pub fn Overview() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let t = move || ctx.data.with(|d| d.as_ref().map(|d| d.totals.clone()).unwrap_or_default());
    let plan = move || ctx.data.with(|d| d.as_ref().map(|d| d.payoff.with_rollover.clone()).unwrap_or_default());
    let stat = |label: &'static str, value: Signal<String>, class: Signal<&'static str>| {
        view! {
            <div class="stat">
                <div class=move || format!("stat-value {}", class.get())>{move || value.get()}</div>
                <div class="stat-label">{label}</div>
            </div>
        }
    };
    view! {
        <h1>"Overview"</h1>
        <div class="stats">
            {stat("Net worth", Signal::derive(move || money(t().net_worth)),
                Signal::derive(move || if t().net_worth < 0 { "bad" } else { "good" }))}
            {stat("Total assets", Signal::derive(move || money(t().total_assets)), Signal::derive(|| ""))}
            {stat("Total owed", Signal::derive(move || money(t().total_owed)),
                Signal::derive(move || if t().total_owed > 0 { "warn" } else { "good" }))}
            {stat("Emergency fund", Signal::derive(move || format!("{:.1} months", t().months_covered)),
                Signal::derive(move || if t().months_covered < 3.0 { "warn" } else { "good" }))}
        </div>
        <div class="grid-2">
            <div class="card">
                <h2>"Assets"</h2>
                <table class="table">
                    <tr><td>"Savings"</td><td class="num">{move || money(t().total_savings)}</td></tr>
                    <tr><td>"Investments"</td><td class="num">{move || money(t().total_investments)}</td></tr>
                    <tr><td>"Precious metals"</td><td class="num">{move || money(t().metals_value)}</td></tr>
                    <tr class="total"><td>"Total"</td><td class="num">{move || money(t().total_assets)}</td></tr>
                </table>
                <Show when={move || t().metals_market_value.is_none() && t().metals_cost > 0}>
                    <p class="muted small">"Metals are counted at what you paid because no spot price is set."</p>
                </Show>
            </div>
            <div class="card">
                <h2>"Each month"</h2>
                <table class="table">
                    <tr><td>"Debt payments"</td><td class="num">{move || money(t().monthly_debt_payments)}</td></tr>
                    <tr><td>"Recurring expenses"</td><td class="num">{move || money(t().monthly_expenses)}</td></tr>
                    <tr class="total"><td>"Monthly need"</td><td class="num">{move || money(t().monthly_need)}</td></tr>
                </table>
            </div>
            <div class="card">
                <h2>"Debt free"</h2>
                <p>{move || {
                    let p = plan();
                    if p.is_debt_free {
                        "You have no open debt.".to_string()
                    } else if p.clears_completely {
                        format!("In {} ({}), paying {} in interest.",
                            months(p.months_to_debt_free), p.debt_free_date.unwrap_or_default(), money(p.total_interest_minor))
                    } else {
                        "Not yet. At least one debt has no payment that covers it. See the payoff plan.".to_string()
                    }
                }}</p>
            </div>
            <div class="card">
                <h2>"Metals"</h2>
                <table class="table">
                    <tr><td>"Cost"</td><td class="num">{move || money(t().metals_cost)}</td></tr>
                    <tr><td>"Market value"</td><td class="num">{move || money_opt(t().metals_market_value)}</td></tr>
                </table>
            </div>
        </div>
    }
}
