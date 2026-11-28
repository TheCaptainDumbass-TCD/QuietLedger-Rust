use leptos::prelude::*;

use crate::fmt::money;
use crate::Ctx;

#[component]
pub fn Emergency() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let t = move || ctx.data.with(|d| d.as_ref().map(|d| d.totals.clone()).unwrap_or_default());
    view! {
        <h1>"Emergency fund"</h1>
        <p class="muted">"How long your savings would cover your debt payments and recurring expenses if your income stopped."</p>
        <div class="stats">
            <div class="stat"><div class="stat-value">{move || money(t().total_savings)}</div><div class="stat-label">"Savings"</div></div>
            <div class="stat"><div class="stat-value">{move || money(t().monthly_need)}</div><div class="stat-label">"Monthly need"</div></div>
            <div class="stat"><div class=move || if t().months_covered < 3.0 { "stat-value warn" } else { "stat-value good" }>
                {move || format!("{:.1} months", t().months_covered)}</div><div class="stat-label">"Covered"</div></div>
        </div>
        <div class="card">
            <h2>"Targets"</h2>
            {move || {
                let t = t();
                [1i64, 3, 6].into_iter().map(|m| {
                    let target = t.monthly_need * m;
                    let short = (target - t.total_savings).max(0);
                    let pct = if target > 0 { (t.total_savings * 100 / target).clamp(0, 100) } else { 100 };
                    view! {
                        <div class="bar-row">
                            <span class="bar-label">{format!("{m} month{}", if m == 1 { "" } else { "s" })}</span>
                            <span class="bar"><span class=if short == 0 { "bar-fill good" } else { "bar-fill warn" } style=format!("width: {pct}%")></span></span>
                            <span class="bar-value">{if short == 0 { format!("{} reached", money(target)) } else { format!("{} to go of {}", money(short), money(target)) }}</span>
                        </div>
                    }
                }).collect_view()
            }}
        </div>
    }
}
