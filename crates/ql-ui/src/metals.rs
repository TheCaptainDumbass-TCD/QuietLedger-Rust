use leptos::prelude::*;
use ql_core::categories::METALS;
use ql_core::payload::MetalLot;

use crate::api;
use crate::common::*;
use crate::fmt::{date, money, money_input, money_opt};
use crate::Ctx;


fn metal_label(stored: &str) -> String {
    METALS.iter().find(|(k, _, _)| *k == stored).map(|(_, l, _)| l.to_string()).unwrap_or_else(|| stored.to_string())
}

/// Parses a plain decimal such as "1.5" into an integer at `scale` (1000 for 3 places).
fn parse_scaled(raw: &str, places: u32) -> Option<i64> {
    let t = raw.trim().replace(',', "");
    if t.is_empty() || t.starts_with('-') {
        return None;
    }
    let (whole, frac) = t.split_once('.').unwrap_or((&t, ""));
    if frac.len() > places as usize || !whole.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let whole: i64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
    let frac: i64 = if frac.is_empty() { 0 } else { format!("{frac:0<width$}", width = places as usize).parse().ok()? };
    whole.checked_mul(10i64.pow(places))?.checked_add(frac)
}

fn scaled(value: i64, places: u32) -> String {
    let p = 10i64.pow(places);
    let s = format!("{}.{:0width$}", value / p, value % p, width = places as usize);
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

fn date_millis(raw: &str) -> Option<i64> {
    let t = raw.trim();
    if t.len() != 10 {
        return None;
    }
    let ms = js_sys::Date::new(&wasm_bindgen::JsValue::from_str(&format!("{t}T12:00:00"))).get_time();
    (!ms.is_nan()).then_some(ms as i64)
}

#[component]
pub fn Metals() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let editing = RwSignal::new(None::<MetalLot>);
    let deleting = RwSignal::new(None::<MetalLot>);
    let pricing = RwSignal::new(None::<(String, Option<i64>)>);
    let lots = move || {
        let mut v = ctx.data.with(|d| d.as_ref().map(|d| d.ledger.metal_lots.clone()).unwrap_or_default());
        v.sort_by_key(|l| std::cmp::Reverse(l.purchased_at));
        v
    };
    let summary = move || {
        let mut s = ctx.data.with(|d| d.as_ref().map(|d| d.totals.metals.clone()).unwrap_or_default());
        for (k, _, _) in METALS {
            if !s.iter().any(|m| m.metal == *k) {
                let spot = ctx.data.with(|d| d.as_ref().and_then(|d| d.ledger.metal_spot_prices.iter().find(|p| p.metal == *k).map(|p| p.price_per_oz_minor)));
                s.push(crate::api::MetalView { metal: k.to_string(), spot_minor: spot, ..Default::default() });
            }
        }
        s
    };
    view! {
        <h1>"Precious metals"</h1>
        <div class="card">
            <table class="table">
                <thead><tr><th>"Metal"</th><th class="num">"Purchases"</th><th class="num">"Troy ounces"</th><th class="num">"Cost"</th>
                    <th class="num">"Spot per ounce"</th><th class="num">"Market value"</th><th></th></tr></thead>
                <tbody>
                    {move || summary().into_iter().map(|m| {
                        let key = (m.metal.clone(), m.spot_minor);
                        view! {
                            <tr>
                                <td>{metal_label(&m.metal)}</td>
                                <td class="num">{m.lots}</td>
                                <td class="num">{format!("{:.3}", m.ounces)}</td>
                                <td class="num">{money(m.cost_minor)}</td>
                                <td class="num">{money_opt(m.spot_minor)}</td>
                                <td class="num">{money_opt(m.value_minor)}</td>
                                <td class="actions"><button class="btn small" on:click=move |_| pricing.set(Some(key.clone()))>"Set spot price"</button></td>
                            </tr>
                        }
                    }).collect_view()}
                </tbody>
            </table>
            <div class="toolbar"><RefreshPrices kind=PriceKind::Metals /><span class="muted small">"Set a spot price by hand, or use Refresh prices to fetch delayed prices."</span></div>
        </div>
        <div class="toolbar">
            <button class="btn primary" on:click=move |_| editing.set(Some(MetalLot {
                metal: "SILVER".into(), quantity_milli: 1_000, unit_weight_micro_oz: 1_000_000, weight_label: "1 oz".into(),
                purchased_at: now_millis(), ..MetalLot::default()
            }))>"Add purchase"</button>
        </div>
        <Show when=move || !lots().is_empty() fallback=|| view! { <p class="card muted">"No purchases yet."</p> }>
            <table class="table card">
                <thead><tr><th>"Date"</th><th>"Vendor"</th><th>"Description"</th><th>"Metal"</th><th class="num">"Quantity"</th>
                    <th class="num">"Each"</th><th class="num">"Total"</th><th></th></tr></thead>
                <tbody>
                    {move || lots().into_iter().map(|l| {
                        let edit = l.clone();
                        let del = l.clone();
                        view! {
                            <tr>
                                <td>{date(l.purchased_at)}</td>
                                <td>{l.vendor.clone()}<span class="muted small">{(!l.order_number.is_empty()).then(|| format!(" #{}", l.order_number))}</span></td>
                                <td>{l.description.clone()}</td>
                                <td>{metal_label(&l.metal)}</td>
                                <td class="num">{scaled(l.quantity_milli, 3)}" x "{if l.weight_label.is_empty() { format!("{} oz", scaled(l.unit_weight_micro_oz, 6)) } else { l.weight_label.clone() }}</td>
                                <td class="num">{money(l.unit_price_minor)}</td>
                                <td class="num">{money(l.extended_price_minor)}</td>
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
        {move || editing.get().map(|l| view! { <LotEditor lot=l on_close=Callback::new(move |_| editing.set(None)) /> })}
        {move || deleting.get().map(|l| {
            let id = l.id;
            let name = if l.description.is_empty() { format!("{} {}", l.vendor, date(l.purchased_at)) } else { l.description.clone() };
            view! {
                <ConfirmDelete what="purchase".into() name=name
                    on_cancel=Callback::new(move |_| deleting.set(None))
                    on_confirm=Callback::new(move |_| ctx.run("Deleting", api::delete_metal_lot(id), move |_| deleting.set(None))) />
            }
        })}
        {move || pricing.get().map(|(metal, spot)| view! { <SpotEditor metal=metal spot=spot on_close=Callback::new(move |_| pricing.set(None)) /> })}
    }
}

#[component]
fn SpotEditor(metal: String, spot: Option<i64>, on_close: Callback<()>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let price = RwSignal::new(spot.map(money_input).unwrap_or_default());
    let error = RwSignal::new(None::<String>);
    let m = StoredValue::new(metal.clone());
    let save = move |_| match read_money("Spot price", &price.get_untracked()) {
        Ok(p) if p > 0 => ctx.run("Saving", api::set_spot_price(m.get_value(), p), move |_| on_close.run(())),
        Ok(_) => error.set(Some("The price must be more than zero.".into())),
        Err(e) => error.set(Some(e)),
    };
    view! {
        <Modal title=format!("{} spot price", metal_label(&metal))>
            <Field label="Price per troy ounce" value=price placeholder="0.00" />
            {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
            <div class="modal-actions">
                <button class="btn" on:click=move |_| on_close.run(())>"Cancel"</button>
                <button class="btn" disabled=spot.is_none() title=if spot.is_none() { "No price is set." } else { "" }
                    on:click=move |_| ctx.run("Clearing", api::clear_spot_price(m.get_value()), move |_| on_close.run(()))>"Clear"</button>
                <button class="btn primary" on:click=save>"Save"</button>
            </div>
        </Modal>
    }
}

#[component]
fn LotEditor(lot: MetalLot, on_close: Callback<()>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let title = if lot.id == 0 { "Add purchase".to_string() } else { "Edit purchase".to_string() };
    let vendor = RwSignal::new(lot.vendor.clone());
    let order = RwSignal::new(lot.order_number.clone());
    let when = RwSignal::new(date(lot.purchased_at));
    let description = RwSignal::new(lot.description.clone());
    let metal = RwSignal::new(lot.metal.clone());
    let quantity = RwSignal::new(scaled(lot.quantity_milli, 3));
    let weight = RwSignal::new(scaled(lot.unit_weight_micro_oz, 6));
    let weight_label = RwSignal::new(lot.weight_label.clone());
    let unit = money_field(lot.unit_price_minor);
    let total = money_field(lot.extended_price_minor);
    let shipping = money_field(lot.shipping_minor);
    let notes = RwSignal::new(lot.notes.clone());
    let error = RwSignal::new(None::<String>);
    let base = StoredValue::new(lot);
    let save = move |_| {
        let built = (|| -> Result<MetalLot, String> {
            let mut l = base.get_value();
            l.vendor = vendor.get_untracked().trim().to_string();
            l.order_number = order.get_untracked().trim().to_string();
            l.purchased_at = date_millis(&when.get_untracked()).ok_or("The date must look like 2026-11-28.")?;
            l.description = description.get_untracked().trim().to_string();
            l.metal = metal.get_untracked();
            l.quantity_milli = parse_scaled(&quantity.get_untracked(), 3).filter(|q| *q > 0)
                .ok_or("Quantity must be a number above zero with up to 3 decimals.")?;
            l.unit_weight_micro_oz = parse_scaled(&weight.get_untracked(), 6).filter(|w| *w > 0)
                .ok_or("Weight must be troy ounces above zero with up to 6 decimals.")?;
            l.weight_label = weight_label.get_untracked().trim().to_string();
            l.unit_price_minor = read_money("Price each", &unit.get_untracked())?;
            l.extended_price_minor = read_money("Total paid", &total.get_untracked())?;
            if l.extended_price_minor == 0 {
                l.extended_price_minor = (l.unit_price_minor as i128 * l.quantity_milli as i128 / 1_000) as i64;
            }
            l.shipping_minor = read_money("Shipping", &shipping.get_untracked())?;
            l.notes = notes.get_untracked();
            if l.vendor.is_empty() {
                l.vendor = "Manual".into();
            }
            Ok(l)
        })();
        match built {
            Ok(l) => ctx.run("Saving", api::save_metal_lot(l), move |_| on_close.run(())),
            Err(e) => error.set(Some(e)),
        }
    };
    let metals = METALS.iter().map(|(k, l, _)| (k.to_string(), l.to_string())).collect();
    view! {
        <Modal title=title>
            <div class="form">
                <Field label="Vendor" value=vendor />
                <Field label="Order number" value=order placeholder="optional" />
                <Field label="Date" value=when placeholder="2026-11-28" />
                <Choice label="Metal" value=metal options=metals />
                <Field label="Description" value=description />
                <Field label="Quantity" value=quantity placeholder="1" />
                <Field label="Weight each, troy oz" value=weight placeholder="1" />
                <Field label="Weight label" value=weight_label placeholder="1 oz" />
                <Field label="Price each" value=unit placeholder="0.00" />
                <Field label="Total paid" value=total placeholder="price each times quantity" />
                <Field label="Shipping" value=shipping placeholder="0.00" />
                <Field label="Notes" value=notes />
            </div>
            {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
            <div class="modal-actions">
                <button class="btn" on:click=move |_| on_close.run(())>"Cancel"</button>
                <button class="btn primary" on:click=save disabled=move || ctx.busy.get().is_some()>"Save"</button>
            </div>
        </Modal>
    }
}
