mod api;
mod backup;
mod common;
mod debts;
mod emergency;
mod expenses;
mod fmt;
mod guide;
mod investments;
mod lock;
mod metals;
mod overview;
mod payoff;
mod savings;
mod settings;
mod tauri;
mod theme;

use leptos::prelude::*;
use leptos::task::spawn_local;

use api::{AppInfo, AuthStatus, Snapshot};
use theme::{Theme, ThemeSwitcher};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Panel {
    Overview,
    Debts,
    Payoff,
    Expenses,
    Savings,
    Emergency,
    Investments,
    Metals,
    Backup,
    Guide,
    Settings,
}

impl Panel {
    const ALL: [Panel; 11] = [
        Panel::Overview,
        Panel::Debts,
        Panel::Payoff,
        Panel::Expenses,
        Panel::Savings,
        Panel::Emergency,
        Panel::Investments,
        Panel::Metals,
        Panel::Backup,
        Panel::Guide,
        Panel::Settings,
    ];

    fn label(self) -> &'static str {
        match self {
            Panel::Overview => "Overview",
            Panel::Debts => "Debts",
            Panel::Payoff => "Payoff plan",
            Panel::Expenses => "Recurring expenses",
            Panel::Savings => "Savings",
            Panel::Emergency => "Emergency fund",
            Panel::Investments => "Investments",
            Panel::Metals => "Precious metals",
            Panel::Backup => "Import and export",
            Panel::Guide => "User guide",
            Panel::Settings => "Settings",
        }
    }
}

/// Shared state every panel reads.
#[derive(Clone, Copy)]
pub(crate) struct Ctx {
    pub data: RwSignal<Option<Snapshot>>,
    pub extra: RwSignal<i64>,
    pub busy: RwSignal<Option<String>>,
    pub error: RwSignal<Option<String>>,
    pub notice: RwSignal<Option<String>>,
    pub auth: RwSignal<AuthStatus>,
}

impl Ctx {
    pub fn refresh(self) {
        let extra = self.extra.get_untracked();
        spawn_local(async move {
            match api::snapshot(extra).await {
                Ok(s) => self.data.set(Some(s)),
                Err(e) => self.error.set(Some(e)),
            }
        });
    }

    /// Runs a change, shows its error if it fails and reloads the ledger if it works.
    pub fn run<F, T>(self, label: &str, fut: F, done: impl FnOnce(T) + 'static)
    where
        F: std::future::Future<Output = Result<T, String>> + 'static,
        T: 'static,
    {
        self.busy.set(Some(label.to_string()));
        self.error.set(None);
        spawn_local(async move {
            let out = fut.await;
            self.busy.set(None);
            match out {
                Ok(v) => {
                    done(v);
                    self.refresh();
                }
                Err(e) => self.error.set(Some(e)),
            }
        });
    }

    pub fn reload_auth(self) {
        spawn_local(async move {
            if let Ok(a) = api::auth_status().await {
                self.auth.set(a);
            }
        });
    }
}

#[component]
fn App() -> impl IntoView {
    let theme = RwSignal::new(Theme::load());
    Effect::new(move |_| theme.get().apply());
    let ctx = Ctx {
        data: RwSignal::new(None),
        extra: RwSignal::new(0),
        busy: RwSignal::new(None),
        error: RwSignal::new(None),
        notice: RwSignal::new(None),
        auth: RwSignal::new(AuthStatus::default()),
    };
    provide_context(ctx);
    let loaded = RwSignal::new(false);
    let info = RwSignal::new(AppInfo::default());
    spawn_local(async move {
        if let Ok(a) = api::auth_status().await {
            ctx.auth.set(a);
        }
        if ctx.auth.with_untracked(|a| a.dev_build && a.ledger_exists && a.state == "locked" && !a.has_security_key) {
            match api::dev_unlock().await {
                Ok(Some(a)) => ctx.auth.set(a),
                Ok(None) => {}
                Err(e) => ctx.error.set(Some(e)),
            }
        }
        if let Ok(i) = api::app_info().await {
            info.set(i);
        }
        loaded.set(true);
    });
    Effect::new(move |_| {
        if ctx.auth.with(|a| a.state == "open") {
            ctx.refresh();
        } else {
            ctx.data.set(None);
        }
    });
    let panel = RwSignal::new(Panel::Overview);
    provide_context(info);

    view! {
        <Show when=move || loaded.get() fallback=|| view! { <div class="center muted">"Starting"</div> }>
            <Show
                when=move || ctx.auth.with(|a| a.state == "open")
                fallback=move || view! { <lock::LockScreen theme=theme /> }
            >
                <div class="shell">
                    <aside class="sidebar">
                        <div class="brand">"QuietLedger"</div>
                        <nav>
                            {Panel::ALL
                                .into_iter()
                                .map(|p| {
                                    view! {
                                        <button
                                            class=move || if panel.get() == p { "nav-item active" } else { "nav-item" }
                                            on:click=move |_| panel.set(p)
                                        >
                                            {p.label()}
                                        </button>
                                    }
                                })
                                .collect_view()}
                        </nav>
                        <div class="sidebar-footer">
                            <button
                                class="btn"
                                title="Close the ledger. You will need your passphrase to open it again."
                                on:click=move |_| {
                                    spawn_local(async move {
                                        let _ = api::lock().await;
                                        ctx.reload_auth();
                                    })
                                }
                            >
                                "Lock"
                            </button>
                            <ThemeSwitcher theme=theme />
                            <div class="version">{move || format!("Version {}", info.get().version)}</div>
                        </div>
                    </aside>
                    <main class="content">
                        <Banners />
                        {move || match panel.get() {
                            Panel::Overview => view! { <overview::Overview /> }.into_any(),
                            Panel::Debts => view! { <debts::Debts /> }.into_any(),
                            Panel::Payoff => view! { <payoff::PayoffPanel /> }.into_any(),
                            Panel::Expenses => view! { <expenses::Expenses /> }.into_any(),
                            Panel::Savings => view! { <savings::Savings /> }.into_any(),
                            Panel::Emergency => view! { <emergency::Emergency /> }.into_any(),
                            Panel::Investments => view! { <investments::Investments /> }.into_any(),
                            Panel::Metals => view! { <metals::Metals /> }.into_any(),
                            Panel::Backup => view! { <backup::Backup /> }.into_any(),
            Panel::Guide => view! { <guide::Guide /> }.into_any(),
                            Panel::Settings => view! { <settings::Settings /> }.into_any(),
                        }}
                    </main>
                </div>
            </Show>
        </Show>
    }
}

#[component]
pub(crate) fn Banners() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    view! {
        {move || ctx.auth.with(|a| a.dev_build).then(|| view! {
            <div class="banner busy"><span>"Test build. It unlocks with the dev passphrase file. Release builds always ask for the passphrase."</span></div>
        })}
        {move || ctx.busy.get().map(|b| view! { <div class="banner busy"><span class="spinner"></span>{b}</div> })}
        {move || ctx.error.get().map(|e| view! {
            <div class="banner bad">
                <span>{e}</span>
                <button class="btn small" on:click=move |_| ctx.error.set(None)>"Dismiss"</button>
            </div>
        })}
        {move || ctx.notice.get().map(|n| view! {
            <div class="banner ok">
                <span>{n}</span>
                <button class="btn small" on:click=move |_| ctx.notice.set(None)>"Dismiss"</button>
            </div>
        })}
    }
}

fn main() {
    console_error_panic_hook_set();
    leptos::mount::mount_to_body(App);
}

fn console_error_panic_hook_set() {
    std::panic::set_hook(Box::new(|info| {
        web_sys::console::error_1(&info.to_string().into());
    }));
}
