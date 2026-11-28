CREATE TABLE debts (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'OTHER',
    current_balance_minor INTEGER NOT NULL DEFAULT 0,
    original_balance_minor INTEGER,
    minimum_payment_minor INTEGER NOT NULL DEFAULT 0,
    scheduled_payment_minor INTEGER NOT NULL DEFAULT 0,
    payment_frequency TEXT NOT NULL DEFAULT 'MONTHLY',
    apr_basis_points INTEGER,
    apr_is_promotional INTEGER NOT NULL DEFAULT 0,
    due_day_of_month INTEGER,
    closed_at INTEGER,
    notes TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE recurring_expenses (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'OTHER',
    amount_minor INTEGER NOT NULL DEFAULT 0,
    frequency TEXT NOT NULL DEFAULT 'MONTHLY',
    due_day_of_month INTEGER,
    is_active INTEGER NOT NULL DEFAULT 1,
    ended_at INTEGER,
    notes TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE balance_changes (
    id INTEGER PRIMARY KEY,
    subject_type TEXT NOT NULL,
    subject_id INTEGER NOT NULL,
    field TEXT NOT NULL,
    previous_minor INTEGER,
    new_minor INTEGER NOT NULL,
    delta_minor INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'MANUAL',
    subject_name TEXT NOT NULL DEFAULT '',
    note TEXT,
    occurred_at INTEGER NOT NULL
);
CREATE INDEX balance_changes_subject ON balance_changes (subject_type, subject_id, occurred_at);

CREATE TABLE savings_accounts (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    institution TEXT NOT NULL DEFAULT '',
    current_balance_minor INTEGER NOT NULL DEFAULT 0,
    apy_basis_points INTEGER,
    purpose TEXT NOT NULL DEFAULT 'GENERAL',
    goal_minor INTEGER,
    closed_at INTEGER,
    notes TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE metal_lots (
    id INTEGER PRIMARY KEY,
    vendor TEXT NOT NULL DEFAULT '',
    order_number TEXT NOT NULL DEFAULT '',
    purchased_at INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT '',
    metal TEXT NOT NULL,
    quantity_milli INTEGER NOT NULL DEFAULT 0,
    unit_weight_micro_oz INTEGER NOT NULL DEFAULT 0,
    weight_label TEXT NOT NULL DEFAULT '',
    unit_price_minor INTEGER NOT NULL DEFAULT 0,
    extended_price_minor INTEGER NOT NULL DEFAULT 0,
    shipping_minor INTEGER NOT NULL DEFAULT 0,
    spot_price_minor INTEGER,
    source_file TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE metal_spot_prices (
    metal TEXT PRIMARY KEY,
    price_per_oz_minor INTEGER NOT NULL,
    entered_at INTEGER NOT NULL
);

CREATE TABLE holdings (
    id INTEGER PRIMARY KEY,
    account_name TEXT NOT NULL DEFAULT '',
    symbol TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    quantity_micros INTEGER,
    last_price_minor INTEGER,
    current_value_minor INTEGER NOT NULL DEFAULT 0,
    cost_basis_minor INTEGER,
    gain_loss_minor INTEGER,
    is_cash INTEGER NOT NULL DEFAULT 0,
    type TEXT NOT NULL DEFAULT '',
    as_of INTEGER NOT NULL DEFAULT 0,
    imported_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
