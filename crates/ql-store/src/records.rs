//! How each backup record maps to its table.

use ql_core::payload::*;
use rusqlite::types::Value;
use rusqlite::Row;

pub trait Record: Sized {
    const TABLE: &'static str;
    /// Every column, primary key first.
    const COLUMNS: &'static [&'static str];
    fn id(&self) -> i64;
    fn set_id(&mut self, id: i64);
    fn values(&self) -> Vec<Value>;
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self>;
    /// Refuses values that would break the ledger math later.
    fn check(&self) -> Result<(), String>;
}

fn int(v: i64) -> Value {
    Value::Integer(v)
}

fn opt(v: Option<i64>) -> Value {
    v.map(Value::Integer).unwrap_or(Value::Null)
}

fn opt32(v: Option<i32>) -> Value {
    opt(v.map(i64::from))
}

fn text(v: &str) -> Value {
    Value::Text(v.to_string())
}

fn flag(v: bool) -> Value {
    Value::Integer(v as i64)
}

macro_rules! columns {
    ($($c:literal),* $(,)?) => { &[$($c),*] };
}

impl Record for Debt {
    fn check(&self) -> Result<(), String> {
        Debt::check(self)
    }
    const TABLE: &'static str = "debts";
    const COLUMNS: &'static [&'static str] = columns![
        "id", "name", "category", "current_balance_minor", "original_balance_minor",
        "minimum_payment_minor", "scheduled_payment_minor", "payment_frequency",
        "apr_basis_points", "apr_is_promotional", "due_day_of_month", "closed_at", "notes",
        "sort_order", "created_at", "updated_at",
    ];
    fn id(&self) -> i64 { self.id }
    fn set_id(&mut self, id: i64) { self.id = id }
    fn values(&self) -> Vec<Value> {
        vec![
            int(self.id), text(&self.name), text(&self.category), int(self.current_balance_minor),
            opt(self.original_balance_minor), int(self.minimum_payment_minor),
            int(self.scheduled_payment_minor), text(&self.payment_frequency),
            opt32(self.apr_basis_points), flag(self.apr_is_promotional), opt32(self.due_day_of_month),
            opt(self.closed_at), text(&self.notes), int(self.sort_order.into()), int(self.created_at),
            int(self.updated_at),
        ]
    }
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Debt {
            id: r.get(0)?, name: r.get(1)?, category: r.get(2)?, current_balance_minor: r.get(3)?,
            original_balance_minor: r.get(4)?, minimum_payment_minor: r.get(5)?,
            scheduled_payment_minor: r.get(6)?, payment_frequency: r.get(7)?,
            apr_basis_points: r.get(8)?, apr_is_promotional: r.get(9)?, due_day_of_month: r.get(10)?,
            closed_at: r.get(11)?, notes: r.get(12)?, sort_order: r.get(13)?, created_at: r.get(14)?,
            updated_at: r.get(15)?,
        })
    }
}

impl Record for RecurringExpense {
    fn check(&self) -> Result<(), String> {
        RecurringExpense::check(self)
    }
    const TABLE: &'static str = "recurring_expenses";
    const COLUMNS: &'static [&'static str] = columns![
        "id", "name", "category", "amount_minor", "frequency", "due_day_of_month", "is_active",
        "ended_at", "notes", "sort_order", "created_at", "updated_at",
    ];
    fn id(&self) -> i64 { self.id }
    fn set_id(&mut self, id: i64) { self.id = id }
    fn values(&self) -> Vec<Value> {
        vec![
            int(self.id), text(&self.name), text(&self.category), int(self.amount_minor),
            text(&self.frequency), opt32(self.due_day_of_month), flag(self.is_active),
            opt(self.ended_at), text(&self.notes), int(self.sort_order.into()), int(self.created_at),
            int(self.updated_at),
        ]
    }
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(RecurringExpense {
            id: r.get(0)?, name: r.get(1)?, category: r.get(2)?, amount_minor: r.get(3)?,
            frequency: r.get(4)?, due_day_of_month: r.get(5)?, is_active: r.get(6)?,
            ended_at: r.get(7)?, notes: r.get(8)?, sort_order: r.get(9)?, created_at: r.get(10)?,
            updated_at: r.get(11)?,
        })
    }
}

impl Record for BalanceChange {
    fn check(&self) -> Result<(), String> {
        BalanceChange::check(self)
    }
    const TABLE: &'static str = "balance_changes";
    const COLUMNS: &'static [&'static str] = columns![
        "id", "subject_type", "subject_id", "field", "previous_minor", "new_minor", "delta_minor",
        "source", "subject_name", "note", "occurred_at",
    ];
    fn id(&self) -> i64 { self.id }
    fn set_id(&mut self, id: i64) { self.id = id }
    fn values(&self) -> Vec<Value> {
        vec![
            int(self.id), text(&self.subject_type), int(self.subject_id), text(&self.field),
            opt(self.previous_minor), int(self.new_minor), int(self.delta_minor), text(&self.source),
            text(&self.subject_name), self.note.as_deref().map(text).unwrap_or(Value::Null),
            int(self.occurred_at),
        ]
    }
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(BalanceChange {
            id: r.get(0)?, subject_type: r.get(1)?, subject_id: r.get(2)?, field: r.get(3)?,
            previous_minor: r.get(4)?, new_minor: r.get(5)?, delta_minor: r.get(6)?,
            source: r.get(7)?, subject_name: r.get(8)?, note: r.get(9)?, occurred_at: r.get(10)?,
        })
    }
}

impl Record for SavingsAccount {
    fn check(&self) -> Result<(), String> {
        SavingsAccount::check(self)
    }
    const TABLE: &'static str = "savings_accounts";
    const COLUMNS: &'static [&'static str] = columns![
        "id", "name", "institution", "current_balance_minor", "apy_basis_points", "purpose",
        "goal_minor", "closed_at", "notes", "sort_order", "created_at", "updated_at",
    ];
    fn id(&self) -> i64 { self.id }
    fn set_id(&mut self, id: i64) { self.id = id }
    fn values(&self) -> Vec<Value> {
        vec![
            int(self.id), text(&self.name), text(&self.institution), int(self.current_balance_minor),
            opt32(self.apy_basis_points), text(&self.purpose), opt(self.goal_minor), opt(self.closed_at),
            text(&self.notes), int(self.sort_order.into()), int(self.created_at), int(self.updated_at),
        ]
    }
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(SavingsAccount {
            id: r.get(0)?, name: r.get(1)?, institution: r.get(2)?, current_balance_minor: r.get(3)?,
            apy_basis_points: r.get(4)?, purpose: r.get(5)?, goal_minor: r.get(6)?,
            closed_at: r.get(7)?, notes: r.get(8)?, sort_order: r.get(9)?, created_at: r.get(10)?,
            updated_at: r.get(11)?,
        })
    }
}

impl Record for MetalLot {
    fn check(&self) -> Result<(), String> {
        MetalLot::check(self)
    }
    const TABLE: &'static str = "metal_lots";
    const COLUMNS: &'static [&'static str] = columns![
        "id", "vendor", "order_number", "purchased_at", "description", "metal", "quantity_milli",
        "unit_weight_micro_oz", "weight_label", "unit_price_minor", "extended_price_minor",
        "shipping_minor", "spot_price_minor", "source_file", "notes", "created_at",
    ];
    fn id(&self) -> i64 { self.id }
    fn set_id(&mut self, id: i64) { self.id = id }
    fn values(&self) -> Vec<Value> {
        vec![
            int(self.id), text(&self.vendor), text(&self.order_number), int(self.purchased_at),
            text(&self.description), text(&self.metal), int(self.quantity_milli),
            int(self.unit_weight_micro_oz), text(&self.weight_label), int(self.unit_price_minor),
            int(self.extended_price_minor), int(self.shipping_minor), opt(self.spot_price_minor),
            text(&self.source_file), text(&self.notes), int(self.created_at),
        ]
    }
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(MetalLot {
            id: r.get(0)?, vendor: r.get(1)?, order_number: r.get(2)?, purchased_at: r.get(3)?,
            description: r.get(4)?, metal: r.get(5)?, quantity_milli: r.get(6)?,
            unit_weight_micro_oz: r.get(7)?, weight_label: r.get(8)?, unit_price_minor: r.get(9)?,
            extended_price_minor: r.get(10)?, shipping_minor: r.get(11)?,
            spot_price_minor: r.get(12)?, source_file: r.get(13)?, notes: r.get(14)?,
            created_at: r.get(15)?,
        })
    }
}

impl Record for Holding {
    fn check(&self) -> Result<(), String> {
        Holding::check(self)
    }
    const TABLE: &'static str = "holdings";
    const COLUMNS: &'static [&'static str] = columns![
        "id", "account_name", "symbol", "description", "quantity_micros", "last_price_minor",
        "current_value_minor", "cost_basis_minor", "gain_loss_minor", "is_cash", "type", "as_of",
        "imported_at",
    ];
    fn id(&self) -> i64 { self.id }
    fn set_id(&mut self, id: i64) { self.id = id }
    fn values(&self) -> Vec<Value> {
        vec![
            int(self.id), text(&self.account_name), text(&self.symbol), text(&self.description),
            opt(self.quantity_micros), opt(self.last_price_minor), int(self.current_value_minor),
            opt(self.cost_basis_minor), opt(self.gain_loss_minor), flag(self.is_cash),
            text(&self.kind), int(self.as_of), int(self.imported_at),
        ]
    }
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Holding {
            id: r.get(0)?, account_name: r.get(1)?, symbol: r.get(2)?, description: r.get(3)?,
            quantity_micros: r.get(4)?, last_price_minor: r.get(5)?, current_value_minor: r.get(6)?,
            cost_basis_minor: r.get(7)?, gain_loss_minor: r.get(8)?, is_cash: r.get(9)?,
            kind: r.get(10)?, as_of: r.get(11)?, imported_at: r.get(12)?,
        })
    }
}
