//! Fetches a few live quotes: cargo run -p ql-quotes --example live -- GOLD FXAIX
fn main() {
    let c = ql_quotes::Client::new();
    for arg in std::env::args().skip(1) {
        let r = if ql_core::categories::METALS.iter().any(|(m, _, _)| *m == arg) { c.metal(&arg) } else { c.security(&arg) };
        match r {
            Ok(p) => println!("{arg}: {}", ql_core::Money::from_minor(p)),
            Err(e) => println!("{arg}: {e}"),
        }
    }
}
