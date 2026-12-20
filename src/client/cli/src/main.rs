//! `vex` — Operator CLI for dispatching E2E encrypted commands and files.

fn main() {
    let (proto, crypto) = vex_client_core::core_versions();
    println!("vex cli initialized (proto v{proto}, crypto v{crypto})");
}
