//! `vex-node` — Target execution agent connected to `vex-hub`.

fn main() {
    let (proto, crypto) = vex_client_core::core_versions();
    println!("vex-node initialized (proto v{proto}, crypto v{crypto})");
}
