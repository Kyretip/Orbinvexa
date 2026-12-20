//! Interactive runtime hot-reload management console adapter.

pub mod stdin;

pub use stdin::{ConsoleCommand, execute_console_command, parse_console_command, run_stdin_console};
