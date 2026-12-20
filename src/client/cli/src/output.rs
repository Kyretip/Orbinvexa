//! Fixed-schema agent-first JSON output (`--json`) and human-readable formatter.

use proto::ErrorCode;
use serde::Serialize;

/// Fixed single-line JSON output schema emitted when `--json` is enabled.
///
/// Guarantees a stable contract for autonomous agents and shell pipelines:
/// `{"ok":bool,"exit_code":i32,"stdout":string,"stderr":string,"error_code":string|null,"duration_ms":u64}`
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentJsonOutput {
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub error_code: Option<String>,
    pub duration_ms: u64,
}

impl AgentJsonOutput {
    /// Builds a successful JSON output envelope.
    pub fn success(stdout: String, stderr: String, exit_code: i32, duration_ms: u64) -> Self {
        Self {
            ok: exit_code == 0,
            exit_code,
            stdout,
            stderr,
            error_code: None,
            duration_ms,
        }
    }

    /// Builds an error JSON output envelope with a structured [`ErrorCode`].
    pub fn failure(code: ErrorCode, message: String, duration_ms: u64) -> Self {
        Self {
            ok: false,
            exit_code: 1,
            stdout: String::new(),
            stderr: message,
            error_code: Some(format!("{code:?}")),
            duration_ms,
        }
    }

    /// Serializes into a compact single-line JSON string (never multi-line).
    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            r#"{"ok":false,"exit_code":1,"stdout":"","stderr":"json serialization failed","error_code":"InternalError","duration_ms":0}"#
                .to_string()
        })
    }
}
