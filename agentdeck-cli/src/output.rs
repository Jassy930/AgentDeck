//! 稳定的输出与退出码契约。E2E 断言对象。
//!
//! Exit codes (per spec §README):
//!   0  success
//!   2  usage error
//!   3  protocol error
//!   4  transport error
//!   5  selfcheck / session failure
//!   130  session live interrupted by SIGINT

use agentdeck_protocol::ProtocolError;

#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Protocol(ProtocolError),
    Transport(String),
    Session(ProtocolError),
    Json(serde_json::Error),
    NoResponse,
    #[cfg(unix)]
    Interrupted,
}

impl CliError {
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol(ProtocolError {
            code: "protocol".into(),
            message: message.into(),
            diagnostic_ref: None,
        })
    }

    pub fn session(code: &str, message: impl Into<String>) -> Self {
        Self::Session(ProtocolError {
            code: code.into(),
            message: message.into(),
            diagnostic_ref: None,
        })
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => 2,
            Self::Protocol(_) | Self::Json(_) | Self::NoResponse => 3,
            Self::Transport(_) => 4,
            Self::Session(_) => 5,
            #[cfg(unix)]
            Self::Interrupted => 130,
        }
    }

    fn code_str(&self) -> &str {
        match self {
            Self::Usage(_) => "usage",
            Self::Protocol(err) | Self::Session(err) => &err.code,
            Self::Json(_) | Self::NoResponse => "protocol",
            Self::Transport(_) => "transport",
            #[cfg(unix)]
            Self::Interrupted => "interrupted",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::Usage(m) | Self::Transport(m) => m.clone(),
            Self::Protocol(err) | Self::Session(err) => err.message.clone(),
            Self::Json(e) => format!("JSON error: {e}"),
            Self::NoResponse => "daemon closed without response".to_string(),
            #[cfg(unix)]
            Self::Interrupted => "session live interrupted by SIGINT".into(),
        }
    }
}

impl From<serde_json::Error> for CliError {
    fn from(e: serde_json::Error) -> Self {
        CliError::Json(e)
    }
}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        CliError::Transport(e.to_string())
    }
}

pub fn render(value: &serde_json::Value, pretty: bool) -> String {
    if pretty {
        serde_json::to_string_pretty(value).expect("json")
    } else {
        serde_json::to_string(value).expect("json")
    }
}

pub fn error_envelope(err: &CliError) -> serde_json::Value {
    let mut error = serde_json::json!({ "code": err.code_str(), "message": err.message() });
    if let CliError::Protocol(detail) | CliError::Session(detail) = err
        && let Some(reference) = &detail.diagnostic_ref
    {
        error["diagnosticRef"] = reference.clone().into();
    }
    serde_json::json!({ "error": error })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_contract() {
        assert_eq!(CliError::Usage("x".into()).exit_code(), 2);
        assert_eq!(CliError::protocol("x").exit_code(), 3);
        assert_eq!(CliError::Transport("x".into()).exit_code(), 4);
        assert_eq!(CliError::session("session", "x").exit_code(), 5);
        assert_eq!(CliError::NoResponse.exit_code(), 3);
    }

    #[test]
    fn error_envelope_has_code_and_message() {
        let v = error_envelope(&CliError::protocol("boom"));
        assert_eq!(v["error"]["code"], "protocol");
        assert_eq!(v["error"]["message"], "boom");
    }

    /// C5 fix: when the daemon attaches a specific `error.code`
    /// (e.g. `cc-not-installed`), the CLI envelope surfaces it
    /// instead of the literal `"session"` discriminator.
    #[test]
    fn error_envelope_propagates_daemon_code() {
        let v = error_envelope(&CliError::session("cc-not-installed", "no claude binary"));
        assert_eq!(v["error"]["code"], "cc-not-installed");
        assert_eq!(v["error"]["message"], "no claude binary");
    }

    #[test]
    fn exit_for_json_error_is_protocol() {
        let je: serde_json::Error =
            serde_json::from_str::<serde_json::Value>("not json").unwrap_err();
        assert_eq!(CliError::Json(je).exit_code(), 3);
    }
}
