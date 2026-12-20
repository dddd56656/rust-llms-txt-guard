use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LtgError {
    Cli(String),
    Io { path: String, message: String },
    Parse { path: String, message: String },
    Policy { path: String, message: String },
}

impl LtgError {
    pub fn cli(msg: impl Into<String>) -> Self {
        Self::Cli(msg.into())
    }

    pub fn io(path: impl Into<String>, msg: impl Into<String>) -> Self {
        Self::Io {
            path: path.into(),
            message: msg.into(),
        }
    }

    pub fn parse(path: impl Into<String>, msg: impl Into<String>) -> Self {
        Self::Parse {
            path: path.into(),
            message: msg.into(),
        }
    }

    pub fn policy(path: impl Into<String>, msg: impl Into<String>) -> Self {
        Self::Policy {
            path: path.into(),
            message: msg.into(),
        }
    }
}

impl fmt::Display for LtgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cli(msg) => write!(f, "cli error: {msg}"),
            Self::Io { path, message } => write!(f, "io error ({path}): {message}"),
            Self::Parse { path, message } => write!(f, "parse error ({path}): {message}"),
            Self::Policy { path, message } => write!(f, "policy error ({path}): {message}"),
        }
    }
}

impl std::error::Error for LtgError {}
