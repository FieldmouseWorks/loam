//! Deterministic `loam-switch` exit codes and structured error/output types
//! (`M2_SPEC.md` §6.1).

use std::fmt;
use std::process::ExitCode;

use serde::Serialize;

/// Deterministic CLI exit codes specified by `M2_SPEC.md` §6.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SwitchExit {
    Ok = 0,
    Operational = 1,
    Usage = 2,
    DowngradeOrReplay = 3,
    Pending = 4,
    Activation = 5,
    TrialBootRequired = 6,
    MigrationRequired = 7,
    Rejected = 8,
}

impl SwitchExit {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn code_name(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Operational => "OPERATIONAL",
            Self::Usage => "USAGE",
            Self::DowngradeOrReplay => "DOWNGRADE_OR_REPLAY",
            Self::Pending => "PENDING",
            Self::Activation => "ACTIVATION",
            Self::TrialBootRequired => "TRIAL_BOOT_REQUIRED",
            Self::MigrationRequired => "MIGRATION_REQUIRED",
            Self::Rejected => "REJECTED",
        }
    }

    pub fn to_exit_code(self) -> ExitCode {
        ExitCode::from(self as u8)
    }
}

#[derive(Debug)]
pub struct SwitchError {
    pub exit: SwitchExit,
    pub message: String,
}

impl SwitchError {
    pub fn new(exit: SwitchExit, message: impl Into<String>) -> Self {
        Self {
            exit,
            message: message.into(),
        }
    }

    pub fn operational(msg: impl Into<String>) -> Self {
        Self::new(SwitchExit::Operational, msg)
    }

    pub fn downgrade_or_replay(msg: impl Into<String>) -> Self {
        Self::new(SwitchExit::DowngradeOrReplay, msg)
    }

    pub fn pending(msg: impl Into<String>) -> Self {
        Self::new(SwitchExit::Pending, msg)
    }

    pub fn activation(msg: impl Into<String>) -> Self {
        Self::new(SwitchExit::Activation, msg)
    }

    pub fn trial_boot_required(msg: impl Into<String>) -> Self {
        Self::new(SwitchExit::TrialBootRequired, msg)
    }

    pub fn migration_required(msg: impl Into<String>) -> Self {
        Self::new(SwitchExit::MigrationRequired, msg)
    }

    pub fn rejected(msg: impl Into<String>) -> Self {
        Self::new(SwitchExit::Rejected, msg)
    }
}

impl fmt::Display for SwitchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.exit.code_name(), self.message)
    }
}

impl std::error::Error for SwitchError {}

impl From<anyhow::Error> for SwitchError {
    fn from(err: anyhow::Error) -> Self {
        Self::operational(format!("{err:#}"))
    }
}

pub type SwitchResult<T> = std::result::Result<T, SwitchError>;

#[derive(Debug, Serialize)]
pub struct SwitchErrorJson<'a> {
    pub ok: bool,
    pub code: &'a str,
    pub exit_code: u8,
    pub error: &'a str,
}

pub fn emit_switch_error(err: &SwitchError, json_mode: bool) -> ExitCode {
    if json_mode {
        let out = SwitchErrorJson {
            ok: false,
            code: err.exit.code_name(),
            exit_code: err.exit.as_u8(),
            error: &err.message,
        };
        println!("{}", serde_json::to_string_pretty(&out).expect("json"));
    } else {
        eprintln!(
            "loam-switch error[{} / exit {}]: {}",
            err.exit.code_name(),
            err.exit.as_u8(),
            err.message
        );
    }
    err.exit.to_exit_code()
}
