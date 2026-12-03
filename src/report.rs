//! Warnings, findings and exit codes (design §11).

use std::process::ExitCode;

pub const EXIT_ERROR: u8 = 1;
pub const EXIT_INCOMPLETE: u8 = 2;

/// Collected while a command runs. Never holds secret values.
#[derive(Debug, Default)]
pub struct Report {
    pub warnings: Vec<String>,
    /// Anything that makes the result incomplete, partial or unverified.
    pub problems: Vec<String>,
}

impl Report {
    pub fn warn(&mut self, msg: impl Into<String>) {
        self.warnings.push(msg.into());
    }

    pub fn problem(&mut self, msg: impl Into<String>) {
        self.problems.push(msg.into());
    }

    pub fn complete(&self) -> bool {
        self.problems.is_empty()
    }

    /// `0` complete, `2` incomplete. Operational errors (`1`) are returned as `Err`.
    pub fn exit_code(&self) -> ExitCode {
        if self.complete() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(EXIT_INCOMPLETE)
        }
    }

    pub fn print(&self) {
        for w in &self.warnings {
            eprintln!("warning: {w}");
        }
        for p in &self.problems {
            eprintln!("  ✗ {p}");
        }
    }
}
