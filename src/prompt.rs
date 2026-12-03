//! User interaction. Passphrases come only from the terminal (design §11).

use std::{
    collections::VecDeque,
    io::{BufRead, IsTerminal, Write},
};

use anyhow::{Result, bail};
use zeroize::Zeroizing;

pub const MIN_PASSPHRASE: usize = 12;

pub trait Interaction {
    /// Whether questions can be asked at all (a TTY is attached).
    fn interactive(&self) -> bool;
    /// Read a passphrase without echo.
    fn passphrase(&mut self, prompt: &str) -> Result<Zeroizing<String>>;
    /// Read a line of text; empty input returns `default`.
    fn line(&mut self, prompt: &str, default: &str) -> Result<String>;

    fn confirm(&mut self, question: &str, default: bool) -> Result<bool> {
        let hint = if default { "Y/n" } else { "y/N" };
        loop {
            let answer = self.line(&format!("{question} [{hint}] "), "")?;
            match answer.trim().to_ascii_lowercase().as_str() {
                "" => return Ok(default),
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => eprintln!("Please answer y or n."),
            }
        }
    }

    /// Ask for a new passphrase twice and apply the strength check.
    fn new_passphrase(&mut self) -> Result<Zeroizing<String>> {
        loop {
            let first = self.passphrase("New passphrase: ")?;
            if let Err(why) = check_strength(&first) {
                eprintln!("{why}");
                continue;
            }
            let second = self.passphrase("Repeat passphrase: ")?;
            if *first == *second {
                return Ok(first);
            }
            eprintln!("Passphrases do not match; try again.");
        }
    }
}

// ponytail: length and variety only; a zxcvbn-style estimator if users pick weak phrases.
pub fn check_strength(pass: &str) -> Result<(), String> {
    let chars = pass.chars().count();
    if chars < MIN_PASSPHRASE {
        return Err(format!(
            "Passphrase too short: use at least {MIN_PASSPHRASE} characters (anyone with the repository can guess offline)."
        ));
    }
    let mut distinct: Vec<char> = pass.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 5 {
        return Err("Passphrase too repetitive; use more varied characters.".into());
    }
    Ok(())
}

/// The real terminal.
pub struct Terminal;

impl Interaction for Terminal {
    fn interactive(&self) -> bool {
        std::io::stdin().is_terminal()
    }

    fn passphrase(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        if !self.interactive() {
            bail!("a passphrase is required, but no terminal is attached");
        }
        Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
    }

    fn line(&mut self, prompt: &str, default: &str) -> Result<String> {
        if !self.interactive() {
            bail!("input is required, but no terminal is attached");
        }
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        let mut buf = String::new();
        if std::io::stdin().lock().read_line(&mut buf)? == 0 {
            bail!("input closed");
        }
        let answer = buf.trim_end_matches(['\r', '\n']);
        Ok(if answer.is_empty() { default } else { answer }.to_string())
    }
}

/// Pre-recorded answers, for tests. `None` means no terminal is attached.
#[derive(Debug, Default)]
pub struct Scripted {
    pub answers: Option<VecDeque<String>>,
    /// Prompts seen, for assertions.
    pub asked: Vec<String>,
}

impl Scripted {
    pub fn new(answers: &[&str]) -> Self {
        Self {
            answers: Some(answers.iter().map(|s| s.to_string()).collect()),
            asked: vec![],
        }
    }

    pub fn detached() -> Self {
        Self::default()
    }

    fn next(&mut self, prompt: &str) -> Result<String> {
        self.asked.push(prompt.to_string());
        match &mut self.answers {
            None => bail!("no terminal is attached"),
            Some(a) => a
                .pop_front()
                .ok_or_else(|| anyhow::anyhow!("unexpected prompt: {prompt}")),
        }
    }
}

impl Interaction for Scripted {
    fn interactive(&self) -> bool {
        self.answers.is_some()
    }

    fn passphrase(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        self.next(prompt).map(Zeroizing::new)
    }

    fn line(&mut self, prompt: &str, default: &str) -> Result<String> {
        let answer = self.next(prompt)?;
        Ok(if answer.is_empty() {
            default.to_string()
        } else {
            answer
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strength() {
        assert!(check_strength("short").is_err());
        assert!(check_strength("aaaaaaaaaaaaaaaa").is_err());
        assert!(check_strength("correct horse battery").is_ok());
    }

    #[test]
    fn new_passphrase_retries() {
        let mut s = Scripted::new(&[
            "weak",
            "correct horse battery",
            "typo",
            "correct horse battery",
            "correct horse battery",
        ]);
        assert_eq!(&*s.new_passphrase().unwrap(), "correct horse battery");
        assert_eq!(s.asked.len(), 5);
    }

    #[test]
    fn confirm_defaults() {
        let mut s = Scripted::new(&["", "n", "maybe", "YES"]);
        assert!(s.confirm("Seal now?", true).unwrap());
        assert!(!s.confirm("Seal now?", true).unwrap());
        assert!(s.confirm("Seal now?", false).unwrap());
        assert!(Scripted::detached().confirm("?", true).is_err());
    }
}
