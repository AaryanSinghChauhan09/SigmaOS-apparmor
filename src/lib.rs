//! SigmaOS-apparmor — Mandatory Access Control profile parser and mode manager.
//!
//! Validates AppArmor-style profile definitions, rejects path traversal (`..`),
//! tracks `enforce`/`complain`/`disable` modes, and renders `aa-status`-compatible JSON.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::path::{Component, Path};

/// Enforcement mode for a MAC profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileMode {
    /// Violations are blocked and logged.
    Enforce,
    /// Violations are logged only.
    Complain,
    /// Profile is disabled (symlinked into `disable/`).
    Disable,
}

impl ProfileMode {
    /// Parse a mode keyword.
    pub fn parse(raw: &str) -> Result<Self, AppArmorError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "enforce" => Ok(Self::Enforce),
            "complain" => Ok(Self::Complain),
            "disable" => Ok(Self::Disable),
            other => Err(AppArmorError::InvalidMode(other.to_string())),
        }
    }

    /// Canonical string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Complain => "complain",
            Self::Disable => "disable",
        }
    }
}

/// Errors raised by MAC profile validation and mode management.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AppArmorError {
    /// Unknown profile mode.
    #[error("invalid profile mode '{0}' (expected enforce|complain|disable)")]
    InvalidMode(String),
    /// Malformed or empty profile definition.
    #[error("invalid profile syntax: {0}")]
    InvalidProfile(&'static str),
    /// Unsafe path rule (`..` traversal or non-absolute executable).
    #[error("unsafe path '{0}': {1}")]
    UnsafePath(String, &'static str),
    /// Named profile not found in policy store.
    #[error("unknown profile '{0}'")]
    UnknownProfile(String),
}

/// Parsed MAC profile summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacProfile {
    /// Profile name / binary attachment path (e.g. `/usr/bin/firefox-esr`).
    pub name: String,
    /// Active mode.
    pub mode: ProfileMode,
    /// Declared path/capability rules.
    pub rules: Vec<String>,
}

/// Validate an attachment or rule path against traversal (`..`).
pub fn validate_profile_path(raw: &str) -> Result<String, AppArmorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppArmorError::UnsafePath(raw.to_string(), "empty path"));
    }
    if Path::new(trimmed)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(AppArmorError::UnsafePath(
            raw.to_string(),
            "parent traversal '..' is forbidden",
        ));
    }
    if !trimmed.starts_with('/') {
        return Err(AppArmorError::UnsafePath(
            raw.to_string(),
            "attachment path must be absolute",
        ));
    }
    Ok(trimmed.to_string())
}

/// Parse a minimal AppArmor profile block (`profile <name> [flags=(complain)] { ... }`).
pub fn parse_profile(input: &str) -> Result<MacProfile, AppArmorError> {
    let mut header_line: Option<&str> = None;
    let mut rules = Vec::new();
    let mut closed = false;

    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("abi ")
            || line.starts_with("include ")
        {
            continue;
        }
        if header_line.is_none() {
            if !line.ends_with('{') {
                return Err(AppArmorError::InvalidProfile(
                    "missing opening '{' in header",
                ));
            }
            header_line = Some(line);
            continue;
        }
        if line == "}" {
            closed = true;
            break;
        }
        rules.push(line.trim_end_matches(',').trim().to_string());
    }

    let hdr = header_line.ok_or(AppArmorError::InvalidProfile("empty profile"))?;
    if !closed {
        return Err(AppArmorError::InvalidProfile(
            "unterminated profile block (missing '}')",
        ));
    }

    let body = hdr.trim_end_matches('{').trim();
    let body = body.strip_prefix("profile ").unwrap_or(body).trim();
    let raw_name = body.split_whitespace().next().unwrap_or("");
    let name = validate_profile_path(raw_name)?;
    let mode = if body.contains("complain") {
        ProfileMode::Complain
    } else {
        ProfileMode::Enforce
    };

    Ok(MacProfile { name, mode, rules })
}

/// Policy store managing loaded MAC profiles.
#[derive(Debug, Default, Clone)]
pub struct PolicyStore {
    profiles: BTreeMap<String, MacProfile>,
}

impl PolicyStore {
    /// Register or replace a [`MacProfile`].
    pub fn insert(&mut self, profile: MacProfile) {
        self.profiles.insert(profile.name.clone(), profile);
    }

    /// Transition an existing profile to `mode`.
    pub fn set_mode(&mut self, name: &str, mode: ProfileMode) -> Result<(), AppArmorError> {
        let p = self
            .profiles
            .get_mut(name)
            .ok_or_else(|| AppArmorError::UnknownProfile(name.to_string()))?;
        p.mode = mode;
        Ok(())
    }

    /// Count profiles by [`ProfileMode`].
    pub fn counts(&self) -> (usize, usize, usize) {
        let mut enf = 0;
        let mut comp = 0;
        let mut dis = 0;
        for p in self.profiles.values() {
            match p.mode {
                ProfileMode::Enforce => enf += 1,
                ProfileMode::Complain => comp += 1,
                ProfileMode::Disable => dis += 1,
            }
        }
        (enf, comp, dis)
    }

    /// Render `aa-status`-compatible JSON summary.
    pub fn status_json(&self) -> String {
        let (enf, comp, dis) = self.counts();
        format!(
            "{{\"loaded\":{},\"enforce\":{},\"complain\":{},\"disable\":{}}}",
            self.profiles.len(),
            enf,
            comp,
            dis
        )
    }
}
