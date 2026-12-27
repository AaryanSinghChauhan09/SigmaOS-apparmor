//! SigmaOS-apparmor — Mandatory Access Control profile parser and mode manager.
//!
//! Validates AppArmor-style profile definitions, rejects path traversal (`..`),
//! tracks `enforce`/`complain`/`disable` modes, scans policy directories the
//! way `aa-status` does (including the `disable/` override directory), and
//! renders status output.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::fs;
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
    /// Filesystem failure while scanning a policy directory.
    #[error("cannot scan '{0}': {1}")]
    ScanFailed(String, String),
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

/// Split a profile header body (the text before `{`) into its attachment
/// path, optional profile name, and flags.
///
/// Supported header forms:
/// - `/usr/bin/tool {`
/// - `/usr/bin/tool flags=(complain) {`
/// - `profile tool /usr/bin/tool {`
/// - `profile tool /usr/bin/tool flags=(complain) {`
fn parse_header(body: &str) -> Result<(String, ProfileMode), AppArmorError> {
    let tokens: Vec<&str> = body.split_whitespace().collect();
    if tokens.is_empty() {
        return Err(AppArmorError::InvalidProfile("empty profile header"));
    }

    let mut idx = 0;
    let mut explicit_name: Option<String> = None;
    if tokens[0] == "profile" {
        idx = 1;
        // `profile <name> <path>` and `profile <path>` are both valid;
        // a token starting with '/' is the attachment, not a name.
        if let Some(tok) = tokens.get(idx) {
            if !tok.starts_with('/') {
                explicit_name = Some((*tok).to_string());
                idx += 1;
            }
        } else {
            return Err(AppArmorError::InvalidProfile(
                "'profile' keyword without a name or path",
            ));
        }
    }

    let mut attachment: Option<String> = None;
    let mut complain = false;
    while let Some(tok) = tokens.get(idx) {
        idx += 1;
        if let Some(flags) = tok.strip_prefix("flags=(") {
            if let Some(inner) = flags.strip_suffix(')') {
                for flag in inner.split(',') {
                    // enforce is the default; other flags (attach_disconnected,
                    // exec, change_profile, ...) do not alter the mode.
                    if flag.trim() == "complain" {
                        complain = true;
                    }
                }
            }
        } else if tok.starts_with('/') {
            attachment = Some(validate_profile_path(tok)?);
        }
    }

    let attachment = attachment.ok_or(AppArmorError::InvalidProfile(
        "profile header has no absolute attachment path",
    ))?;
    let name = explicit_name.unwrap_or_else(|| attachment.clone());

    let mode = if complain {
        ProfileMode::Complain
    } else {
        ProfileMode::Enforce
    };
    Ok((name, mode))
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
    let (name, mode) = parse_header(body)?;

    Ok(MacProfile { name, mode, rules })
}

/// Policy store managing loaded MAC profiles.
#[derive(Debug, Default, Clone)]
pub struct PolicyStore {
    profiles: BTreeMap<String, MacProfile>,
}

/// Derive a policy-file identifier from a path the way the AppArmor
/// loader does: the full file name, or the symlink target name under
/// `disable/`. Dotted policy names like `usr.bin.foo` must not be
/// truncated at the last dot.
fn profile_name_for(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

impl PolicyStore {
    /// Register or replace a [`MacProfile`].
    pub fn insert(&mut self, profile: MacProfile) {
        self.profiles.insert(profile.name.clone(), profile);
    }

    /// Look up a profile by name.
    pub fn get(&self, name: &str) -> Option<&MacProfile> {
        self.profiles.get(name)
    }

    /// Iterate all loaded profiles in name order.
    pub fn iter(&self) -> impl Iterator<Item = &MacProfile> {
        self.profiles.values()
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

    /// Scan a policy directory (`/etc/apparmor.d`-style).
    ///
    /// Every regular file directly inside `dir` is parsed as a profile.
    /// Entries inside `dir/disable/` mark the same-named profile
    /// [`ProfileMode::Disable`] — matching the AppArmor disable-symlink
    /// convention. Returns the number of profiles loaded.
    pub fn load_dir(&mut self, dir: &Path) -> Result<usize, AppArmorError> {
        let entries = fs::read_dir(dir)
            .map_err(|e| AppArmorError::ScanFailed(dir.display().to_string(), e.to_string()))?;

        let mut loaded = 0usize;
        let mut disabled_names = Vec::new();
        // Policy files are named independently of the header profile name
        // (e.g. file `usr.bin.foo` may declare `profile foo /usr/bin/foo`).
        // `disable/` entries match the file name, so keep the mapping.
        let mut file_to_name: BTreeMap<String, String> = BTreeMap::new();

        for entry in entries {
            let entry = entry
                .map_err(|e| AppArmorError::ScanFailed(dir.display().to_string(), e.to_string()))?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|e| {
                AppArmorError::ScanFailed(path.display().to_string(), e.to_string())
            })?;

            if file_type.is_dir() {
                if path.file_name().is_some_and(|n| n == "disable") {
                    disabled_names = self.scan_disable_dir(&path)?;
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }

            let content = fs::read_to_string(&path).map_err(|e| {
                AppArmorError::ScanFailed(path.display().to_string(), e.to_string())
            })?;
            match parse_profile(&content) {
                Ok(prof) => {
                    let stem = profile_name_for(&path);
                    if !stem.is_empty() {
                        file_to_name.insert(stem, prof.name.clone());
                    }
                    self.insert(prof);
                    loaded += 1;
                }
                // Tolerate non-profile files (cache dirs, docs) by name.
                Err(AppArmorError::InvalidProfile(_)) => continue,
                Err(e) => {
                    return Err(AppArmorError::ScanFailed(
                        path.display().to_string(),
                        e.to_string(),
                    ));
                }
            }
        }

        for disabled in disabled_names {
            // A disable entry names a policy file; resolve it through the
            // stem map first, then fall back to a literal profile name.
            let name = file_to_name.get(&disabled).cloned().unwrap_or(disabled);
            if let Some(p) = self.profiles.get_mut(&name) {
                p.mode = ProfileMode::Disable;
            } else {
                self.insert(MacProfile {
                    name,
                    mode: ProfileMode::Disable,
                    rules: Vec::new(),
                });
            }
        }

        Ok(loaded)
    }

    /// Collect candidate policy identifiers disabled via `dir/disable/`.
    /// Each entry contributes its own name plus — for symlinks — the
    /// resolved target's file name, so both `disable/foo -> ../foo` and
    /// `disable/foo -> /etc/apparmor.d/bar` mark the right profile.
    fn scan_disable_dir(&self, dir: &Path) -> Result<Vec<String>, AppArmorError> {
        let entries = fs::read_dir(dir)
            .map_err(|e| AppArmorError::ScanFailed(dir.display().to_string(), e.to_string()))?;
        let mut names: Vec<String> = Vec::new();
        let mut push = |name: String| {
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        };
        for entry in entries {
            let entry = entry
                .map_err(|e| AppArmorError::ScanFailed(dir.display().to_string(), e.to_string()))?;
            let path = entry.path();
            push(profile_name_for(&path));
            if fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                if let Ok(resolved) = fs::canonicalize(&path) {
                    push(profile_name_for(&resolved));
                }
            }
        }
        Ok(names)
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

    /// Render one JSON object per profile: name + mode.
    pub fn profiles_json(&self) -> String {
        let items: Vec<String> = self
            .profiles
            .values()
            .map(|p| {
                format!(
                    "{{\"name\":\"{}\",\"mode\":\"{}\"}}",
                    p.name.replace('"', "\\\""),
                    p.mode.as_str()
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }
}
