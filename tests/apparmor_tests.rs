use pretty_assertions::assert_eq;
use sigmaos_apparmor_lib::{parse_profile, AppArmorError, PolicyStore, ProfileMode};
use std::fs;
use std::path::PathBuf;

#[test]
fn parse_profile_and_transition_mode_aaa() {
    // Arrange
    let raw = "\
# SigmaOS profile
abi <abi/4.0>,
profile /usr/bin/sigmaos-doctor flags=(complain) {
  /etc/sigmaos-release r,
  /run/sigmaos/** r,
}
";
    let mut store = PolicyStore::default();

    // Act
    let prof = parse_profile(raw).expect("valid MAC profile");
    assert_eq!(prof.mode, ProfileMode::Complain);
    store.insert(prof);
    store
        .set_mode("/usr/bin/sigmaos-doctor", ProfileMode::Enforce)
        .unwrap();

    // Assert
    assert_eq!(store.counts(), (1, 0, 0));
    assert_eq!(
        store.status_json(),
        "{\"loaded\":1,\"enforce\":1,\"complain\":0,\"disable\":0}"
    );
}

#[test]
fn parse_profile_rejects_traversal_and_unclosed_aaa() {
    // Arrange
    let traversal = "profile /usr/../bin/sh {\n}\n";
    let unclosed = "profile /usr/bin/demo {\n  /tmp/** r,\n";

    // Act & Assert
    assert!(matches!(
        parse_profile(traversal),
        Err(AppArmorError::UnsafePath(_, _))
    ));
    assert_eq!(
        parse_profile(unclosed),
        Err(AppArmorError::InvalidProfile(
            "unterminated profile block (missing '}')"
        ))
    );
}

#[test]
fn parse_header_forms_aaa() {
    // Arrange — the three header spellings AppArmor accepts.
    let named = "profile firefox /usr/lib/firefox/firefox {\n  /etc/** r,\n}\n";
    let bare_path = "/usr/bin/sigmaos-doctor {\n  /run/** r,\n}\n";
    let bare_flags = "/usr/bin/cupsd flags=(complain) {\n  /var/spool/** rw,\n}\n";

    // Act
    let p_named = parse_profile(named).expect("named profile");
    let p_path = parse_profile(bare_path).expect("bare path profile");
    let p_flags = parse_profile(bare_flags).expect("flags profile");

    // Assert
    assert_eq!(p_named.name, "firefox");
    assert_eq!(p_named.mode, ProfileMode::Enforce);
    assert_eq!(p_path.name, "/usr/bin/sigmaos-doctor");
    assert_eq!(p_flags.name, "/usr/bin/cupsd");
    assert_eq!(p_flags.mode, ProfileMode::Complain);
}

#[test]
fn load_dir_scans_profiles_and_disable_symlinks_aaa() {
    // Arrange — /etc/apparmor.d-style tree in a temp dir.
    let dir = std::env::temp_dir().join(format!("sigmaos-apparmor-test-{}", std::process::id()));
    let disable = dir.join("disable");
    fs::create_dir_all(&disable).expect("create policy dir");
    fs::write(
        dir.join("usr.bin.one"),
        "profile one /usr/bin/one {\n  /etc/** r,\n}\n",
    )
    .expect("write profile one");
    fs::write(
        dir.join("usr.bin.two"),
        "/usr/bin/two flags=(complain) {\n  /tmp/** rw,\n}\n",
    )
    .expect("write profile two");
    #[cfg(unix)]
    std::os::unix::fs::symlink("../usr.bin.one", disable.join("usr.bin.one"))
        .expect("create disable symlink");

    let mut store = PolicyStore::default();

    // Act
    let loaded = store.load_dir(&dir).expect("scan policy dir");

    // Assert
    assert_eq!(loaded, 2);
    assert_eq!(store.get("one").map(|p| p.mode), Some(ProfileMode::Disable));
    assert_eq!(
        store.get("/usr/bin/two").map(|p| p.mode),
        Some(ProfileMode::Complain)
    );
    assert_eq!(store.counts(), (0, 1, 1));

    // Cleanup
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_dir_missing_path_fails_fast_aaa() {
    // Arrange
    let mut store = PolicyStore::default();
    let missing = PathBuf::from("/nonexistent/sigmaos-apparmor-dir");

    // Act
    let result = store.load_dir(&missing);

    // Assert — deterministic failure path, not a silent empty store.
    assert!(matches!(result, Err(AppArmorError::ScanFailed(_, _))));
}

#[test]
fn cli_help_version_and_json_profile_validate() {
    // Arrange
    let bin = env!("CARGO_BIN_EXE_sigmaos-apparmor");
    let dir = std::env::temp_dir().join(format!("aa-cli-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let prof = dir.join("usr.bin.demo");
    fs::write(&prof, "profile demo /usr/bin/demo {\n  /etc/** r,\n}\n").unwrap();

    // Act
    let ver = std::process::Command::new(bin)
        .arg("--version")
        .output()
        .expect("version");
    let out = std::process::Command::new(bin)
        .args([
            "--profiles-dir",
            dir.to_str().unwrap(),
            "--profile",
            prof.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("json");
    let bad = std::process::Command::new(bin)
        .arg("--unknown-flag")
        .output()
        .expect("bad");

    // Assert
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("sigmaos-apparmor"));
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"enforce\":1"));
    assert!(stdout.contains("\"demo\""));
    assert_eq!(bad.status.code(), Some(2));
    let _ = fs::remove_dir_all(&dir);
}
