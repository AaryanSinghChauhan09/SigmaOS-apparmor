use pretty_assertions::assert_eq;
use sigmaos_apparmor_lib::{parse_profile, AppArmorError, PolicyStore, ProfileMode};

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
