---
name: sigmaos-apparmor-maintenance
description: Maintenance rules, current status, competitor gap analysis, and verification gates for SigmaOS-apparmor.
---

# SigmaOS-apparmor — Component Maintenance Skill

Use this skill whenever modifying `SigmaOS-apparmor` code, tests, manifests, or documentation.

## 1. Component Identity

| Field | Value |
|-------|-------|
| **Name** | `SigmaOS-apparmor` |
| **Kebab** | `apparmor` |
| **Description** | Mandatory Access Control profile parser and mode manager |
| **Version** | 0.1.0 |
| **Kind** | component |
| **Category** | Security |
| **Language** | rust |
| **License** | GPL-3.0-or-later |
| **Tier** | Tier 2 |
| **Provides** | apparmor, mac-profiles |
| **Depends on** | None declared |

## 2. Current Status

- **Working State:** Implemented — see `src/lib.rs` + `src/main.rs`; domain logic is real, not scaffold.
- **Maturity:** Beta
- **Test Evidence:** 5 AAA tests — header forms (named/bare/flags), traversal+unclosed rejection, PolicyStore mode transitions, load_dir profile scan + disable/ symlink resolution, ScanFailed failure path; fmt/clippy clean.
- **Next Milestone:** aa-status parity: per-profile rule detail, hat/subprofile parsing, complain-mode log tailing; .deb packaging for trixie-sigmaos overlay
- **CI Workflows:** see `.github/workflows/`
- **Git State:** `main`, pushed to origin.

## 3. Rules & Guidelines

### 3.1 Non-Negotiable Directives (all SigmaOS repos)

- **SigmaOS Identity Only:** No upstream distro names, trademarks, or project references in shipped code, CLI output, comments, or UI strings. Internal skills and gap matrices may name competitors for benchmarking only.
- **No Demo, No Stub:** Every scaffold, `todo!()`, `unimplemented!()`, or dummy output must be real, tested, production-ready code before the work is considered done.
- **No Unsafe Code:** Rust crates enforce `#![forbid(unsafe_code)]` at the crate root. Exceptions only for kernel/driver/FFI crates with explicit, justified, reviewed `unsafe` blocks.
- **GPL-3.0-or-later:** All SigmaOS components carry `GPL-3.0-or-later`. Never introduce an incompatible license or strip license headers.
- **Zero Hardcoded Secrets:** No API keys, tokens, passwords, or private keys in source, configuration files, or logs.

### 3.2 Component-Specific Rules

- **Parser safety:** profile parsing must reject path traversal (`..`) and unclosed stanzas; symlinked `disable/` entries resolve before mode transitions.
- **Mode semantics:** enforce/complain/disable transitions go through `PolicyStore`; never mutate live kernel policy from unit tests — tests use tempdirs only.
- **No live MAC ops in tests:** all tests are offline; kernel `securityfs`/`apparmorfs` writes are out of scope for `cargo test`.

### 3.3 Build & Test Commands

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

Gates are offline-safe. AAA pattern mandatory for new tests; failure/malformed-input paths must be covered.

### 3.4 Competitor Gap Analysis

| Capability | Reference (AppArmor parser-utils, aa-status, SELinux semanage, Qubes OS XenStore policies) | SigmaOS-apparmor |
|---|---|---|
| Profile parse + mode store | aa-status/genparser | implemented | parser + PolicyStore; rule-detail parity pending |
| Complain-mode log tailing | audit logs | missing | next milestone |
| Hat/subprofile parsing | aa-change_profile | missing | next milestone |
| Packaging | .deb overlay | missing | trixie-sigmaos suite |

### 3.5 Security & Documentation Notes

- Fail-fast errors; no silent fallback to insecure defaults.
- Destructive operations default to dry-run where applicable.
- Docs live in `README.md` + GitHub Wiki; keep `docs/` minimal.

## 4. Verification Checklist Before Commit

- [ ] `cargo fmt --all -- --check` clean
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` clean
- [ ] `cargo test` green (AAA tests for every new path)
- [ ] `COMPONENT.toml` maturity/test_evidence updated
- [ ] `STATUS.md` / `AI-AGENT-STATUS.md` regenerated
- [ ] Commit on `main`, push `origin main`
