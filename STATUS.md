# SigmaOS-apparmor — Status, Connections & AI Agent Rules

> **Last Inspected:** 2026-12-24 · **License:** `GPL-3.0-or-later` · **Maturity:** `Beta`

## 1. Current Working Status

- **Description:** Mandatory Access Control profile parser and mode manager for SigmaOS
- **Category / Domain:** `system` (Security, Sandboxing & Identity)
- **Primary Language:** `Rust` · **Source Files:** 2 (~430 non-empty LOC) · **Dedicated Test Files:** 1
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes

## 2. Connections

- **Provides:** `apparmor`, `mac-profiles`
- **Depends On:** None declared

## 3. AI Agent Rules & Competitor Parity

- Read `.agents/skills/sigmaos-apparmor-maintenance/SKILL.md` before making changes.
- **Comparable Open-Source OS Benchmarks:** Tails/Parrot ephemeral live hardening, Kali isolated tooling, Linux Landlock/seccomp, AppArmor/SELinux, OpenBSD pledge/unveil, FreeBSD Capsicum, KeePassXC/PAM.
- Follow SigmaOS engineering standards: no stubs, SigmaOS identity only, single `main` branch, zero hardcoded secrets, AAA + FIRST tests.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Beta`
- **Next milestone:** aa-status parity: per-profile rule detail, hat/subprofile parsing, complain-mode log tailing; .deb packaging for trixie-sigmaos overlay
- **Test evidence:** cargo test: 5 AAA tests — header forms (named/bare/flags), traversal+unclosed rejection, PolicyStore mode transitions, load_dir profile scan + disable/ symlink resolution, ScanFailed failure path; cargo clippy -D warnings + fmt clean
- Declared next milestone: aa-status parity: per-profile rule detail, hat/subprofile parsing, complain-mode log tailing; .deb packaging for trixie-sigmaos overlay
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
