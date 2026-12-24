# SigmaOS-apparmor

Mandatory Access Control (MAC) profile parser and mode manager for SigmaOS.

- Parses AppArmor-style profile blocks, validates attachment paths against `..` traversal, and transitions modes (`enforce`, `complain`, `disable`).
- Provides `--profile`, `--mode`, and `--json` `aa-status`-compatible reporting.
- `#![forbid(unsafe_code)]`, `GPL-3.0-or-later`.
