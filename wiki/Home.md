# SigmaOS-apparmor

Mandatory Access Control profile parser and mode manager for SigmaOS.

## Architecture
- `src/lib.rs`: `parse_profile`, `validate_profile_path`, `PolicyStore`, `ProfileMode`.
- `src/main.rs`: `sigmaos-apparmor` CLI (`--profile`, `--mode`, `--json`).
- `tests/apparmor_tests.rs`: 2 AAA integration tests.
