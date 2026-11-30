# Changelog

## 1.0.0 - 2026-12-01

First release.

- List everything that listens, with the program that owns each port.
- `lumio-ports 3000` shows who has a port, including WSL and Docker forwards.
- Detects ports that nothing listens on but Windows reserved (the Hyper-V / WSL / Docker "address already in use" and "permission denied" trap) and tells you the range and what to do.
- `--kill` ends the owner of a port, with a confirmation, and refuses system processes.
- `--find`, `--all`, `--excluded` and `--json`.
- One small console exe, no installer, no network, nothing written to disk.
