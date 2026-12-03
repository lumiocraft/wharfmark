# Changelog

## 1.1.1 - 2026-12-03

Release re-cut so the download file names match the product name. No code change from the previous version.

## 1.1.0

- Linux and macOS support. Linux reads `/proc`, macOS reads `lsof`. Same commands, same `--json`, same exit codes.
- `--kill` on Linux and macOS sends SIGTERM first and SIGKILL after three seconds. `init`, `systemd`, `launchd` and `kernel_task` need `--force-system`.
- Hints for Docker, the macOS AirPlay Receiver (ports 5000 and 7000), systemd-resolved, Avahi and CUPS.
- Ports whose owner the current user cannot see are marked and the output says to use `sudo`.
- CI runs the tests, a real self-test and a recorded session on Windows, Linux and macOS. Releases include archives for all three systems with `SHA256SUMS.txt`.

## 1.0.0 - 2026-12-01

First release.

- List everything that listens, with the program that owns each port.
- `wharfmark 3000` shows who has a port, including WSL and Docker forwards.
- Detects ports that nothing listens on but Windows reserved (the Hyper-V / WSL / Docker "address already in use" and "permission denied" trap) and tells you the range and what to do.
- `--kill` ends the owner of a port, with a confirmation, and refuses system processes.
- `--find`, `--all`, `--excluded` and `--json`.
- One small console exe, no installer, no network, nothing written to disk.
