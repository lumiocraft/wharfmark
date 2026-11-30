# Lumio Ports

[![CI](https://github.com/lumiocraft/lumio-ports/actions/workflows/ci.yml/badge.svg)](https://github.com/lumiocraft/lumio-ports/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/lumiocraft/lumio-ports)](https://github.com/lumiocraft/lumio-ports/releases/latest) [![License: MIT](https://img.shields.io/github/license/lumiocraft/lumio-ports)](LICENSE) ![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078d6)

**Who is using port 3000? And why does Windows say it is taken when nothing is?**

`lumio-ports` shows the program behind every open port on Windows, tells you when Windows itself reserved the port (the classic Hyper-V / WSL / Docker trap), and frees a port in one command. One small console exe. No installer, no account, no network, nothing written to disk.

[**Download for Windows**](../../releases/latest) | [Use](#use) | [Build it yourself](#build-it-yourself)

## Real output

This is a real session, recorded by the Windows runner in this repo's CI (no mock-up). A small helper process stands in for a dev server that holds a port.

![A real lumio-ports session recorded on a Windows runner](assets/demo.png)

The raw text is in [`assets/real-output.txt`](assets/real-output.txt) and the CI run that produced it is linked in the commit.

## The problem

- `EADDRINUSE: address already in use :::3000`, and you do not know what holds it.
- The port is **not** in use, yet your server fails with "permission denied" or "address already in use". Windows reserved a block of ports (Hyper-V, WSL 2 and Docker Desktop do this), and `netstat` shows nothing. This is one of the most-searched Windows dev errors and most port tools stay silent about it.
- Killing the right program means hunting through `netstat -ano`, `tasklist` and Task Manager.

## What it does

| Command | What happens |
|---|---|
| `lumio-ports` | lists every listening TCP and UDP port with PID, program name and path |
| `lumio-ports 3000` | who has port 3000; says **free**, **taken by X** or **reserved by Windows** |
| `lumio-ports 3000-3010` | the same for a range |
| `lumio-ports --kill 3000` | ends the owner of the port after you type `yes` |
| `lumio-ports --find node` | only programs with "node" in the name |
| `lumio-ports --all` | include open connections, not only listeners |
| `lumio-ports --excluded` | the port ranges Windows reserved |
| `--json` | machine-readable output for scripts |

Exit codes: 0 fine, 1 a port is still taken or reserved, 2 error. That makes it usable in scripts: `lumio-ports 3000 || exit`.

Safety: `--kill` asks first (or use `--yes`), never ends itself, and refuses system processes such as `svchost.exe` and `lsass.exe` unless you pass `--force-system`. It also tells you when a port belongs to WSL or Docker, because ending those is rarely what you want.

## Install

1. Open the [latest release](../../releases/latest) and download `lumio-ports-1.0.0-windows-amd64.zip` (`arm64` for Windows on ARM).
2. Unzip it. Open a terminal in that folder (or add the folder to `PATH`).
3. Run `lumio-ports.exe`.

> Windows SmartScreen may warn about a new, unsigned download. Choose **More info**, then **Run anyway**. You can also [build it yourself](#build-it-yourself) and read every line first.

Ending processes owned by another user or by the system needs an administrator terminal.

Every release has a `SHA256SUMS.txt`. To check your download, run `Get-FileHash lumio-ports-1.0.0-windows-amd64.zip` in PowerShell and compare it with the matching line.

## Use

```text
lumio-ports                  # what is listening?
lumio-ports 3000             # who has 3000?
lumio-ports --kill 3000      # free it (asks first)
lumio-ports 5000-5100        # scan a range
lumio-ports --excluded       # what did Windows reserve?
```

### When the port is reserved

If nothing listens but the port sits in a reserved block, `lumio-ports` says so and shows the range. The usual fixes are to use a port outside the range, or to restart the Windows NAT service as an administrator (`net stop winnat`, start your program, `net start winnat`). To keep a port for yourself across reboots, reserve it before Hyper-V does with `netsh int ipv4 add excludedportrange protocol=tcp startport=3000 numberofports=1` (administrator).

## Privacy

It reads the local connection tables and process list and asks `netsh` for the reserved ranges. It never connects to anything and writes no files. `--json` only prints to your terminal.

## Build it yourself

You need [Go](https://go.dev/dl/) 1.22 or newer.

```sh
git clone https://github.com/lumiocraft/lumio-ports.git
cd lumio-ports
go test ./...
GOOS=windows GOARCH=amd64 go build -ldflags "-s -w" -o lumio-ports.exe ./cmd/lumio-ports
```

On Windows, `.\build.ps1` builds both architectures and a zip.

## How it works

- `internal/winnet` calls `GetExtendedTcpTable` and `GetExtendedUdpTable` (IPv4 and IPv6) and a process snapshot, and runs `netsh` for the reserved ranges.
- `internal/portscan` parses those raw tables and the `netsh` text, builds the report, and holds the whole command flow behind a small interface. It has no Windows code, so the unit tests cover table parsing (including short and broken buffers), reserved-range detection, the confirmation and protection rules, and the exit codes on any OS.
- CI runs the real thing on Windows: it listens on a port, checks that its own PID is found, starts a helper process that holds a port, ends it with `--kill`, and checks the port is closed.

## Known limits

- Windows 10 and 11 only. It lists TCP and UDP, not raw sockets.
- It does not run on a physical PC in my tests, only on the GitHub Windows runner and in unit tests. If something looks wrong on your machine, please open an issue with your Windows version and the output.
- Program paths and some names are hidden for protected system processes unless you run as administrator.
- The reserved ranges come from `netsh` for TCP over IPv4. UDP and IPv6 reservations are not listed.
- Not code-signed, so SmartScreen warns the first time.
- `--kill` ends a process immediately. Unsaved work in it is lost.

## License

MIT, see [LICENSE](LICENSE).

---

Made by **Lumio**: small, useful and fun things for your desktop.
[Payhip](https://payhip.com/lumiodigitalshop) | [Redbubble](https://www.redbubble.com/people/LumioDesignsCo/shop) | [Ko-fi](https://ko-fi.com/lumiostudio)
