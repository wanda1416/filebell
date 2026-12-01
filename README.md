# Filebell

**English** | [简体中文](README.zh-CN.md)

[![CI](https://github.com/wanda1416/filebell/actions/workflows/ci.yml/badge.svg)](https://github.com/wanda1416/filebell/actions/workflows/ci.yml)
[![Release](https://github.com/wanda1416/filebell/actions/workflows/release.yml/badge.svg)](https://github.com/wanda1416/filebell/actions/workflows/release.yml)

<img src="assets/logo/filebell-logo-256.png" width="96" height="96" alt="Filebell icon" align="right">

> A doorbell for protected folders: when something tries to open your sensitive files, it rings first.
>
> The project contract, onboarding notes, progress and lessons for collaborators and agents live in [AGENTS.md](AGENTS.md) (written in Chinese).

Filebell is a local file-access notifier for Windows 11 x64. It is not antivirus software and does not claim to be a security boundary. It solves two narrower problems: **unintentional bulk scanning** and **low-effort snooping**.

Two operating modes:

| Mode | Mechanism | Blocks access? | Status |
|---|---|---|---|
| **Observe (OBSERVE)** | User-mode ETW reads file Create events in real time; matches are written to the audit database and shown as a tray balloon | **No, alert only** | Implemented, default mode |
| Approve (PROTECT) | A minifilter driver suspends requests until the user decides | Yes | Experimental preview: driver v3 and the native Win32 approval dialog are implemented, but are not shipped with the installer. Build `Filebell-KernelMode-Setup-<version>-x64.exe` locally, install it, and the driver loads automatically at boot (see [docs/BUILD.md](docs/BUILD.md)) |

Observe mode does not load a driver, inject into processes, or modify any process. By the time an event arrives, the access has already happened, so it **cannot hang applications** and cannot cause a system-wide deny due to a driver failure.

## Status

| Milestone | Description | Status |
|---|---|---|
| OBSERVE (v0.1.0) | ETW file and process-chain capture, real actor resolution (Python/scripts), SQLite policy and audit, hot-reload control pipe, four-page Slint UI | Done; unit tests and release build pass |
| PROTECT-M1 | Hard-coded protection for `C:\FileBellTest`, returns `STATUS_ACCESS_DENIED` | Unsigned `FileBell.sys` builds (not loaded in observe mode) |
| PROTECT-M2 | `\FileBellPort` communication port, protocol v2/v3, dynamic directory sync, native Win32 countdown approval dialog | Implemented; not shipped in release packages. The kernel-setup tool installs it and it auto-loads at boot (test signing required) |
| PROTECT-M3 | Protocol v3 (OS primitives, wildcard filters, excluded directories, fast-path cache, `FileEndOfFileInformation` truncation interception) | Implemented; explicitly non-AV scope, no anti-malware bypass resistance |

## Install (release builds)

Download from [Releases](https://github.com/wanda1416/filebell/releases). Three artifacts are published:

| Artifact | Description |
|---|---|
| `Filebell-Setup-<version>-x64.exe` | Inno Setup installer (recommended): observe mode by default, registers and starts `FileBellService`, optionally creates an elevated logon task |
| `Filebell-v<version>-win64.zip` | Portable build: unzip and run `filebell.exe`, documentation included |
| `SHA256SUMS.txt` | SHA256 checksums for the artifacts above |

Release packages contain **user-mode observe mode only**. PROTECT requires building the unsigned driver locally and loading it in a test-signing environment; it is not shipped. See [docs/BUILD.md](docs/BUILD.md). The kernel installer is also not published in Releases; generate it locally with `.\scripts\package-release.ps1 -Version 0.1.0` into `dist\release\`.

> If a machine has the kernel driver installed, run `Filebell-KernelMode-Setup --uninstall` before uninstalling the main application. The installer also attempts to stop and remove the `FileBell` driver service on uninstall, so the driver does not keep loading at boot after the user-mode service is gone.

## Quick start (observe mode)

Prerequisites: Windows 11 x64 and Rust 1.85+. **ETW requires administrator privileges**; the tray runs as a normal user.

```powershell
cargo build --release --manifest-path service\Cargo.toml
cargo build --release --manifest-path ui\Cargo.toml

# One-step start: collects the three executables into dist\, then launches the tray and service
.\scripts\build.ps1
.\dist\filebell.exe

# Or run components separately
.\dist\filebell.exe                          # tray (main entry point)
.\dist\filebell-service.exe --console        # service (administrator)
```

On first run, Filebell initializes `%ProgramData%\Filebell\filebell.db` (and migrates a legacy `config.ini` if present). The default protected directory is `C:\FileBellTest`; per-directory wildcards such as `*.env;*.pem`, global excluded directories, and `%ProgramData%\Filebell\kernel-config.json` hot reload are supported. Create a file to verify:

```powershell
New-Item -ItemType Directory -Force C:\FileBellTest | Out-Null
Set-Content C:\FileBellTest\secret.txt 'bell'
Get-Content C:\FileBellTest\secret.txt
```

Expected: a tray balloon saying “xxx opened C:\FileBellTest\secret.txt (alert only, access not blocked)”, plus a new row in
`%ProgramData%\Filebell\logs\alerts-YYYYMMDD.csv`. The file itself is still read normally.

The tray stays resident and re-adds its icon after Explorer restarts. Its context menu contains **Open main window / Usage tips / Open log directory / About / Exit**; it also shows a one-time “alert only, no blocking” balloon at startup. **Exit** asks for confirmation, then stops the background service as well, so no headless service is left running.

The tray and the main window are separate processes: `filebell.exe` is a pure native Win32 tray entry point with a small resident footprint. Clicking “Open main window” launches `filebell-window.exe` (Slint UI); closing the window exits that process and releases the UI framework memory while the tray keeps running.

The main window has four pages: **Protected directories** (directory cards with details; add/edit in a separate modal, using the system folder picker), **Audit** (multi-dimensional filters, timeline and grouped-by-actor views, call-chain details, CSV export), **Overview** (service and driver status, today's match count), and **Global settings** (interpreter allowlist, ignored processes, log retention). Directory and rule changes go through the control pipe, are validated by the service, and apply **without a restart**.

<p align="center">
  <img src="docs/images/ui-directories.png" width="49%" alt="Protected directories page">
  <img src="docs/images/ui-audit.png" width="49%" alt="Audit log page">
</p>

*Protected directories and audit log views (username masked).*

See [CHANGELOG.md](CHANGELOG.md) for version history and [docs/](docs/README.md) for all documentation (currently in Chinese).

To install as a Windows service instead (administrator; note the service name `FileBellService` differs from the kernel driver name `FileBell`):

```powershell
sc.exe create FileBellService binPath= "C:\path\to\filebell-service.exe" start= auto
sc.exe start FileBellService
```

Configuration, permissions and limitations are documented in [docs/OBSERVE.md](docs/OBSERVE.md). Since v0.1.0, configuration and audit data live in `%ProgramData%\Filebell\filebell.db` (SQLite); a legacy `config.ini` is migrated automatically.

## Repository layout

```text
filebell/
├── driver/           Minifilter driver (PROTECT mode; not shipped)
│   ├── include/      FileBell.h
│   ├── src/          Driver.c · PreCreate.c · PathMatcher.c · PolicyCache.c
│   ├── FileBell.inf  Installation metadata
│   └── FileBell.vcxproj
├── protocol/         Protocol.h: kernel ↔ user-mode message structures (PROTECT)
├── service/          Rust background service: ETW capture / matching / logging / pipe delivery
├── ui/               Rust: native Win32 tray (resident) + Slint main window (separate process, on demand)
├── tools/kernel-setup/  Standalone self-signed kernel driver install/uninstall tool (source)
├── installer/        Inno Setup 6 script
├── scripts/          Build, packaging, install, uninstall and VM deployment scripts
├── docs/             Documentation (architecture / observe mode / build / protocol); index in docs/README.md
├── .github/workflows/  CI and tag-based release pipelines
└── CHANGELOG.md      Version history
```

## Build

Prerequisites:

- Visual Studio 2022 with the C++ desktop development workload
- Windows SDK 10.0.26100
- WDK for Windows 11 (only needed to build the driver; already installed on the development machine)
- Rust 1.85+ (`rustup default stable-x86_64-pc-windows-msvc`)

```powershell
# User mode (observe)
cargo build --release --manifest-path service\Cargo.toml
cargo build --release --manifest-path ui\Cargo.toml

# Driver (PROTECT mode; requires WDK)
.\scripts\build-driver.ps1
```

Detailed steps and troubleshooting are in [docs/BUILD.md](docs/BUILD.md).

## Development and releases

- **CI**: [.github/workflows/ci.yml](.github/workflows/ci.yml) runs on pushes to `main` and on pull requests. On `windows-2022` it checks PowerShell syntax, runs the service and UI unit tests, and builds release binaries. The driver requires WDK and is not built in CI.
- **Release**: pushing a version tag such as `0.1.0` (no `v` prefix) triggers [.github/workflows/release.yml](.github/workflows/release.yml). The pipeline validates the tag against the three `Cargo.toml` versions and the matching [CHANGELOG.md](CHANGELOG.md) entry, then builds the installer and portable zip, generates `SHA256SUMS.txt`, and creates a GitHub Release.
- **Full local packaging** (including the unsigned driver and kernel tool): `.\scripts\package-release.ps1 -Version 0.1.0`; requires VS2022, WDK and Inno Setup 6.

## Observe-mode boundaries

- Alerts only, never blocks: by the time a match is reported, the file has already been opened. Filebell cannot undo that access.
- Visibility covers system-wide Create events: the service can see paths opened by any process in memory, but only configured matches are logged or reported. Logs contain matches only.
- Under heavy I/O, ETW may drop events (the dropped count is printed when the service stops), so alerts may be incomplete.
- Create events do not carry `DesiredAccess`, so Filebell cannot distinguish “listed” from “actually read”.
- If the service is not running, there are no alerts. This is pure observation; there is no fail-closed behavior.
- Opening a directory itself does not trigger an alert, to avoid Explorer noise.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the PROTECT mode design boundaries.

## License

Open source under the [MIT License](LICENSE).
