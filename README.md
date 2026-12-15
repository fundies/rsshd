# rsshd

A native Rust SSH server (`sshd` replacement) for Windows (`x86_64` and `aarch64`), designed as a reliable Windows Service drop-in replacement for Win32-OpenSSH.

## Why `rsshd`?

- **Immune to interactive/RDP logoff exits:** runs as a native Windows Service (`StartServiceCtrlDispatcherW`) handling only SCM `STOP`/`SHUTDOWN`/`INTERROGATE`, never converting `CTRL_LOGOFF_EVENT` into a process termination signal.
- **Zero external runtime dependencies:** statically links Rust + `russh` + `ring`, importing only inbox Windows DLLs (`advapi32`, `userenv`, `secur32`, `ws2_32`, `kernel32`, `bcryptprimitives`).
- **Seamless host-key & client parity:** reuses existing `C:\ProgramData\ssh\ssh_host_*_key` files and works with stock `ssh`, `scp`, and `sftp` clients on Windows, macOS, and Linux with no client installs.
- **Windows / Active Directory auth + pre-AD lockout protection:**
  - Public key auth via `MSV1_0_S4U_LOGON` (local accounts) and `KERB_S4U_LOGON` (domain accounts), supporting `C:\ProgramData\ssh\administrators_authorized_keys` for admins and `%USERPROFILE%\.ssh\authorized_keys` for users.
  - Password auth via `LogonUserW` (`LOGON32_LOGON_NETWORK_CLEARTEXT`) with a persisted per-SID failure guard (`lockout.json`, default max 1 try/connection and 2 failures per 30 min) so scanners and typos stay safely below AD `LockoutBadCount`.
  - Pre-LSA account resolution (`LookupAccountNameW`) + configurable `deny_users`, `deny_sids`, and `allow_groups`.
- **Clean process & PTY lifecycle:**
  - `exec` and `sftp` subsystem (`sftp-server.exe`) run under the authenticated user's token + loaded profile (`LoadUserProfileW`) + `CreateEnvironmentBlock`, enclosed in atomic Job Objects (`PROC_THREAD_ATTRIBUTE_JOB_LIST` + `KILL_ON_JOB_CLOSE`) and strict `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` inheritance.
  - Interactive shells use Windows ConPTY (`CreatePseudoConsole` / `ResizePseudoConsole` / `ClosePseudoConsole`).
  - Supports local TCP port forwarding (`ssh -L`).
- **Modern cryptography only:** Curve25519 / ML-KEM / ECDH KEX and AES-GCM / ChaCha20-Poly1305 / AES-CTR ciphers (no SHA-1 KEX, no CBC, no 3DES).

## Quick Start (Windows)

1. Copy `rsshd.exe` to `C:\Program Files\rsshd\rsshd.exe`.
2. Copy `rsshd.toml.example` to `C:\ProgramData\rsshd\rsshd.toml` and adjust paths/policies.
3. Validate configuration and host keys:
   ```powershell
   & "C:\Program Files\rsshd\rsshd.exe" --check-config
   ```
4. Register and start the Windows Service:
   ```powershell
   sc.exe create rsshd binPath= "`"C:\Program Files\rsshd\rsshd.exe`"" start= auto DisplayName= "Rust SSH Server (rsshd)"
   sc.exe failure rsshd reset= 86400 actions= restart/5000/restart/5000/restart/30000
   sc.exe failureflag rsshd 1
   sc.exe start rsshd
   ```

## Testing, Coverage & A/B OpenSSH Parity

### Unit & Protocol Integration Tests
```bash
cargo test
```

### Line Coverage (via `cargo-llvm-cov`)
```bash
cargo llvm-cov --all-targets --lcov --output-path lcov.info
cargo llvm-cov report --ignore-filename-regex 'main\.rs' --fail-under-lines 90
```

### Side-by-Side A/B Parity Suite vs Official Windows OpenSSH
`tests/ab_parity.py` compares official Windows OpenSSH (`sshd`, Server A) and `rsshd` (Server B) across 12 real SSH behaviors:
- Host key fingerprint parity (`ssh-keyscan`)
- `exec` stdout, exit-code propagation (`exit 42`), stderr separation, and quoted arguments
- Stdin piping & EOF (`powershell -Command -`)
- Environment & user profile parity (`USERNAME`, `USERPROFILE`, `SSH_CONNECTION`)
- Interactive ConPTY shell (`ssh -tt`)
- 32 KiB binary `scp` / SFTP upload & download round-trip
- 10× parallel session concurrency
- Direct TCP/IP port forwarding (`ssh -L`)
- Auth rejection & modern crypto audit

Run locally on Windows (elevated PowerShell):
```powershell
cargo build --release
pwsh -File tests/run_windows_ab_parity.ps1 -RsshdExe target\release\rsshd.exe
```

Or against any two running SSH servers:
```bash
python3 tests/ab_parity.py \
  --host 127.0.0.1 --user <user> --identity <key> \
  --port-a 2220 --name-a "Windows OpenSSH" \
  --port-b 2221 --name-b "rsshd" \
  --markdown-out ab-parity-report.md
```

## License

Dual-licensed under MIT or Apache-2.0.
