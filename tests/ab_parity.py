#!/usr/bin/env python3
"""
Side-by-side A/B parity test suite comparing official Windows OpenSSH (Server A)
against rsshd (Server B).

Works identically on Windows (GitHub Actions windows-latest) and POSIX hosts using
only the Python 3 standard library and the stock `ssh` / `scp` / `ssh-keyscan` CLIs.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable


@dataclass
class SideResult:
    ok: bool
    detail: str
    elapsed_ms: int


@dataclass
class ParityCase:
    name: str
    a: SideResult
    b: SideResult
    parity_ok: bool
    note: str = ""


def base_ssh_args(port: int, identity: str | None) -> list[str]:
    args = [
        "-p",
        str(port),
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null" if os.name != "nt" else "UserKnownHostsFile=NUL",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "LogLevel=ERROR",
    ]
    if identity:
        args.extend(["-i", identity])
    return args


def run_ssh(
    host: str,
    port: int,
    user: str,
    identity: str | None,
    remote_cmd: str | None = None,
    *,
    extra_args: list[str] | None = None,
    stdin_bytes: bytes | None = None,
    timeout: int = 25,
) -> tuple[int, str, str, int]:
    cmd = ["ssh"]
    if extra_args:
        cmd.extend(extra_args)
    cmd.extend(base_ssh_args(port, identity))
    cmd.append(f"{user}@{host}")
    if remote_cmd is not None:
        cmd.append(remote_cmd)
    t0 = time.monotonic()
    p = subprocess.run(
        cmd,
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return (
        p.returncode,
        p.stdout.decode("utf-8", errors="replace"),
        p.stderr.decode("utf-8", errors="replace"),
        elapsed_ms,
    )


def norm_lines(text: str) -> list[str]:
    return [line.strip() for line in text.replace("\r\n", "\n").splitlines() if line.strip()]


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_host_key_parity(cfg: argparse.Namespace) -> ParityCase:
    def scan(port: int) -> tuple[SideResult, str]:
        t0 = time.monotonic()
        p = subprocess.run(
            ["ssh-keyscan", "-T", "5", "-t", "ed25519", "-p", str(port), cfg.host],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
        )
        ms = int((time.monotonic() - t0) * 1000)
        key = ""
        for line in p.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.strip().split()
            if len(parts) >= 3 and parts[1] == "ssh-ed25519":
                key = f"{parts[1]} {parts[2]}"
                break
        if key:
            return SideResult(True, key[:42] + "...", ms), key
        return SideResult(False, f"no ed25519 key (rc={p.returncode})", ms), ""

    ra, ka = scan(cfg.port_a)
    rb, kb = scan(cfg.port_b)
    same = ra.ok and rb.ok and ka == kb
    return ParityCase(
        name="host_key_parity",
        a=ra,
        b=rb,
        parity_ok=same,
        note="identical ssh-ed25519 host key" if same else "host key mismatch",
    )


def test_exec_whoami_hostname(cfg: argparse.Namespace) -> ParityCase:
    def run_side(port: int) -> tuple[SideResult, list[str]]:
        rc, out, err, ms = run_ssh(cfg.host, port, cfg.user, cfg.identity, "whoami && hostname")
        lines = [x.lower() for x in norm_lines(out)]
        ok = rc == 0 and len(lines) == 2
        detail = " | ".join(lines) if ok else f"rc={rc} out={out!r} err={err!r}"
        return SideResult(ok, detail, ms), lines

    ra, la = run_side(cfg.port_a)
    rb, lb = run_side(cfg.port_b)
    parity = ra.ok and rb.ok and la == lb
    return ParityCase("exec_whoami_hostname", ra, rb, parity)


def test_exec_exit_code(cfg: argparse.Namespace) -> ParityCase:
    def run_side(port: int) -> tuple[SideResult, int]:
        rc, _out, _err, ms = run_ssh(cfg.host, port, cfg.user, cfg.identity, "exit 42")
        return SideResult(rc == 42, f"rc={rc}", ms), rc

    ra, rca = run_side(cfg.port_a)
    rb, rcb = run_side(cfg.port_b)
    return ParityCase("exec_exit_code_42", ra, rb, ra.ok and rb.ok and rca == rcb)


def test_exec_stderr_separation(cfg: argparse.Namespace) -> ParityCase:
    cmd = (
        "powershell -NoProfile -NonInteractive -Command "
        "\"[Console]::Out.WriteLine('OUT_ONLY_TOKEN'); [Console]::Error.WriteLine('ERR_ONLY_TOKEN')\""
    )

    def run_side(port: int) -> SideResult:
        rc, out, err, ms = run_ssh(cfg.host, port, cfg.user, cfg.identity, cmd)
        ok = (
            rc == 0
            and "OUT_ONLY_TOKEN" in out
            and "ERR_ONLY_TOKEN" not in out
            and "ERR_ONLY_TOKEN" in err
            and "OUT_ONLY_TOKEN" not in err
        )
        detail = "stdout/stderr separated" if ok else f"rc={rc} out={out!r} err={err!r}"
        return SideResult(ok, detail, ms)

    ra = run_side(cfg.port_a)
    rb = run_side(cfg.port_b)
    return ParityCase("exec_stderr_separation", ra, rb, ra.ok and rb.ok)


def test_exec_quoted_args(cfg: argparse.Namespace) -> ParityCase:
    cmd = """powershell -NoProfile -NonInteractive -Command "Write-Output 'QUOTED_PARITY_OK'" """.strip()

    def run_side(port: int) -> tuple[SideResult, str]:
        rc, out, err, ms = run_ssh(cfg.host, port, cfg.user, cfg.identity, cmd)
        val = " ".join(norm_lines(out))
        ok = rc == 0 and val == "QUOTED_PARITY_OK"
        return SideResult(ok, val if ok else f"rc={rc} out={out!r} err={err!r}", ms), val

    ra, va = run_side(cfg.port_a)
    rb, vb = run_side(cfg.port_b)
    return ParityCase("exec_quoted_args", ra, rb, ra.ok and rb.ok and va == vb)


def test_stdin_piping_eof(cfg: argparse.Namespace) -> ParityCase:
    script = (
        "$lines = @('ALPHA', 'BETA', 'GAMMA')\n"
        "Write-Output ('STDIN_EOF_OK:' + ($lines -join ','))\n"
    ).encode("utf-8")

    def run_side(port: int) -> tuple[SideResult, str]:
        rc, out, err, ms = run_ssh(
            cfg.host,
            port,
            cfg.user,
            cfg.identity,
            "powershell -NoProfile -NonInteractive -Command -",
            stdin_bytes=script,
        )
        val = " ".join(norm_lines(out))
        ok = rc == 0 and "STDIN_EOF_OK:ALPHA,BETA,GAMMA" in val
        return SideResult(ok, val if ok else f"rc={rc} out={out!r} err={err!r}", ms), val

    ra, va = run_side(cfg.port_a)
    rb, vb = run_side(cfg.port_b)
    return ParityCase("stdin_piping_eof", ra, rb, ra.ok and rb.ok and va == vb)


def test_env_parity(cfg: argparse.Namespace) -> ParityCase:
    script = (
        "$u = $env:USERNAME\n"
        "$p = Test-Path $env:USERPROFILE\n"
        "$c = [bool]$env:SSH_CONNECTION\n"
        "Write-Output \"$u|$p|$c\"\n"
    ).encode("utf-8")

    def run_side(port: int) -> tuple[SideResult, str]:
        rc, out, err, ms = run_ssh(
            cfg.host,
            port,
            cfg.user,
            cfg.identity,
            "powershell -NoProfile -NonInteractive -Command -",
            stdin_bytes=script,
        )
        val = " ".join(norm_lines(out)).lower()
        ok = rc == 0 and val.endswith("|true|true")
        return SideResult(ok, val if ok else f"rc={rc} out={out!r} err={err!r}", ms), val

    ra, va = run_side(cfg.port_a)
    rb, vb = run_side(cfg.port_b)
    return ParityCase("env_profile_parity", ra, rb, ra.ok and rb.ok and va == vb)


def test_interactive_pty(cfg: argparse.Namespace) -> ParityCase:
    def run_side(port: int) -> SideResult:
        t0 = time.monotonic()
        cmd = ["ssh", "-tt"] + base_ssh_args(port, cfg.identity) + [f"{cfg.user}@{cfg.host}"]
        p = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        assert p.stdin is not None and p.stdout is not None
        try:
            # Give the shell a moment to spawn ConPTY, then run a command and exit cleanly
            time.sleep(0.8)
            p.stdin.write(b"echo PTY_PARITY_MARKER_OK\r\nexit\r\n")
            p.stdin.flush()
            out_bytes, _ = p.communicate(timeout=15)
            ms = int((time.monotonic() - t0) * 1000)
            text = out_bytes.decode("utf-8", errors="replace")
            ok = p.returncode == 0 and "PTY_PARITY_MARKER_OK" in text
            detail = "ConPTY shell + exit 0" if ok else f"rc={p.returncode} tail={text[-160:]!r}"
            return SideResult(ok, detail, ms)
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            ms = int((time.monotonic() - t0) * 1000)
            return SideResult(False, "PTY session timed out", ms)

    ra = run_side(cfg.port_a)
    rb = run_side(cfg.port_b)
    return ParityCase("interactive_pty_shell", ra, rb, ra.ok and rb.ok)


def test_sftp_scp_roundtrip(cfg: argparse.Namespace) -> ParityCase:
    payload = os.urandom(32 * 1024)
    want_sha = hashlib.sha256(payload).hexdigest()

    def run_side(port: int, tag: str) -> SideResult:
        t0 = time.monotonic()
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "ab_payload.bin"
            dst = Path(td) / "ab_payload_back.bin"
            src.write_bytes(payload)
            remote_name = f"rsshd_ab_{tag}_{os.getpid()}.bin"
            scp_base = [
                "scp",
                "-P",
                str(port),
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null" if os.name != "nt" else "UserKnownHostsFile=NUL",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "LogLevel=ERROR",
            ]
            if cfg.identity:
                scp_base.extend(["-i", cfg.identity])

            up = subprocess.run(
                scp_base + [src.name, f"{cfg.user}@{cfg.host}:{remote_name}"],
                cwd=td,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            )
            if up.returncode != 0:
                ms = int((time.monotonic() - t0) * 1000)
                return SideResult(
                    False,
                    f"upload rc={up.returncode} err={up.stderr.decode('utf-8', 'replace').strip()}",
                    ms,
                )

            dn = subprocess.run(
                scp_base + [f"{cfg.user}@{cfg.host}:{remote_name}", dst.name],
                cwd=td,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            )
            # Clean up remote test file regardless
            run_ssh(cfg.host, port, cfg.user, cfg.identity, f"del /f /q {remote_name}")
            ms = int((time.monotonic() - t0) * 1000)
            if dn.returncode != 0 or not dst.exists():
                return SideResult(
                    False,
                    f"download rc={dn.returncode} err={dn.stderr.decode('utf-8', 'replace').strip()}",
                    ms,
                )
            got_sha = hashlib.sha256(dst.read_bytes()).hexdigest()
            ok = got_sha == want_sha
            return SideResult(ok, f"32 KiB sha256 match ({got_sha[:12]})" if ok else "sha256 mismatch", ms)

    ra = run_side(cfg.port_a, "a")
    rb = run_side(cfg.port_b, "b")
    return ParityCase("sftp_scp_32k_roundtrip", ra, rb, ra.ok and rb.ok)


def test_concurrency_10x(cfg: argparse.Namespace) -> ParityCase:
    n = 10

    def run_side(port: int) -> SideResult:
        t0 = time.monotonic()

        def worker(idx: int) -> bool:
            rc, out, _err, _ms = run_ssh(cfg.host, port, cfg.user, cfg.identity, f"echo CONC_{idx}")
            return rc == 0 and f"CONC_{idx}" in out

        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
            results = list(ex.map(worker, range(n)))
        ms = int((time.monotonic() - t0) * 1000)
        passed = sum(1 for r in results if r)
        return SideResult(passed == n, f"{passed}/{n} parallel sessions", ms)

    ra = run_side(cfg.port_a)
    rb = run_side(cfg.port_b)
    return ParityCase("concurrency_10x", ra, rb, ra.ok and rb.ok)


def test_direct_tcpip_forwarding(cfg: argparse.Namespace) -> ParityCase:
    # Only run when testing against loopback (same host as echo server)
    if cfg.host not in ("127.0.0.1", "localhost", "::1"):
        skip = SideResult(True, "skipped (remote host)", 0)
        return ParityCase("direct_tcpip_forward", skip, skip, True, "loopback-only check")

    echo_port = pick_free_port()
    stop_evt = threading.Event()

    def echo_server() -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", echo_port))
            srv.listen(4)
            srv.settimeout(0.2)
            while not stop_evt.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                with conn:
                    data = conn.recv(1024)
                    if data:
                        conn.sendall(b"ECHO:" + data)

    th = threading.Thread(target=echo_server, daemon=True)
    th.start()

    def run_side(port: int) -> SideResult:
        t0 = time.monotonic()
        local_fwd = pick_free_port()
        cmd = (
            ["ssh", "-N", "-o", "ExitOnForwardFailure=yes", "-L", f"127.0.0.1:{local_fwd}:127.0.0.1:{echo_port}"]
            + base_ssh_args(port, cfg.identity)
            + [f"{cfg.user}@{cfg.host}"]
        )
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            reply = b""
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", local_fwd), timeout=1.0) as s:
                        s.sendall(b"ping-ab")
                        reply = s.recv(64)
                        break
                except OSError:
                    time.sleep(0.15)
            ms = int((time.monotonic() - t0) * 1000)
            ok = reply == b"ECHO:ping-ab"
            return SideResult(ok, "tunnel echo ok" if ok else f"got={reply!r}", ms)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

    try:
        ra = run_side(cfg.port_a)
        rb = run_side(cfg.port_b)
    finally:
        stop_evt.set()
        th.join(timeout=2)
    return ParityCase("direct_tcpip_forward", ra, rb, ra.ok and rb.ok)


def test_auth_rejection_and_crypto(cfg: argparse.Namespace) -> ParityCase:
    def run_side(port: int, check_modern_only: bool) -> SideResult:
        t0 = time.monotonic()
        # 1. Unknown user must be rejected
        rc_bad, _, _, _ = run_ssh(
            cfg.host, port, "nonexistent_ab_user_99999", cfg.identity, "echo nope"
        )
        # 2. Negotiated KEX/cipher check
        rc_ok, _out, err_v, _ = run_ssh(
            cfg.host,
            port,
            cfg.user,
            cfg.identity,
            "echo CRYPTO_OK",
            extra_args=["-vv", "-o", "LogLevel=DEBUG2"],
        )
        ms = int((time.monotonic() - t0) * 1000)
        kex_m = re.search(r"kex: algorithm:\s*(\S+)", err_v)
        ciph_m = re.search(r"kex: server->client cipher:\s*(\S+)", err_v)
        kex = kex_m.group(1) if kex_m else "unknown"
        ciph = ciph_m.group(1) if ciph_m else "unknown"

        weak = any(tok in (kex + " " + ciph).lower() for tok in ("sha1", "cbc", "3des"))
        ok = (rc_bad == 255) and (rc_ok == 0) and (not check_modern_only or not weak)
        detail = f"reject={rc_bad}, kex={kex}, cipher={ciph}"
        return SideResult(ok, detail, ms)

    ra = run_side(cfg.port_a, check_modern_only=False)
    rb = run_side(cfg.port_b, check_modern_only=True)
    return ParityCase("auth_reject_and_crypto", ra, rb, ra.ok and rb.ok)


def render_markdown(cases: list[ParityCase], name_a: str, name_b: str) -> str:
    lines = [
        f"## A/B SSH Parity Report: {name_a} vs {name_b}",
        "",
        f"| Test | {name_a} (A) | {name_b} (B) | Parity |",
        "|---|---|---|---|",
    ]
    for c in cases:
        a_cell = f"{'PASS' if c.a.ok else 'FAIL'} ({c.a.elapsed_ms} ms) — `{c.a.detail}`"
        b_cell = f"{'PASS' if c.b.ok else 'FAIL'} ({c.b.elapsed_ms} ms) — `{c.b.detail}`"
        p_cell = "PASS" if c.parity_ok else "FAIL"
        lines.append(f"| `{c.name}` | {a_cell} | {b_cell} | **{p_cell}** |")
    passed = sum(1 for c in cases if c.parity_ok)
    lines.append("")
    lines.append(f"**Summary:** {passed}/{len(cases)} parity checks passed.")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="A/B parity suite: official Windows OpenSSH vs rsshd")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--user", required=True)
    ap.add_argument("--identity", default=None)
    ap.add_argument("--port-a", type=int, default=2220)
    ap.add_argument("--port-b", type=int, default=2221)
    ap.add_argument("--name-a", default="Windows OpenSSH")
    ap.add_argument("--name-b", default="rsshd")
    ap.add_argument("--markdown-out", default=None)
    ap.add_argument("--json-out", default=None)
    cfg = ap.parse_args()

    tests: list[Callable[[argparse.Namespace], ParityCase]] = [
        test_host_key_parity,
        test_exec_whoami_hostname,
        test_exec_exit_code,
        test_exec_stderr_separation,
        test_exec_quoted_args,
        test_stdin_piping_eof,
        test_env_parity,
        test_interactive_pty,
        test_sftp_scp_roundtrip,
        test_concurrency_10x,
        test_direct_tcpip_forwarding,
        test_auth_rejection_and_crypto,
    ]

    cases: list[ParityCase] = []
    for fn in tests:
        case = fn(cfg)
        cases.append(case)
        status = "PASS" if case.parity_ok else "FAIL"
        print(
            f"[{status}] {case.name}: "
            f"A=({case.a.ok}, {case.a.elapsed_ms}ms, {case.a.detail}) | "
            f"B=({case.b.ok}, {case.b.elapsed_ms}ms, {case.b.detail})",
            flush=True,
        )

    md = render_markdown(cases, cfg.name_a, cfg.name_b)
    if cfg.markdown_out:
        Path(cfg.markdown_out).write_text(md, encoding="utf-8")
    if cfg.json_out:
        Path(cfg.json_out).write_text(
            json.dumps([asdict(c) for c in cases], indent=2), encoding="utf-8"
        )

    failed = [c.name for c in cases if not c.parity_ok]
    if failed:
        print(f"\nPARITY FAILED ({len(failed)}): {', '.join(failed)}", file=sys.stderr)
        return 1
    print(f"\nALL {len(cases)} A/B PARITY CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
