from pathlib import Path

import httpx
from typer.testing import CliRunner

from app.cli import main as cli_main

runner = CliRunner()


def test_cli_help_and_guide():
    result = runner.invoke(cli_main.app, ["--help"])
    assert result.exit_code == 0
    for group in ("auth", "networks", "assets", "scans", "alerts", "guide"):
        assert group in result.output
    assert "Quickstart Workflow" in result.output

    guide_res = runner.invoke(cli_main.app, ["guide"])
    assert guide_res.exit_code == 0
    assert "tcp_connect" in guide_res.output
    assert "nmap" in guide_res.output
    assert "scapy" in guide_res.output


def test_cli_login_and_networks_list(monkeypatch, tmp_path: Path):
    session_file = tmp_path / "session.json"
    monkeypatch.setenv("NETSENTRY_SESSION_FILE", str(session_file))

    def fake_request(method, endpoint, **kwargs):
        if endpoint == "/api/v1/auth/login":
            return httpx.Response(200, json={"access_token": "jwt-token-123"})
        if endpoint == "/api/v1/networks":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "00000000-0000-0000-0000-000000000010",
                        "name": "Corp LAN",
                        "cidr": "192.168.10.0/24",
                        "is_active": True,
                    }
                ],
            )
        raise AssertionError(f"Unexpected call: {method} {endpoint}")

    monkeypatch.setattr(cli_main, "_api_request", fake_request)

    login_res = runner.invoke(
        cli_main.app,
        ["auth", "login", "--email", "admin@example.com", "--password", "StrongPassword123!"],
    )
    assert login_res.exit_code == 0
    assert session_file.exists()

    list_res = runner.invoke(cli_main.app, ["networks", "list"])
    assert list_res.exit_code == 0
    assert "Corp LAN" in list_res.output
    assert "192.168.10.0/24" in list_res.output


def test_cli_scans_start_engines_and_alerts_list(monkeypatch, tmp_path: Path):
    session_file = tmp_path / "session.json"
    monkeypatch.setenv("NETSENTRY_SESSION_FILE", str(session_file))
    cli_main._save_session("http://127.0.0.1:8000", "jwt-token-123")

    def fake_request(method, endpoint, **kwargs):
        if endpoint == "/api/v1/scans/engines":
            return httpx.Response(
                200,
                json=[
                    {
                        "name": "tcp_connect",
                        "available": True,
                        "description": "Built-in",
                        "details": "Ready",
                    },
                    {
                        "name": "nmap",
                        "available": False,
                        "description": "Optional Nmap",
                        "details": "Not installed",
                    },
                ],
            )
        if endpoint.endswith("/scans"):
            return httpx.Response(
                202,
                json={
                    "id": "00000000-0000-0000-0000-000000000020",
                    "scan_type": "tcp_connect",
                    "status": "queued",
                    "ports": [22, 80, 443],
                },
            )
        if endpoint == "/api/v1/alerts":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "00000000-0000-0000-0000-000000000030",
                        "severity": "critical",
                        "status": "open",
                        "title": "[RDP Rule] TCP port 3389 opened",
                    }
                ],
            )
        raise AssertionError(f"Unexpected call: {method} {endpoint}")

    monkeypatch.setattr(cli_main, "_api_request", fake_request)

    engines_res = runner.invoke(cli_main.app, ["scans", "engines"])
    assert engines_res.exit_code == 0
    assert "tcp_connect" in engines_res.output
    assert "nmap" in engines_res.output

    scan_res = runner.invoke(
        cli_main.app,
        [
            "scans",
            "start",
            "00000000-0000-0000-0000-000000000010",
            "--engine",
            "tcp_connect",
            "--ports",
            "22,80,443",
        ],
    )
    assert scan_res.exit_code == 0
    assert "Scan queued" in scan_res.output

    alert_res = runner.invoke(cli_main.app, ["alerts", "list", "--status", "open"])
    assert alert_res.exit_code == 0
    assert "critical" in alert_res.output


def test_cli_requires_login_when_session_missing(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("NETSENTRY_SESSION_FILE", str(tmp_path / "missing.json"))
    result = runner.invoke(cli_main.app, ["networks", "list"])
    assert result.exit_code == 1
    assert "Not logged in" in result.output
