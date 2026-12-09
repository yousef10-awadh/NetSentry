from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer

DEFAULT_API_URL = "http://127.0.0.1:8000"
SESSION_FILE = Path.home() / ".netsentry" / "session.json"

ROOT_EPILOG = (
    "[bold cyan]Quickstart Workflow (Step-by-Step):[/bold cyan]\n\n"
    "  [bold]1) Sign in:[/bold]       netsentry auth login --email admin@netsentry.local\n\n"
    "  [bold]2) Add network:[/bold]   "
    'netsentry networks create --name "Corp LAN" --cidr 192.168.1.0/24\n\n'
    "  [bold]3) Check engines:[/bold] "
    "netsentry scans engines  (tcp_connect, optional nmap & scapy)\n\n"
    "  [bold]4) Start scan:[/bold]    "
    "netsentry scans start <NETWORK_ID> --engine tcp_connect --ports 22,80,443\n\n"
    "  [bold]5) View assets:[/bold]   netsentry assets list <NETWORK_ID>\n\n"
    "  [bold]6) Check alerts:[/bold]  netsentry alerts list --status open\n\n"
    "Run [bold]netsentry guide[/bold] for the full walkthrough, or "
    "[bold]netsentry <COMMAND> --help[/bold] for subcommand examples."
)
app = typer.Typer(
    name="netsentry",
    help="NetSentry CLI — Network Security Monitoring, Asset Discovery & Alerting.",
    epilog=ROOT_EPILOG,
    rich_markup_mode="rich",
    no_args_is_help=True,
)
auth_app = typer.Typer(
    help="Authenticate with the NetSentry API and inspect your active session.",
    epilog=(
        "[bold cyan]Examples:[/bold cyan]\n\n"
        "  netsentry auth login --email admin@netsentry.local\n\n"
        "  netsentry auth me\n\n"
        "  netsentry auth logout"
    ),
    rich_markup_mode="rich",
    no_args_is_help=True,
)
networks_app = typer.Typer(
    help="Register and list authorized networks (CIDR ranges).",
    epilog=(
        "[bold cyan]Examples:[/bold cyan]\n\n"
        "  netsentry networks list\n\n"
        '  netsentry networks create --name "Office LAN" --cidr 192.168.10.0/24'
    ),
    rich_markup_mode="rich",
    no_args_is_help=True,
)
assets_app = typer.Typer(
    help="Inspect, search, and register network assets.",
    epilog=(
        "[bold cyan]Examples:[/bold cyan]\n\n"
        "  netsentry assets list <NETWORK_ID> --status active\n\n"
        "  netsentry assets create <NETWORK_ID> --ip 192.168.10.5 --hostname gateway"
    ),
    rich_markup_mode="rich",
    no_args_is_help=True,
)
scans_app = typer.Typer(
    help="Run, monitor, and cancel network discovery scans (tcp_connect, nmap, scapy).",
    epilog=(
        "[bold cyan]Examples:[/bold cyan]\n\n"
        "  netsentry scans engines\n\n"
        "  netsentry scans start <NETWORK_ID> --engine tcp_connect --ports 22,80,443,3389\n\n"
        "  netsentry scans start <NETWORK_ID> --engine nmap --ports 22,80,443\n\n"
        "  netsentry scans start <NETWORK_ID> --engine scapy --ports 22,80,443\n\n"
        "  netsentry scans list <NETWORK_ID>\n\n"
        "  netsentry scans status <SCAN_ID>\n\n"
        "  netsentry scans cancel <SCAN_ID>"
    ),
    rich_markup_mode="rich",
    no_args_is_help=True,
)
alerts_app = typer.Typer(
    help="List alert rules, inspect triggered alerts, and manage alert lifecycle.",
    epilog=(
        "[bold cyan]Examples:[/bold cyan]\n\n"
        "  netsentry alerts rules\n\n"
        "  netsentry alerts list --status open --severity critical\n\n"
        "  netsentry alerts ack <ALERT_ID>\n\n"
        '  netsentry alerts resolve <ALERT_ID> --note "Closed port 3389"'
    ),
    rich_markup_mode="rich",
    no_args_is_help=True,
)

app.add_typer(auth_app, name="auth")
app.add_typer(networks_app, name="networks")
app.add_typer(assets_app, name="assets")
app.add_typer(scans_app, name="scans")
app.add_typer(alerts_app, name="alerts")


def _session_path() -> Path:
    custom = os.environ.get("NETSENTRY_SESSION_FILE")
    return Path(custom) if custom else SESSION_FILE


def _save_session(api_url: str, access_token: str) -> None:
    path = _session_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"api_url": api_url.rstrip("/"), "access_token": access_token}, indent=2),
        encoding="utf-8",
    )


def _load_session() -> dict[str, str]:
    path = _session_path()
    if not path.exists():
        typer.secho(
            "Not logged in. Run 'netsentry auth login --email <email>' first.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not data.get("access_token") or not data.get("api_url"):
            raise ValueError("Incomplete session file.")
        return data
    except Exception as exc:
        typer.secho(f"Invalid session file: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from None


def _api_request(
    method: str,
    endpoint: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    require_auth: bool = True,
    api_url_override: str | None = None,
) -> httpx.Response:
    headers: dict[str, str] = {}
    base_url = (api_url_override or DEFAULT_API_URL).rstrip("/")

    if require_auth:
        session = _load_session()
        base_url = session["api_url"].rstrip("/")
        headers["Authorization"] = f"Bearer {session['access_token']}"

    url = f"{base_url}{endpoint}"
    try:
        with httpx.Client(timeout=15.0) as client:
            response = client.request(
                method,
                url,
                headers=headers,
                json=json_body,
                params={k: v for k, v in (params or {}).items() if v is not None},
            )
    except httpx.RequestError as exc:
        typer.secho(
            f"Connection error while calling {url}: {exc}",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1) from None

    if response.status_code >= 400:
        detail = response.text
        try:
            detail = response.json().get("detail", detail)
        except Exception:
            pass
        typer.secho(
            f"API error ({response.status_code}): {detail}",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    return response


@app.command("guide")
def guide() -> None:
    """Print a complete step-by-step usage guide for scanning & monitoring."""
    typer.secho("\n=== NetSentry CLI — Step-by-Step Guide ===", fg=typer.colors.CYAN, bold=True)
    typer.echo(
        "\n1. Authenticate:\n"
        "   netsentry auth login --email admin@netsentry.local\n\n"
        "2. Register an authorized private network:\n"
        '   netsentry networks create --name "Local Lab" --cidr 127.0.0.1/32\n'
        "   netsentry networks list\n\n"
        "3. Check available scanner engines (built-in + optional adapters):\n"
        "   netsentry scans engines\n"
        "   - tcp_connect : Built-in async scanner (always available)\n"
        "   - nmap        : Optional adapter (install Nmap to enable)\n"
        "   - scapy       : Optional TCP SYN adapter (pip install scapy)\n\n"
        "4. Queue and monitor a scan:\n"
        "   netsentry scans start <NETWORK_ID> --engine tcp_connect --ports 22,80,443,8000\n"
        "   netsentry scans status <SCAN_ID>\n\n"
        "5. Inspect discovered assets and alerts:\n"
        "   netsentry assets list <NETWORK_ID>\n"
        "   netsentry alerts list --status open\n"
        '   netsentry alerts resolve <ALERT_ID> --note "Verified safe"\n'
    )


@auth_app.command("login")
def auth_login(
    email: Annotated[str, typer.Option("--email", "-e", help="Account email address.")],
    password: Annotated[
        str | None,
        typer.Option("--password", "-p", help="Account password (prompted securely if omitted)."),
    ] = None,
    api_url: Annotated[
        str, typer.Option("--api-url", help="NetSentry API base URL.")
    ] = DEFAULT_API_URL,
) -> None:
    """Sign in with email & password and store the JWT session locally."""
    secret = password or typer.prompt("Password", hide_input=True)
    resp = _api_request(
        "POST",
        "/api/v1/auth/login",
        json_body={"email": email, "password": secret},
        require_auth=False,
        api_url_override=api_url,
    )
    token = resp.json()["access_token"]
    _save_session(api_url, token)
    typer.secho(f"Authenticated as {email} ({api_url}).", fg=typer.colors.GREEN)


@auth_app.command("me")
def auth_me() -> None:
    """Display the currently authenticated user, roles, and permission count."""
    resp = _api_request("GET", "/api/v1/auth/me")
    data = resp.json()
    typer.echo(f"User:        {data['display_name']} <{data['email']}>")
    typer.echo(f"Active:      {data['is_active']}")
    typer.echo(f"Roles:       {', '.join(data['roles'])}")
    typer.echo(f"Permissions: {len(data['permissions'])} granted")


@auth_app.command("logout")
def auth_logout() -> None:
    """Revoke the current server session and remove local credentials."""
    _api_request("POST", "/api/v1/auth/logout")
    path = _session_path()
    if path.exists():
        path.unlink()
    typer.secho("Logged out and local session cleared.", fg=typer.colors.GREEN)


@networks_app.command("list")
def networks_list() -> None:
    """List all registered networks."""
    resp = _api_request("GET", "/api/v1/networks")
    networks = resp.json()
    if not networks:
        typer.echo("No networks registered.")
        return
    for net in networks:
        status_label = "active" if net["is_active"] else "inactive"
        typer.echo(f"{net['id']}  {net['cidr']:<18}  [{status_label}]  {net['name']}")


@networks_app.command("create")
def networks_create(
    name: Annotated[str, typer.Option("--name", "-n", help="Network display name.")],
    cidr: Annotated[str, typer.Option("--cidr", "-c", help="Network CIDR (e.g. 192.168.1.0/24).")],
    description: Annotated[
        str | None, typer.Option("--description", "-d", help="Optional description.")
    ] = None,
) -> None:
    """Register a new authorized network for discovery and monitoring."""
    resp = _api_request(
        "POST",
        "/api/v1/networks",
        json_body={"name": name, "cidr": cidr, "description": description},
    )
    net = resp.json()
    typer.secho(
        f"Created network {net['name']} ({net['cidr']}) -> {net['id']}",
        fg=typer.colors.GREEN,
    )


@assets_app.command("list")
def assets_list(
    network_id: Annotated[str, typer.Argument(help="Target network UUID.")],
    status: Annotated[
        str | None, typer.Option("--status", "-s", help="Filter: active|inactive|unknown.")
    ] = None,
    query: Annotated[
        str | None, typer.Option("--query", "-q", help="Search by IP or hostname.")
    ] = None,
) -> None:
    """List assets belonging to a registered network."""
    resp = _api_request(
        "GET",
        f"/api/v1/networks/{network_id}/assets",
        params={"status": status, "q": query},
    )
    assets = resp.json()
    if not assets:
        typer.echo("No assets found.")
        return
    for asset in assets:
        host = asset.get("hostname") or "-"
        typer.echo(f"{asset['id']}  {asset['ip_address']:<16}  [{asset['status']:<8}]  {host}")


@assets_app.command("create")
def assets_create(
    network_id: Annotated[str, typer.Argument(help="Target network UUID.")],
    ip_address: Annotated[str, typer.Option("--ip", help="Asset IP address inside network CIDR.")],
    hostname: Annotated[str | None, typer.Option("--hostname", help="Optional hostname.")] = None,
    mac_address: Annotated[
        str | None, typer.Option("--mac", help="Optional MAC address (AA:BB:CC:DD:EE:FF).")
    ] = None,
) -> None:
    """Manually register an asset inside a network."""
    resp = _api_request(
        "POST",
        f"/api/v1/networks/{network_id}/assets",
        json_body={
            "ip_address": ip_address,
            "hostname": hostname,
            "mac_address": mac_address,
        },
    )
    asset = resp.json()
    typer.secho(f"Created asset {asset['ip_address']} -> {asset['id']}", fg=typer.colors.GREEN)


@scans_app.command("engines")
def scans_engines() -> None:
    """Show available scanner engines (built-in tcp_connect + optional nmap & scapy)."""
    resp = _api_request("GET", "/api/v1/scans/engines")
    for eng in resp.json():
        badge = "AVAILABLE" if eng["available"] else "UNAVAILABLE"
        color = typer.colors.GREEN if eng["available"] else typer.colors.YELLOW
        typer.secho(f"{eng['name']:<12}  [{badge:<11}]  {eng['details']}", fg=color)


@scans_app.command("start")
def scans_start(
    network_id: Annotated[str, typer.Argument(help="Target network UUID.")],
    engine: Annotated[
        str,
        typer.Option("--engine", "-e", help="Scanner engine: tcp_connect | nmap | scapy."),
    ] = "tcp_connect",
    ports: Annotated[
        str,
        typer.Option("--ports", "-p", help="Comma-separated TCP ports (e.g. 22,80,443)."),
    ] = "22,80,443,445,3389,8080,8443",
) -> None:
    """Queue a new scan job for a registered network."""
    try:
        port_list = [int(p.strip()) for p in ports.split(",") if p.strip()]
    except ValueError:
        typer.secho("Ports must be comma-separated integers.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from None

    resp = _api_request(
        "POST",
        f"/api/v1/networks/{network_id}/scans",
        json_body={"scan_type": engine, "ports": port_list},
    )
    job = resp.json()
    typer.secho(
        f"Scan queued: {job['id']} (engine={job['scan_type']}, status={job['status']}, "
        f"ports={job['ports']})",
        fg=typer.colors.GREEN,
    )


@scans_app.command("list")
def scans_list(
    network_id: Annotated[str, typer.Argument(help="Target network UUID.")],
) -> None:
    """List scan history for a network."""
    resp = _api_request("GET", f"/api/v1/networks/{network_id}/scans")
    jobs = resp.json()
    if not jobs:
        typer.echo("No scans found for this network.")
        return
    for job in jobs:
        typer.echo(
            f"{job['id']}  [{job['scan_type']:<11}]  [{job['status']:<9}]  "
            f"hosts={job['discovered_hosts']}  open_ports={job['open_ports_count']}"
        )


@scans_app.command("status")
def scans_status(
    scan_id: Annotated[str, typer.Argument(help="Scan job UUID.")],
) -> None:
    """Display full JSON status and metrics for a scan job."""
    resp = _api_request("GET", f"/api/v1/scans/{scan_id}")
    typer.echo(json.dumps(resp.json(), indent=2))


@scans_app.command("cancel")
def scans_cancel(
    scan_id: Annotated[str, typer.Argument(help="Scan job UUID.")],
) -> None:
    """Cancel a queued or running scan job."""
    resp = _api_request("POST", f"/api/v1/scans/{scan_id}/cancel")
    job = resp.json()
    typer.secho(f"Scan {job['id']} -> status={job['status']}", fg=typer.colors.YELLOW)


@alerts_app.command("list")
def alerts_list(
    status: Annotated[
        str | None, typer.Option("--status", "-s", help="Filter: open|acknowledged|resolved.")
    ] = None,
    severity: Annotated[
        str | None,
        typer.Option("--severity", help="Filter: info|low|medium|high|critical."),
    ] = None,
) -> None:
    """List triggered security alerts."""
    resp = _api_request(
        "GET",
        "/api/v1/alerts",
        params={"status": status, "severity": severity},
    )
    alerts = resp.json()
    if not alerts:
        typer.echo("No alerts found.")
        return
    for alert in alerts:
        typer.echo(
            f"{alert['id']}  [{alert['severity']:<8}]  [{alert['status']:<12}]  {alert['title']}"
        )


@alerts_app.command("ack")
def alerts_ack(
    alert_id: Annotated[str, typer.Argument(help="Alert UUID.")],
) -> None:
    """Acknowledge an open alert."""
    resp = _api_request("POST", f"/api/v1/alerts/{alert_id}/acknowledge")
    alert = resp.json()
    typer.secho(f"Alert {alert['id']} acknowledged.", fg=typer.colors.GREEN)


@alerts_app.command("resolve")
def alerts_resolve(
    alert_id: Annotated[str, typer.Argument(help="Alert UUID.")],
    note: Annotated[
        str | None, typer.Option("--note", "-n", help="Optional resolution note.")
    ] = None,
) -> None:
    """Resolve an alert with an optional resolution note."""
    resp = _api_request(
        "POST",
        f"/api/v1/alerts/{alert_id}/resolve",
        json_body={"resolution_note": note},
    )
    alert = resp.json()
    typer.secho(f"Alert {alert['id']} resolved.", fg=typer.colors.GREEN)


@alerts_app.command("rules")
def alerts_rules() -> None:
    """List configured alert rules."""
    resp = _api_request("GET", "/api/v1/alerts/rules")
    rules = resp.json()
    if not rules:
        typer.echo("No alert rules configured.")
        return
    for rule in rules:
        state = "enabled" if rule["is_enabled"] else "disabled"
        typer.echo(
            f"{rule['id']}  [{state:<8}]  {rule['event_type']:<18}  "
            f"sev={rule['alert_severity']:<8}  {rule['name']}"
        )


if __name__ == "__main__":
    app()
