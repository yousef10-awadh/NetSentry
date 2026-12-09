from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class WeaknessRule:
    ports: tuple[int, ...]
    category: str
    severity: str
    title: str
    impact: str
    remediation: str


WEAKNESS_RULES: tuple[WeaknessRule, ...] = (
    WeaknessRule(
        ports=(23,),
        category="insecure_legacy_protocol",
        severity="critical",
        title="Cleartext Telnet management service exposed",
        impact="Credentials and administrative commands are transmitted in plaintext and can be intercepted on the local network.",
        remediation="Disable Telnet on the host and migrate remote administration to SSHv2 with key-based authentication.",
    ),
    WeaknessRule(
        ports=(21,),
        category="insecure_legacy_protocol",
        severity="high",
        title="Unencrypted FTP service exposed",
        impact="Authentication credentials and transferred files are sent unencrypted and are vulnerable to eavesdropping or credential theft.",
        remediation="Disable plaintext FTP and replace with SFTP (over SSH) or FTPS, or restrict access strictly to authorized hosts.",
    ),
    WeaknessRule(
        ports=(445, 139),
        category="exposed_file_sharing",
        severity="high",
        title="SMB / NetBIOS file-sharing port exposed on network",
        impact="Exposed SMB increases lateral movement risk, credential relay attacks, and exposure to ransomware propagation.",
        remediation="Restrict SMB (445/139) with host firewall rules to required management subnets, disable SMBv1, and enforce SMB signing.",
    ),
    WeaknessRule(
        ports=(3389, 5900),
        category="exposed_management_port",
        severity="high",
        title="Remote desktop management port (RDP/VNC) exposed",
        impact="Broadly reachable remote desktop services are high-value targets for brute-force, credential stuffing, and protocol vulnerabilities.",
        remediation="Place RDP/VNC behind a VPN or bastion host, enable Network Level Authentication (NLA) and MFA, and enforce IP allowlists.",
    ),
    WeaknessRule(
        ports=(6379, 27017, 9200),
        category="exposed_datastore",
        severity="high",
        title="In-memory cache or NoSQL datastore port exposed",
        impact="Datastores such as Redis, MongoDB, or Elasticsearch often lack strong authentication by default and can leak sensitive data or allow unauthorized writes.",
        remediation="Bind the service to 127.0.0.1 or a private backend VLAN, enforce strong ACL/password authentication, and enable TLS.",
    ),
    WeaknessRule(
        ports=(3306, 5432, 5332, 1433),
        category="exposed_database",
        severity="medium",
        title="Relational database port reachable from scanned subnet",
        impact="Direct network exposure of database ports expands the attack surface for credential attacks and SQL engine vulnerabilities.",
        remediation="Restrict database access to application server IPs via firewall rules, enforce TLS connections, and verify least-privilege DB roles.",
    ),
    WeaknessRule(
        ports=(22,),
        category="exposed_management_port",
        severity="low",
        title="SSH administrative service reachable on subnet",
        impact="SSH is an administrative entry point; weak passwords or outdated OpenSSH builds can be targeted on shared networks.",
        remediation="Verify SSH is restricted to authorized management hosts, disable password/root login in sshd_config, and keep OpenSSH patched.",
    ),
    WeaknessRule(
        ports=(80, 8000, 8080),
        category="unencrypted_http",
        severity="medium",
        title="Unencrypted HTTP web service exposed",
        impact="Unencrypted HTTP traffic can be observed or modified in transit, exposing session tokens, API payloads, or login forms.",
        remediation="Redirect HTTP to HTTPS with valid TLS 1.2/1.3 certificates and HSTS, or bind internal dev ports strictly to localhost.",
    ),
)


@dataclass(frozen=True)
class CVEReference:
    cve_id: str
    product: str
    cvss: float
    severity: str
    affected_prefix: tuple[str, ...]
    summary: str
    remediation: str
    source: str = "NVD / CISA KEV Reference"


# Curated high-signal CVE references with cautious version matching.
# Never presented as confirmed without deeper verification (OS backports).
CVE_CATALOG: tuple[CVEReference, ...] = (
    CVEReference(
        cve_id="CVE-2024-6387",
        product="openssh",
        cvss=8.1,
        severity="high",
        affected_prefix=("8.5", "8.6", "8.7", "8.8", "8.9", "9.0", "9.1", "9.2", "9.3", "9.4", "9.5", "9.6", "9.7"),
        summary="OpenSSH regreSSHion signal handler race condition in sshd on glibc-based Linux systems.",
        remediation="Verify installed OS package patch level (Debian/Ubuntu/RHEL may backport fixes) and upgrade OpenSSH to >= 9.8p1.",
    ),
    CVEReference(
        cve_id="CVE-2023-38408",
        product="openssh",
        cvss=9.8,
        severity="critical",
        affected_prefix=("7.", "8.", "9.0", "9.1", "9.2", "9.3"),
        summary="PKCS#11 feature in ssh-agent remote code execution via forwarded agent sockets.",
        remediation="Upgrade OpenSSH to >= 9.3p2 or verify distro security patch; avoid untrusted SSH agent forwarding.",
    ),
    CVEReference(
        cve_id="CVE-2021-41773",
        product="apache",
        cvss=7.5,
        severity="high",
        affected_prefix=("2.4.49", "2.4.50"),
        summary="Path traversal and file disclosure flaw in Apache HTTP Server 2.4.49/2.4.50.",
        remediation="Upgrade Apache HTTP Server immediately to 2.4.51+ and verify 'Require all denied' on filesystem root.",
    ),
    CVEReference(
        cve_id="CVE-2023-44487",
        product="nginx",
        cvss=7.5,
        severity="high",
        affected_prefix=("1.18", "1.20", "1.22", "1.24", "1.25.0", "1.25.1", "1.25.2"),
        summary="HTTP/2 Rapid Reset denial-of-service vulnerability affecting HTTP/2 server implementations.",
        remediation="Upgrade Nginx to >= 1.25.3 (or vendor-patched 1.24.x) and verify keepalive/HTTP2 stream limits.",
    ),
    CVEReference(
        cve_id="CVE-2022-24834",
        product="redis",
        cvss=8.8,
        severity="high",
        affected_prefix=("5.", "6.", "7.0"),
        summary="Heap overflow in Redis Lua cjson/cmsgpack library when executing specially crafted Lua scripts.",
        remediation="Upgrade Redis to >= 7.0.12 / 7.2+, disable external network binding, and enforce Redis ACLs.",
    ),
    CVEReference(
        cve_id="CVE-2024-10979",
        product="postgresql",
        cvss=8.8,
        severity="high",
        affected_prefix=("12.", "13.", "14.", "15.", "16."),
        summary="Incorrect control of environment variables in PostgreSQL PL/Perl allowing privilege escalation.",
        remediation="Upgrade PostgreSQL to the latest minor security release and restrict untrusted procedural languages.",
    ),
    CVEReference(
        cve_id="CVE-2019-0708",
        product="rdp",
        cvss=9.8,
        severity="critical",
        affected_prefix=("",),
        summary="BlueKeep Remote Desktop Services pre-authentication RCE on legacy unpatched Windows systems.",
        remediation="Verify Windows OS build is supported and fully patched, enforce NLA, and restrict TCP/3389 behind VPN.",
    ),
    CVEReference(
        cve_id="CVE-2020-0796",
        product="smb",
        cvss=10.0,
        severity="critical",
        affected_prefix=("",),
        summary="SMBGhost SMBv3 compression buffer overflow on unpatched Windows 10/Server 2019 systems.",
        remediation="Confirm Windows security updates are applied, disable SMBv3 compression if unpatched, and block TCP/445 externally.",
    ),
    CVEReference(
        cve_id="CVE-2011-2523",
        product="vsftpd",
        cvss=10.0,
        severity="critical",
        affected_prefix=("2.3.4",),
        summary="Backdoored vsftpd 2.3.4 archive containing a malicious smiley-face command execution backdoor.",
        remediation="Decommission vsftpd 2.3.4 immediately and replace with a verified, current SFTP/FTPS package.",
    ),
)


def parse_product_version(service_name: str | None, port: int) -> tuple[str | None, str | None]:
    """Normalize ANY observed service string into (product, version) for live NIST NVD enrichment."""
    raw = (service_name or "").strip().lower()
    if not raw:
        return None, None

    version_match = re.search(r"(\d+\.\d+(?:\.\d+)?(?:[a-z]\d*)?)", raw)
    version = version_match.group(1) if version_match else None

    known_map = (
        ("openssh", "openssh"),
        ("vsftpd", "vsftpd"),
        ("proftpd", "proftpd"),
        ("nginx", "nginx"),
        ("apache", "apache"),
        ("tomcat", "tomcat"),
        ("httpd", "apache"),
        ("redis", "redis"),
        ("postgres", "postgresql"),
        ("mysql", "mysql"),
        ("mariadb", "mariadb"),
        ("samba", "samba"),
        ("unrealircd", "unrealircd"),
        ("bind", "isc bind"),
        ("isc bind", "isc bind"),
        ("distccd", "distccd"),
        ("iis", "microsoft iis"),
        ("dropbear", "dropbear"),
        ("dovecot", "dovecot"),
        ("postfix", "postfix"),
        ("exim", "exim"),
        ("vnc", "vnc"),
        ("rdp", "rdp"),
        ("ms-wbt-server", "rdp"),
        ("microsoft-ds", "smb"),
        ("smb", "smb"),
    )
    for needle, canonical in known_map:
        if needle in raw:
            return canonical, version

    if raw == "ssh" and port == 22:
        return "openssh", version
    if port == 3389:
        return "rdp", version
    if port == 445:
        return "smb", version

    # Generic fallback: if Nmap captured both a product word and a version number, query NVD for it!
    if version:
        token_match = re.match(r"([a-z][a-z0-9_-]{2,})", raw)
        if token_match:
            return token_match.group(1), version

    return None, version


def evaluate_network_assessment(
    assets: list[Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    """Run safe weakness checks and cautious CVE matching across stored Asset + AssetPort rows."""
    findings: list[dict[str, Any]] = []
    cve_matches: list[dict[str, Any]] = []
    seen_cves: set[tuple[str, int, str]] = set()

    for asset in assets:
        open_ports = [
            p for p in (getattr(asset, "ports", None) or [])
            if str(p.state).lower() == "open"
        ]

        if len(open_ports) >= 5:
            findings.append(
                {
                    "id": f"high-exposure-{asset.id}",
                    "asset_id": str(asset.id),
                    "ip_address": asset.ip_address,
                    "hostname": asset.hostname,
                    "port": None,
                    "protocol": "tcp",
                    "service_name": f"{len(open_ports)} open ports",
                    "category": "broad_attack_surface",
                    "severity": "medium",
                    "confidence": "Observed",
                    "title": f"Host exposes {len(open_ports)} open TCP ports simultaneously",
                    "evidence": f"{asset.ip_address} responded OPEN on ports: {', '.join(str(p.port) for p in sorted(open_ports, key=lambda x: x.port)[:10])}",
                    "impact": "A wide network attack surface increases the likelihood of unintended service exposure or lateral movement.",
                    "remediation": "Audit each listening daemon on this host, disable unused services, and enforce host-level firewall allowlists.",
                }
            )

        for p in open_ports:
            svc_label = p.service_name or f"tcp/{p.port}"

            # 1. Safe network-weakness checks
            for rule in WEAKNESS_RULES:
                if p.port in rule.ports:
                    findings.append(
                        {
                            "id": f"wk-{asset.id}-{p.port}-{rule.category}",
                            "asset_id": str(asset.id),
                            "ip_address": asset.ip_address,
                            "hostname": asset.hostname,
                            "port": p.port,
                            "protocol": p.protocol,
                            "service_name": svc_label,
                            "category": rule.category,
                            "severity": rule.severity,
                            "confidence": "Observed",
                            "title": rule.title,
                            "evidence": f"{asset.ip_address}:{p.port}/{p.protocol} observed OPEN (service: {svc_label}).",
                            "impact": rule.impact,
                            "remediation": rule.remediation,
                        }
                    )

            # 2. Cautious CVE/CVSS matching
            product, version = parse_product_version(p.service_name, p.port)
            if not product:
                continue

            for ref in CVE_CATALOG:
                if ref.product != product:
                    continue

                matched = False
                if version and any(pref and version.startswith(pref) for pref in ref.affected_prefix):
                    matched = True
                    confidence = "Potential match — Needs verification"
                    caveat = (
                        f"Matched observed version '{version}' from banner/service '{svc_label}'. "
                        "OS vendors frequently backport security fixes without changing the visible version string; verify package build on host."
                    )
                elif not version and "" in ref.affected_prefix:
                    matched = True
                    confidence = "Low confidence — Service exposure only"
                    caveat = (
                        f"Port {p.port}/{p.protocol} ({svc_label}) was observed open without an OS/version banner. "
                        "Confirm patch level directly on the host; do not treat as confirmed vulnerable."
                    )

                if matched:
                    dedup_key = (str(asset.id), p.port, ref.cve_id)
                    if dedup_key in seen_cves:
                        continue
                    seen_cves.add(dedup_key)
                    cve_matches.append(
                        {
                            "id": f"cve-{asset.id}-{p.port}-{ref.cve_id}",
                            "cve_id": ref.cve_id,
                            "cvss": ref.cvss,
                            "severity": ref.severity,
                            "asset_id": str(asset.id),
                            "ip_address": asset.ip_address,
                            "hostname": asset.hostname,
                            "port": p.port,
                            "protocol": p.protocol,
                            "product": product,
                            "detected_version": version or "Unknown",
                            "confidence": confidence,
                            "evidence": f"{asset.ip_address}:{p.port}/{p.protocol} -> '{svc_label}'",
                            "summary": ref.summary,
                            "caveat": caveat,
                            "remediation": ref.remediation,
                            "source": ref.source,
                        }
                    )

    # Sort highest severity first
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 5), f["ip_address"], f["port"] or 0))
    cve_matches.sort(key=lambda c: (-c["cvss"], c["ip_address"], c["port"]))

    # Transparent 0-100 risk posture score
    score = 0
    for f in findings:
        score += {"critical": 25, "high": 14, "medium": 7, "low": 2}.get(f["severity"], 0)
    for c in cve_matches:
        score += 12 if c["cvss"] >= 9.0 else 7 if c["cvss"] >= 7.0 else 3
    risk_score = min(100, score)

    return findings, cve_matches, risk_score
