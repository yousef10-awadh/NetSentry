import asyncio
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import require_permissions
from app.infrastructure.database import get_db
from app.models.asset import Asset
from app.models.network import Network
from app.models.scan_job import ScanJob
from app.modules.assessment.engine import evaluate_network_assessment, parse_product_version

router = APIRouter(tags=["Assessment"])

EPSS_CACHE_PREFIX = "netsentry:epss:"
EPSS_TTL_SECONDS = 86400  # 24 hours
NVD_CACHE_PREFIX = "netsentry:nvd:"
NVD_TTL_SECONDS = 86400  # 24 hours


class WeaknessFindingRead(BaseModel):
    id: str
    asset_id: str
    ip_address: str
    hostname: str | None = None
    port: int | None = None
    protocol: str
    service_name: str
    category: str
    severity: str
    confidence: str
    title: str
    evidence: str
    impact: str
    remediation: str


class CVEMatchRead(BaseModel):
    id: str
    cve_id: str
    cvss: float
    epss_score: float | None = None
    epss_percentile: float | None = None
    severity: str
    asset_id: str
    ip_address: str
    hostname: str | None = None
    port: int
    protocol: str
    product: str
    detected_version: str
    confidence: str
    evidence: str
    summary: str
    caveat: str
    remediation: str
    source: str


class AssessmentSummaryRead(BaseModel):
    total_assets: int
    total_open_ports: int
    total_findings: int
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    potential_cves_count: int
    risk_score: int


class NetworkAssessmentRead(BaseModel):
    network_id: UUID
    network_name: str
    network_cidr: str
    assessment_type: str
    completed_scans_count: int
    assessed_at: datetime
    last_scan_at: datetime | None = None
    coverage_note: str
    summary: AssessmentSummaryRead
    findings: list[WeaknessFindingRead]
    cve_matches: list[CVEMatchRead]


class AIBriefRequest(BaseModel):
    language: Literal["ar", "en"] = "ar"


class AIBriefResponse(BaseModel):
    network_id: UUID
    language: str
    source: str
    model: str
    generated_at: datetime
    disclaimer: str
    summary_text: str


def _http_get_json(url: str, timeout: float = 3.0) -> dict:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "NetSentry/2.0 (EPSS Client)"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _http_post_json(url: str, payload: dict, timeout: float = 15.0) -> dict:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


async def fetch_epss_scores(
    cve_ids: list[str],
    redis_client,
) -> dict[str, tuple[float | None, float | None]]:
    """Fetch live EPSS 30-day exploit probabilities from FIRST.org with Redis caching."""
    unique_ids = sorted(set(cve_ids))
    if not unique_ids:
        return {}

    results: dict[str, tuple[float | None, float | None]] = {}
    missing: list[str] = []

    for cid in unique_ids:
        try:
            cached = await redis_client.get(f"{EPSS_CACHE_PREFIX}{cid}") if redis_client else None
            if cached:
                parsed = json.loads(cached)
                results[cid] = (parsed.get("epss"), parsed.get("percentile"))
                continue
        except Exception:
            pass
        missing.append(cid)

    if missing:
        try:
            qs = urllib.parse.urlencode({"cve": ",".join(missing[:30])})
            data = await asyncio.to_thread(
                _http_get_json,
                f"https://api.first.org/data/v1/epss?{qs}",
                3.5,
            )
            for row in data.get("data", []):
                cid = str(row.get("cve", "")).upper()
                if not cid:
                    continue
                epss_val = float(row["epss"]) if row.get("epss") is not None else None
                pct_val = float(row["percentile"]) if row.get("percentile") is not None else None
                results[cid] = (epss_val, pct_val)
                if redis_client:
                    try:
                        await redis_client.setex(
                            f"{EPSS_CACHE_PREFIX}{cid}",
                            EPSS_TTL_SECONDS,
                            json.dumps({"epss": epss_val, "percentile": pct_val}),
                        )
                    except Exception:
                        pass
        except Exception:
            # Graceful offline fallback — never fail the assessment endpoint
            pass

    return results



def _cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


async def fetch_live_nvd_cves(
    product: str,
    version: str,
    redis_client,
) -> list[dict]:
    """Query official NIST NVD API v2.0 for real CVEs & CVSS v3.1 scores with 24h Redis cache."""
    cache_key = f"{NVD_CACHE_PREFIX}{product}:{version}"
    if redis_client:
        try:
            cached = await redis_client.get(cache_key)
            if cached is not None:
                return json.loads(cached)
        except Exception:
            pass

    parsed_rows: list[dict] = []
    try:
        qs = urllib.parse.urlencode(
            {"keywordSearch": f"{product} {version}", "resultsPerPage": "5"}
        )
        headers = {"User-Agent": "NetSentry/2.0 (NVD Client)"}
        nvd_key = os.getenv("NVD_API_KEY", "").strip()
        if nvd_key:
            headers["apiKey"] = nvd_key

        def _req() -> dict:
            r = urllib.request.Request(
                f"https://services.nvd.nist.gov/rest/json/cves/2.0?{qs}",
                headers=headers,
                method="GET",
            )
            with urllib.request.urlopen(r, timeout=5.0) as resp:
                return json.loads(resp.read().decode("utf-8"))

        data = await asyncio.to_thread(_req)
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = str(cve.get("id", "")).strip()
            if not cve_id:
                continue
            metrics = cve.get("metrics", {})
            cvss_val = None
            for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                arr = metrics.get(metric_key)
                if arr and isinstance(arr, list):
                    cvss_data = arr[0].get("cvssData", {})
                    if cvss_data.get("baseScore") is not None:
                        cvss_val = float(cvss_data["baseScore"])
                        break
            if cvss_val is None:
                continue
            descs = cve.get("descriptions", [])
            en_desc = next(
                (d.get("value", "") for d in descs if d.get("lang") == "en"),
                "Official NIST NVD vulnerability record.",
            )
            parsed_rows.append(
                {
                    "cve_id": cve_id,
                    "cvss": cvss_val,
                    "severity": _cvss_to_severity(cvss_val),
                    "summary": en_desc[:320],
                }
            )
        if redis_client:
            try:
                await redis_client.setex(cache_key, NVD_TTL_SECONDS, json.dumps(parsed_rows))
            except Exception:
                pass
    except Exception:
        return []

    return parsed_rows


async def _load_network_assessment(
    network_id: UUID,
    session: AsyncSession,
    redis_client,
) -> NetworkAssessmentRead:
    network = await session.get(Network, network_id)
    if network is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Network not found.",
        )

    assets = list(
        (
            await session.scalars(
                select(Asset)
                .where(Asset.network_id == network_id)
                .options(selectinload(Asset.ports))
                .order_by(Asset.ip_address.asc())
            )
        ).all()
    )

    completed_scans_count = int(
        await session.scalar(
            select(func.count(ScanJob.id)).where(
                ScanJob.network_id == network_id,
                ScanJob.status == "completed",
            )
        )
        or 0
    )

    last_scan_at = await session.scalar(
        select(func.max(ScanJob.finished_at)).where(
            ScanJob.network_id == network_id,
            ScanJob.status == "completed",
        )
    )

    findings_raw, cves_raw, risk_score = evaluate_network_assessment(assets)

    # Enrich with live official NIST NVD API v2.0 for any service where a real version was detected
    existing_keys = {(c["asset_id"], c["port"], c["cve_id"]) for c in cves_raw}
    queried_pairs: dict[tuple[str, str], list[dict]] = {}
    for asset in assets:
        for p in (asset.ports or []):
            if str(p.state).lower() != "open":
                continue
            prod, ver = parse_product_version(p.service_name, p.port)
            if not prod or not ver:
                continue
            pair = (prod, ver)
            if pair not in queried_pairs:
                queried_pairs[pair] = await fetch_live_nvd_cves(prod, ver, redis_client)
            for nvd_row in queried_pairs[pair]:
                k = (str(asset.id), p.port, nvd_row["cve_id"])
                if k in existing_keys:
                    continue
                existing_keys.add(k)
                svc_label = p.service_name or f"tcp/{p.port}"
                cves_raw.append(
                    {
                        "id": f"nvd-{asset.id}-{p.port}-{nvd_row['cve_id']}",
                        "cve_id": nvd_row["cve_id"],
                        "cvss": nvd_row["cvss"],
                        "severity": nvd_row["severity"],
                        "asset_id": str(asset.id),
                        "ip_address": asset.ip_address,
                        "hostname": asset.hostname,
                        "port": p.port,
                        "protocol": p.protocol,
                        "product": prod,
                        "detected_version": ver,
                        "confidence": "Potential match — Needs verification",
                        "evidence": f"{asset.ip_address}:{p.port}/{p.protocol} -> '{svc_label}'",
                        "summary": nvd_row["summary"],
                        "caveat": f"Live record from NIST NVD API v2.0 matched against observed '{prod} {ver}'. Verify OS backport patches directly on host.",
                        "remediation": f"Review official NVD advisory for {nvd_row['cve_id']} and verify the installed package version on {asset.ip_address}.",
                        "source": "NIST NVD API v2.0 (Live)",
                    }
                )

    cves_raw.sort(key=lambda c: (-c["cvss"], c["ip_address"], c["port"]))
    epss_map = await fetch_epss_scores([c["cve_id"] for c in cves_raw], redis_client)

    enriched_cves: list[CVEMatchRead] = []
    for c in cves_raw:
        epss_val, pct_val = epss_map.get(c["cve_id"], (None, None))
        enriched_cves.append(
            CVEMatchRead(
                **c,
                epss_score=epss_val,
                epss_percentile=pct_val,
            )
        )

    total_open_ports = sum(
        1
        for a in assets
        for p in (a.ports or [])
        if str(p.state).lower() == "open"
    )

    assessment_type = "baseline" if completed_scans_count <= 1 else "comparative"
    coverage_note = (
        "Discovery & passive assessment only (no exploit execution or host modification). "
        "CVE matches are banner/service-based candidates enriched with FIRST.org EPSS probabilities when online."
    )

    return NetworkAssessmentRead(
        network_id=network.id,
        network_name=network.name,
        network_cidr=network.cidr,
        assessment_type=assessment_type,
        completed_scans_count=completed_scans_count,
        assessed_at=datetime.now(UTC),
        last_scan_at=last_scan_at,
        coverage_note=coverage_note,
        summary=AssessmentSummaryRead(
            total_assets=len(assets),
            total_open_ports=total_open_ports,
            total_findings=len(findings_raw),
            critical_findings=sum(1 for f in findings_raw if f["severity"] == "critical"),
            high_findings=sum(1 for f in findings_raw if f["severity"] == "high"),
            medium_findings=sum(1 for f in findings_raw if f["severity"] == "medium"),
            low_findings=sum(1 for f in findings_raw if f["severity"] == "low"),
            potential_cves_count=len(enriched_cves),
            risk_score=risk_score,
        ),
        findings=[WeaknessFindingRead(**f) for f in findings_raw],
        cve_matches=enriched_cves,
    )


@router.get(
    "/networks/{network_id}/assessment",
    response_model=NetworkAssessmentRead,
    dependencies=[Depends(require_permissions("assets:read"))],
)
async def get_network_assessment(
    network_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    redis_client = getattr(request.app.state, "redis", None)
    return await _load_network_assessment(network_id, session, redis_client)


@router.post(
    "/networks/{network_id}/ai-brief",
    response_model=AIBriefResponse,
    dependencies=[Depends(require_permissions("assets:read"))],
)
async def generate_ai_security_brief(
    network_id: UUID,
    payload: AIBriefRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    """Generate a prioritized SOC triage & remediation brief using Gemini API (with deterministic fallback)."""
    redis_client = getattr(request.app.state, "redis", None)
    assessment = await _load_network_assessment(network_id, session, redis_client)

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    model_name = os.getenv("GEMINI_MODEL", "gemini-flash-latest").strip() or "gemini-flash-latest"

    compact_context = {
        "network": f"{assessment.network_name} ({assessment.network_cidr})",
        "assessment_type": assessment.assessment_type,
        "risk_score": assessment.summary.risk_score,
        "assets": assessment.summary.total_assets,
        "open_ports": assessment.summary.total_open_ports,
        "top_findings": [
            {
                "severity": f.severity,
                "target": f"{f.ip_address}:{f.port}" if f.port else f.ip_address,
                "title": f.title,
                "remediation": f.remediation,
            }
            for f in assessment.findings[:8]
        ],
        "top_cves": [
            {
                "cve": c.cve_id,
                "cvss": c.cvss,
                "epss_pct": round(c.epss_score * 100, 1) if c.epss_score is not None else None,
                "target": f"{c.ip_address}:{c.port}",
                "product": f"{c.product} {c.detected_version}",
                "confidence": c.confidence,
            }
            for c in assessment.cve_matches[:6]
        ],
    }

    lang_instruction = (
        "Write the entire response in clear, professional Arabic."
        if payload.language == "ar"
        else "Write the entire response in clear, concise English."
    )
    prompt = (
        "You are a senior SOC analyst reviewing a read-only network discovery assessment from NetSentry. "
        f"{lang_instruction} "
        "Provide: (1) a 2-sentence executive posture summary, (2) Top 3 prioritized manual remediation actions "
        "based strictly on the data below (mentioning EPSS/CVSS where present), and (3) a brief verification note. "
        "Never claim CVEs are confirmed from banner matches alone, and never invent hosts or ports not in the JSON.\n\n"
        f"DATA:\n{json.dumps(compact_context, ensure_ascii=False)}"
    )

    disclaimer = (
        "تحليل مساعد بالذكاء الاصطناعي مبني على بيانات الفحص المرصودة فقط — تحقق يدوياً قبل تطبيق أي تغيير."
        if payload.language == "ar"
        else "AI-assisted summary grounded in observed scan data only — verify manually before making host changes."
    )

    if api_key:
        try:
            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{urllib.parse.quote(model_name)}:generateContent?key={urllib.parse.quote(api_key)}"
            )
            resp = await asyncio.to_thread(
                _http_post_json,
                url,
                {"contents": [{"parts": [{"text": prompt}]}]},
                15.0,
            )
            text = (
                resp.get("candidates", [{}])[0]
                .get("content", {})
                .get("parts", [{}])[0]
                .get("text", "")
                .strip()
            )
            if text:
                return AIBriefResponse(
                    network_id=network_id,
                    language=payload.language,
                    source="gemini_api",
                    model=model_name,
                    generated_at=datetime.now(UTC),
                    disclaimer=disclaimer,
                    summary_text=text,
                )
        except Exception:
            pass

    # Deterministic local fallback when GEMINI_API_KEY is unset or unreachable
    s = assessment.summary
    top_f = assessment.findings[:3]
    if payload.language == "ar":
        lines = [
            f"ملخص الوضع الأمني ({assessment.network_name} — {assessment.network_cidr}):",
            f"درجة المخاطرة الحالية {s.risk_score}/100 عبر {s.total_assets} جهاز و{s.total_open_ports} منفذ مفتوح، مع رصد {s.total_findings} ملاحظة ضعف و{s.potential_cves_count} ثغرة CVE محتملة تحتاج للتحقق.",
            "",
            "أهم أولويات المعالجة اليدوية:",
        ]
        if top_f:
            for idx, f in enumerate(top_f, 1):
                lines.append(
                    f"{idx}. [{f.severity.upper()}] {f.ip_address}{f':{f.port}' if f.port else ''} — {f.title}. الإجراء: {f.remediation}"
                )
        else:
            lines.append("• لا توجد نقاط ضعف حرجة مرصودة حالياً؛ استمر في المراقبة الدورية.")
        lines.append("")
        lines.append("ملاحظة: لتفعيل التحليل الحي بنموذج Gemini أضف GEMINI_API_KEY في ملف .env.")
        fallback_text = "\n".join(lines)
    else:
        lines = [
            f"Security Posture Summary ({assessment.network_name} — {assessment.network_cidr}):",
            f"Current exposure score is {s.risk_score}/100 across {s.total_assets} host(s) and {s.total_open_ports} open port(s), with {s.total_findings} weakness finding(s) and {s.potential_cves_count} candidate CVE match(es).",
            "",
            "Top Manual Remediation Priorities:",
        ]
        if top_f:
            for idx, f in enumerate(top_f, 1):
                lines.append(
                    f"{idx}. [{f.severity.upper()}] {f.ip_address}{f':{f.port}' if f.port else ''} — {f.title}. Action: {f.remediation}"
                )
        else:
            lines.append("• No critical exposure findings observed; maintain scheduled discovery scans.")
        lines.append("")
        lines.append("Note: Set GEMINI_API_KEY in .env to enable live Gemini AI triage.")
        fallback_text = "\n".join(lines)

    return AIBriefResponse(
        network_id=network_id,
        language=payload.language,
        source="local_fallback",
        model="deterministic-soc-engine",
        generated_at=datetime.now(UTC),
        disclaimer=disclaimer,
        summary_text=fallback_text,
    )


class AIChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str


class AIChatRequest(BaseModel):
    message: str
    history: list[AIChatMessage] = []


class AIChatResponse(BaseModel):
    reply: str
    source: str


@router.post(
    "/networks/{network_id}/ai-chat",
    response_model=AIChatResponse,
    dependencies=[Depends(require_permissions("assets:read"))],
)
async def chat_with_netsentry_ai(
    network_id: UUID,
    payload: AIChatRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
):
    """Interactive AI assistant strictly scoped to NetSentry, discovered hosts, ports, and CVEs."""
    redis_client = getattr(request.app.state, "redis", None)
    assessment = await _load_network_assessment(network_id, session, redis_client)

    assets = list(
        (
            await session.scalars(
                select(Asset)
                .where(Asset.network_id == network_id)
                .options(selectinload(Asset.ports))
                .order_by(Asset.ip_address.asc())
            )
        ).all()
    )

    live_context = {
        "platform": "NetSentry v2.0 (Internal Attack Surface Management, Network Security Monitoring, Mini-SOC)",
        "capabilities": [
            "Authorized CIDR scanning (TCP Connect, Nmap -sV, Scapy SYN) with port profiles up to 1-65535",
            "Asset inventory with MAC OUI Vendor lookup and OS/Device fingerprinting",
            "Network Topology Map (Apache ECharts Graph) distinguishing observed hosts vs inferred subnet links",
            "Weakness checks + Live NIST NVD API v2.0 CVE/CVSS + FIRST.org EPSS exploit probabilities",
            "Continuous Auto-Scan scheduler, SIEM Log Collector, RBAC, Argon2id Auth, Audit Trail, and Technical/Executive Reports",
        ],
        "current_network": f"{assessment.network_name} ({assessment.network_cidr})",
        "risk_score": assessment.summary.risk_score,
        "assets": [
            {
                "ip": a.ip_address,
                "hostname": a.hostname,
                "mac": a.mac_address,
                "open_ports": [
                    f"{p.port}/{p.service_name or 'tcp'}"
                    for p in (a.ports or [])
                    if str(p.state).lower() == "open"
                ],
            }
            for a in assets[:25]
        ],
        "top_findings": [
            {
                "severity": f.severity,
                "target": f"{f.ip_address}:{f.port}" if f.port else f.ip_address,
                "title": f.title,
                "remediation": f.remediation,
            }
            for f in assessment.findings[:12]
        ],
        "top_cves": [
            {
                "cve": c.cve_id,
                "cvss": c.cvss,
                "epss_pct": round(c.epss_score * 100, 1) if c.epss_score is not None else None,
                "target": f"{c.ip_address}:{c.port}",
                "service": f"{c.product} {c.detected_version}",
                "confidence": c.confidence,
            }
            for c in assessment.cve_matches[:12]
        ],
    }

    system_rules = (
        "You are NetSentry AI Assistant, an embedded defensive cybersecurity assistant inside NetSentry v2.0.\n"
        "STRICT SCOPE RULE: You MUST ONLY answer questions related to:\n"
        "1. The NetSentry platform (what it does, its architecture, features, pages, RBAC, scanning engines, reports).\n"
        "2. The live discovered hosts, open ports, services, weakness findings, CVEs/CVSS/EPSS, and remediation steps in LIVE_CONTEXT below.\n"
        "3. Defensive network security concepts directly relevant to ports, services, and vulnerabilities.\n"
        "REFUSAL RULE: If the user asks about ANYTHING outside NetSentry or defensive network security "
        "(e.g., cooking, sports, movies, general homework, unrelated coding, politics, or offensive exploit payloads/hacking instructions), "
        "politely refuse in the user's language and say you are specialized exclusively in NetSentry and network security analysis.\n"
        "Be concise, factual, never invent IPs/ports/CVEs not in LIVE_CONTEXT, and reply in the same language the user writes in (Arabic or English).\n\n"
        f"LIVE_CONTEXT:\n{json.dumps(live_context, ensure_ascii=False)}"
    )

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    preferred = os.getenv("GEMINI_MODEL", "gemini-flash-latest").strip() or "gemini-flash-latest"
    candidate_models = list(
        dict.fromkeys(
            [
                preferred,
                "gemini-flash-latest",
                "gemini-flash-lite-latest",
                "gemini-3.1-flash-lite-preview",
                "gemini-3-flash-preview",
            ]
        )
    )

    if api_key:
        contents = [
            {"role": "user", "parts": [{"text": system_rules}]},
            {
                "role": "model",
                "parts": [
                    {
                        "text": "Understood. I will answer only NetSentry and network security questions grounded in LIVE_CONTEXT."
                    }
                ],
            },
        ]
        for msg in payload.history[-6:]:
            contents.append(
                {
                    "role": "user" if msg.role == "user" else "model",
                    "parts": [{"text": msg.content[:1500]}],
                }
            )
        if not payload.history or payload.history[-1].content != payload.message:
            contents.append({"role": "user", "parts": [{"text": payload.message[:1500]}]})

        for m in candidate_models:
            try:
                url = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/"
                    f"{urllib.parse.quote(m)}:generateContent?key={urllib.parse.quote(api_key)}"
                )
                resp = await asyncio.to_thread(_http_post_json, url, {"contents": contents}, 10.0)
                text = (
                    resp.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                    .strip()
                )
                if text:
                    return AIChatResponse(reply=text, source=f"gemini:{m}")
            except Exception:
                continue

    # Smart question-aware local fallback (works offline or during Gemini 503 spikes!)
    q = payload.message.strip().lower()
    is_ar = any("\u0600" <= ch <= "\u06ff" for ch in payload.message)

    in_scope_keywords = (
        "netsentry", "port", "cve", "cvss", "epss", "scan", "nmap", "scapy", "asset",
        "host", "ip", "mac", "vuln", "weak", "alert", "siem", "soc", "log", "risk",
        "secure", "security", "network", "subnet", "cidr", "ssh", "http", "smb", "rdp",
        "ftp", "telnet", "mysql", "postgres", "redis", "topology", "report", "audit",
        "مشروع", "منصة", "بورت", "منفذ", "منافذ", "ثغر", "ثغرات", "فحص", "جهاز",
        "اجهز", "أجهز", "شبك", "تأمين", "أمان", "امان", "حماي", "تنبيه", "تقرير",
        "ماك", "مخاطر", "خطر", "سجل", "خريطة", "يعمل", "فائد", "اشرح", "كيف",
    )
    if not any(k in q for k in in_scope_keywords):
        refusal = (
            "عذراً، أنا مساعد NetSentry AI ومخصص فقط للإجابة عن مشروع NetSentry، الأجهزة المكتشفة، المنافذ المفتوحة، والثغرات وطرق تأمينها."
            if is_ar
            else "Sorry, I am NetSentry AI and I can only answer questions about the NetSentry platform, discovered hosts, open ports, CVEs, and defensive security remediation."
        )
        return AIChatResponse(reply=refusal, source="local_guardrail")

    if any(k in q for k in ("كيف يعمل", "ما هو", "فائد", "مشروع", "what is", "how does", "about")):
        reply = (
            "NetSentry v2.0 هي منصة لإدارة سطح الهجوم الداخلي ومراقبة أمان الشبكات (Mini-SOC):\n"
            "• تكتشف الأجهزة والمنافذ وإصدارات الخدمات عبر Nmap وTCP Connect وScapy.\n"
            "• ترسم خريطة الشبكة التفاعلية وتفحص نقاط الضعف وتربطها بقاعدة NIST NVD وEPSS.\n"
            "• توفر فحصاً تلقائياً دورياً، جامع سجلات SIEM، صلاحيات RBAC، وتقارير تنفيذية وتقنية."
            if is_ar
            else "NetSentry v2.0 is an Internal Attack Surface Management & Mini-SOC platform that discovers authorized hosts/services (Nmap, TCP Connect, Scapy), maps network topology, enriches vulnerabilities via NIST NVD + EPSS, collects SIEM logs, and generates technical/executive reports."
        )
        return AIChatResponse(reply=reply, source="local_assistant")

    lines: list[str] = []
    if is_ar:
        lines.append(
            f"تحليل الشبكة {assessment.network_name} ({assessment.network_cidr}) — درجة المخاطرة: {assessment.summary.risk_score}/100:"
        )
        if assets:
            lines.append("\nالأجهزة والمنافذ المفتوحة:")
            for a in assets[:8]:
                op = [f"{p.port}/{p.service_name or 'tcp'}" for p in (a.ports or []) if str(p.state).lower() == "open"]
                lines.append(f"• {a.ip_address}: {', '.join(op[:6]) if op else 'لا توجد منافذ مفتوحة'}")
        if assessment.cve_matches:
            lines.append("\nأبرز ثغرات CVE المحتملة (تحتاج تحققاً يدوياً):")
            for c in assessment.cve_matches[:5]:
                epss_txt = f" | EPSS {c.epss_score*100:.1f}%" if c.epss_score is not None else ""
                lines.append(f"• {c.cve_id} (CVSS {c.cvss:.1f}{epss_txt}) على {c.ip_address}:{c.port} ({c.product} {c.detected_version})")
        if assessment.findings:
            lines.append("\nأهم توصيات التأمين:")
            for f in assessment.findings[:4]:
                lines.append(f"• [{f.severity.upper()}] {f.ip_address}{f':{f.port}' if f.port else ''}: {f.remediation}")
    else:
        lines.append(
            f"Analysis for {assessment.network_name} ({assessment.network_cidr}) — Risk Score: {assessment.summary.risk_score}/100:"
        )
        if assets:
            lines.append("\nDiscovered Hosts & Open Ports:")
            for a in assets[:8]:
                op = [f"{p.port}/{p.service_name or 'tcp'}" for p in (a.ports or []) if str(p.state).lower() == "open"]
                lines.append(f"• {a.ip_address}: {', '.join(op[:6]) if op else 'No open ports'}")
        if assessment.cve_matches:
            lines.append("\nTop Candidate CVEs (Needs Verification):")
            for c in assessment.cve_matches[:5]:
                lines.append(f"• {c.cve_id} (CVSS {c.cvss:.1f}) on {c.ip_address}:{c.port} ({c.product} {c.detected_version})")
        if assessment.findings:
            lines.append("\nTop Remediation Steps:")
            for f in assessment.findings[:4]:
                lines.append(f"• [{f.severity.upper()}] {f.ip_address}{f':{f.port}' if f.port else ''}: {f.remediation}")

    return AIChatResponse(reply="\n".join(lines), source="local_assistant")
