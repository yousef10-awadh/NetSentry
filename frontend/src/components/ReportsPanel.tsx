import React, { useState } from "react";
import { DownloadSimple, FileCode, Printer } from "@phosphor-icons/react";
import type { AlertItem, Asset, Network, NetworkAssessment } from "../types/api";
import { formatTime, SeverityBadge } from "./Inspectors";

interface ReportsPanelProps {
  network: Network | undefined;
  assets: Asset[];
  alerts: AlertItem[];
  assessment: NetworkAssessment | null;
}

function escapeHtml(val: unknown): string {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function buildPrintableHtml(
  mode: "technical" | "executive",
  network: Network,
  assets: Asset[],
  alerts: AlertItem[],
  assessment: NetworkAssessment
): string {
  const isExec = mode === "executive";
  const reportTitle = isExec
    ? "NetSentry Executive Security Assessment"
    : "NetSentry Technical Security Assessment Report";
  const assessmentLabel =
    assessment.assessment_type === "baseline"
      ? "Baseline / Current Assessment (Single Snapshot)"
      : `Comparative Assessment (${assessment.completed_scans_count} Completed Scans)`;

  const topFindingsRows = assessment.findings
    .slice(0, isExec ? 6 : 100)
    .map(
      (f) => `
      <tr>
        <td><span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
        <td class="mono">${escapeHtml(f.ip_address)}${f.port ? `:${f.port}` : ""}</td>
        <td><strong>${escapeHtml(f.title)}</strong><div class="sub">${escapeHtml(isExec ? f.impact : f.evidence)}</div></td>
        <td>${escapeHtml(f.remediation)}</td>
      </tr>`
    )
    .join("");

  const cveRows = assessment.cve_matches
    .map(
      (c) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(c.cve_id)}</strong></td>
        <td class="mono"><strong>${c.cvss.toFixed(1)}</strong></td>
        <td class="mono">${escapeHtml(c.ip_address)}:${c.port} (${escapeHtml(c.product)} ${escapeHtml(c.detected_version)})</td>
        <td>${escapeHtml(c.confidence)}<div class="sub">${escapeHtml(c.caveat)}</div></td>
      </tr>`
    )
    .join("");

  const assetRows = assets
    .map((a) => {
      const open = (a.ports || [])
        .filter((p) => p.state.toLowerCase() === "open")
        .map((p) => `${p.port}/${p.service_name || "tcp"}`)
        .join(", ");
      return `
      <tr>
        <td class="mono"><strong>${escapeHtml(a.ip_address)}</strong></td>
        <td class="mono">${escapeHtml(a.hostname || "Unknown")}</td>
        <td class="mono">${escapeHtml(a.mac_address || "Unknown")}</td>
        <td class="mono">${escapeHtml(open || "None observed")}</td>
      </tr>`;
    })
    .join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>${escapeHtml(reportTitle)} — ${escapeHtml(network.name)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; font-size: 13px; }
  h1 { margin: 0 0 4px 0; font-size: 22px; color: #0f172a; }
  h2 { margin: 24px 0 10px 0; font-size: 15px; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; color: #0369a1; }
  .meta { color: #475569; font-size: 12px; margin-bottom: 18px; }
  .callout { background: #f8fafc; border-left: 4px solid #0284c7; padding: 12px 14px; margin: 14px 0; font-size: 12px; color: #334155; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #ffffff; }
  .kpi .lbl { font-size: 11px; color: #64748b; text-transform: uppercase; }
  .kpi .val { font-size: 22px; font-weight: 700; font-family: monospace; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }
  th, td { border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; color: #334155; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }
  .sub { color: #64748b; font-size: 11px; margin-top: 3px; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 10px; font-weight: 700; font-family: monospace; }
  .sev-critical { background: #ffe4e6; color: #be123c; }
  .sev-high { background: #ffedd5; color: #c2410c; }
  .sev-medium { background: #fef3c7; color: #b45309; }
  .sev-low { background: #e0f2fe; color: #0369a1; }
  .footer { margin-top: 30px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
  @media print { body { margin: 14px; } }
</style>
</head>
<body>
  <h1>${escapeHtml(reportTitle)}</h1>
  <div class="meta">
    <strong>Authorized Scope:</strong> ${escapeHtml(network.name)} (${escapeHtml(network.cidr)}) ·
    <strong>Assessment Type:</strong> ${escapeHtml(assessmentLabel)} ·
    <strong>Generated (UTC):</strong> ${escapeHtml(formatTime(assessment.assessed_at))} ·
    <strong>Last Scan:</strong> ${escapeHtml(formatTime(assessment.last_scan_at))}
  </div>

  <div class="callout">
    <strong>Scope &amp; Methodology Caveat:</strong> ${escapeHtml(assessment.coverage_note)}
  </div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Risk Score</div><div class="val">${assessment.summary.risk_score}/100</div></div>
    <div class="kpi"><div class="lbl">Discovered Assets</div><div class="val">${assessment.summary.total_assets}</div></div>
    <div class="kpi"><div class="lbl">Weakness Findings</div><div class="val">${assessment.summary.total_findings}</div></div>
    <div class="kpi"><div class="lbl">Potential CVEs</div><div class="val">${assessment.summary.potential_cves_count}</div></div>
  </div>

  ${
    isExec
      ? `<h2>Executive Summary &amp; Business Impact</h2>
         <p>NetSentry assessed the authorized network scope <strong>${escapeHtml(network.cidr)}</strong> and identified <strong>${assessment.summary.total_assets}</strong> active host(s) exposing <strong>${assessment.summary.total_open_ports}</strong> open TCP port(s). Automated safe weakness checks flagged <strong>${assessment.summary.critical_findings}</strong> critical and <strong>${assessment.summary.high_findings}</strong> high-priority exposure items, alongside <strong>${assessment.summary.potential_cves_count}</strong> candidate CVE matches requiring host-level verification and <strong>${alerts.filter((a) => a.status === "open").length}</strong> open SOC alerts.</p>`
      : ""
  }

  <h2>${isExec ? "Top Priority Remediation Actions" : "Network Weakness Findings & Manual Remediation"}</h2>
  <table>
    <thead><tr><th>Severity</th><th>Target</th><th>${isExec ? "Finding & Business Impact" : "Finding & Observed Evidence"}</th><th>Manual Remediation</th></tr></thead>
    <tbody>${topFindingsRows || '<tr><td colspan="4">No weakness findings detected on current observations.</td></tr>'}</tbody>
  </table>

  ${
    !isExec
      ? `<h2>Candidate CVE / CVSS Matches (Requires Verification)</h2>
         <table>
           <thead><tr><th>CVE ID</th><th>CVSS</th><th>Observed Service</th><th>Confidence &amp; Backport Caveat</th></tr></thead>
           <tbody>${cveRows || '<tr><td colspan="4">No candidate CVE matches for currently observed service banners.</td></tr>'}</tbody>
         </table>

         <h2>Discovered Asset &amp; Service Inventory</h2>
         <table>
           <thead><tr><th>IP Address</th><th>Hostname</th><th>MAC Address</th><th>Open Ports &amp; Services</th></tr></thead>
           <tbody>${assetRows || '<tr><td colspan="4">No assets recorded for this scope yet.</td></tr>'}</tbody>
         </table>`
      : ""
  }

  <div class="footer">
    <span>NetSentry v2.0 — Authorized Discovery &amp; Assessment Platform</span>
    <span>Read-Only Assessment · No Automated Host Changes</span>
  </div>
</body>
</html>`;
}

export const ReportsPanel: React.FC<ReportsPanelProps> = ({
  network,
  assets,
  alerts,
  assessment,
}) => {
  const [audience, setAudience] = useState<"executive" | "technical">("executive");

  if (!network || !assessment) {
    return (
      <div className="eui-panel p-10 text-center font-mono text-[12px]" style={{ color: "var(--text-muted)" }}>
        Select a target network with scan observations to preview and export reports.
      </div>
    );
  }

  const handlePrintPdf = () => {
    const html = buildPrintableHtml(audience, network, assets, alerts, assessment);
    const win = window.open("", "_blank", "width=1024,height=780");
    if (!win) return;
    win.document.write(html);
    win.document.close();
    setTimeout(() => win.print(), 250);
  };

  const handleDownloadHtml = () => {
    const html = buildPrintableHtml(audience, network, assets, alerts, assessment);
    const blob = new Blob([html], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `netsentry_${audience}_report_${network.name.toLowerCase().replace(/\s+/g, "_")}.html`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadJson = () => {
    const payload = {
      report_audience: audience,
      generated_at: new Date().toISOString(),
      network,
      assessment,
      assets,
      open_alerts_count: alerts.filter((a) => a.status === "open").length,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `netsentry_${audience}_report_${network.name.toLowerCase().replace(/\s+/g, "_")}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      {/* Audience Switcher + Export Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setAudience("executive")}
            className={`h-9 px-4 text-[12px] font-medium cursor-pointer ${
              audience === "executive" ? "btn-gradient-primary" : "btn-gradient-secondary"
            }`}
          >
            Executive Report
          </button>
          <button
            type="button"
            onClick={() => setAudience("technical")}
            className={`h-9 px-4 text-[12px] font-medium cursor-pointer ${
              audience === "technical" ? "btn-gradient-primary" : "btn-gradient-secondary"
            }`}
          >
            Technical Report
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handlePrintPdf}
            className="h-9 px-4 text-[12px] font-medium btn-gradient-primary flex items-center gap-1.5 cursor-pointer"
          >
            <Printer size={15} weight="duotone" />
            <span>Print / Save PDF</span>
          </button>
          <button
            type="button"
            onClick={handleDownloadHtml}
            className="h-9 px-4 text-[12px] font-medium btn-gradient-secondary flex items-center gap-1.5 cursor-pointer"
          >
            <DownloadSimple size={15} weight="duotone" />
            <span>Export HTML</span>
          </button>
          <button
            type="button"
            onClick={handleDownloadJson}
            className="h-9 px-4 text-[12px] font-medium btn-gradient-secondary flex items-center gap-1.5 cursor-pointer"
          >
            <FileCode size={15} weight="duotone" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Live Report Preview Card */}
      <section className="eui-panel p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b pb-4" style={{ borderColor: "var(--border-subtle)" }}>
          <div>
            <div className="text-[11px] font-mono uppercase" style={{ color: "var(--wazuh-blue)" }}>
              {audience === "executive" ? "Executive Risk Brief" : "Technical Security Assessment"}
            </div>
            <h2 className="text-[18px] font-bold mt-1">
              {network.name} ({network.cidr})
            </h2>
            <div className="text-[11px] font-mono mt-1" style={{ color: "var(--text-muted)" }}>
              Type: {assessment.assessment_type === "baseline" ? "Baseline Assessment" : `Comparative (${assessment.completed_scans_count} scans)`} ·
              Last scan: {formatTime(assessment.last_scan_at)}
            </div>
          </div>
          <div className="text-right">
            <div className="text-[11px] font-mono uppercase" style={{ color: "var(--text-muted)" }}>
              Risk Posture
            </div>
            <div className="text-[26px] font-bold font-mono tabular text-[#22B3FF]">
              {assessment.summary.risk_score}/100
            </div>
          </div>
        </div>

        <div
          className="p-3.5 rounded-[10px] border text-[12px]"
          style={{ backgroundColor: "var(--bg-inset)", borderColor: "var(--border-subtle)", color: "var(--text-secondary)" }}
        >
          <strong style={{ color: "var(--text-primary)" }}>Coverage &amp; Limitations:</strong>{" "}
          {assessment.coverage_note}
        </div>

        {audience === "executive" ? (
          <div className="space-y-4">
            <p className="text-[13px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              Across authorized scope <strong style={{ color: "var(--text-primary)" }}>{network.cidr}</strong>, NetSentry
              inventoried <strong style={{ color: "var(--text-primary)" }}>{assessment.summary.total_assets}</strong> host(s)
              and <strong style={{ color: "var(--text-primary)" }}>{assessment.summary.total_open_ports}</strong> exposed TCP
              port(s). Safe weakness checks identified{" "}
              <strong className="text-[#FB7185]">{assessment.summary.critical_findings + assessment.summary.high_findings}</strong>{" "}
              critical/high-priority exposure item(s) and{" "}
              <strong className="text-[#FBBF24]">{assessment.summary.potential_cves_count}</strong> candidate CVE match(es)
              that require host-level patch verification.
            </p>
            <div>
              <h3 className="text-[13px] font-semibold mb-2">Top Priorities</h3>
              <div className="space-y-2">
                {assessment.findings.slice(0, 5).map((f) => (
                  <div
                    key={f.id}
                    className="p-3 rounded-[10px] border flex items-start justify-between gap-3"
                    style={{ backgroundColor: "var(--bg-inset)", borderColor: "var(--border-subtle)" }}
                  >
                    <div>
                      <div className="text-[12px] font-semibold">{f.title}</div>
                      <div className="text-[11px] mt-0.5" style={{ color: "var(--text-secondary)" }}>
                        {f.remediation}
                      </div>
                    </div>
                    <SeverityBadge severity={f.severity} />
                  </div>
                ))}
                {assessment.findings.length === 0 && (
                  <div className="text-[12px] font-mono" style={{ color: "var(--text-muted)" }}>
                    No high-priority weaknesses identified in this snapshot.
                  </div>
                )}
              </div>
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            <div>
              <h3 className="text-[13px] font-semibold mb-2">
                Technical Findings ({assessment.findings.length}) &amp; CVE Candidates ({assessment.cve_matches.length})
              </h3>
              <div className="overflow-x-auto border rounded-[10px]" style={{ borderColor: "var(--border-subtle)" }}>
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr
                      className="border-b text-[11px] font-medium"
                      style={{ borderColor: "var(--border-subtle)", backgroundColor: "var(--bg-inset)", color: "var(--text-secondary)" }}
                    >
                      <th className="py-2 px-3">Severity</th>
                      <th className="py-2 px-3">Host / Port</th>
                      <th className="py-2 px-3">Evidence</th>
                      <th className="py-2 px-3">Remediation</th>
                    </tr>
                  </thead>
                  <tbody className="text-[12px]">
                    {assessment.findings.map((f) => (
                      <tr key={f.id} className="border-b last:border-b-0" style={{ borderColor: "var(--border-subtle)" }}>
                        <td className="py-2 px-3"><SeverityBadge severity={f.severity} /></td>
                        <td className="py-2 px-3 font-mono text-[11px] whitespace-nowrap">
                          {f.ip_address}{f.port ? `:${f.port}` : ""}
                        </td>
                        <td className="py-2 px-3 font-mono text-[11px]">{f.evidence}</td>
                        <td className="py-2 px-3 text-[11px]" style={{ color: "var(--text-secondary)" }}>{f.remediation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}
      </section>
    </div>
  );
};
