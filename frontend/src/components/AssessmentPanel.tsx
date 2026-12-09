import React, { useEffect, useState } from "react";
import {
  Bug,
  CheckCircle,
  Info,
  ShieldWarning,
  Sparkle,
  Warning,
  WarningCircle,
  Wrench,
} from "@phosphor-icons/react";
import { api } from "../api/client";
import type {
  AIBriefResponse,
  CVEMatch,
  NetworkAssessment,
  WeaknessFinding,
} from "../types/api";
import { formatTime, SeverityBadge } from "./Inspectors";

interface AssessmentPanelProps {
  assessment: NetworkAssessment | null;
  loading: boolean;
  onRefresh: () => void;
}

export const AssessmentPanel: React.FC<AssessmentPanelProps> = ({
  assessment,
  loading,
  onRefresh,
}) => {
  const [subTab, setSubTab] = useState<"findings" | "cves">("findings");
  const [selectedFinding, setSelectedFinding] = useState<WeaknessFinding | null>(null);
  const [selectedCve, setSelectedCve] = useState<CVEMatch | null>(null);

  // AI Security Analyst state
  const [aiLang, setAiLang] = useState<"ar" | "en">("ar");
  const [aiBrief, setAiBrief] = useState<AIBriefResponse | null>(null);
  const [loadingAi, setLoadingAi] = useState(false);

  useEffect(() => {
    setAiBrief(null);
    if (!assessment) {
      setSelectedFinding(null);
      setSelectedCve(null);
      return;
    }
    setSelectedFinding(assessment.findings[0] || null);
    setSelectedCve(assessment.cve_matches[0] || null);
  }, [assessment]);

  const handleGenerateAi = async () => {
    if (!assessment) return;
    setLoadingAi(true);
    try {
      const res = await api.generateAiBrief(assessment.network_id, aiLang);
      setAiBrief(res);
    } finally {
      setLoadingAi(false);
    }
  };

  if (loading && !assessment) {
    return (
      <div className="eui-panel p-10 text-center font-mono text-[12px]" style={{ color: "var(--text-muted)" }}>
        Evaluating network weaknesses, CVEs &amp; live EPSS probabilities...
      </div>
    );
  }

  if (!assessment) {
    return (
      <div className="eui-panel p-10 text-center space-y-3">
        <div className="text-[13px] font-semibold">No Network Selected</div>
        <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
          Select a registered target network in the top bar to view its security posture assessment.
        </p>
      </div>
    );
  }

  const { summary } = assessment;
  const riskColor =
    summary.risk_score >= 70
      ? "#F43F5E"
      : summary.risk_score >= 35
        ? "#F59E0B"
        : "#2DD4BF";

  return (
    <div className="space-y-4">
      {/* Truthful Baseline / Guardrail Banner */}
      <section className="eui-panel px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <Info size={19} weight="duotone" style={{ color: "var(--wazuh-blue)" }} className="shrink-0 mt-0.5" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[13px] font-semibold">
                {assessment.assessment_type === "baseline"
                  ? "Current Baseline Assessment"
                  : "Comparative Network Assessment"}
              </span>
              <span
                className="px-2.5 py-0.5 text-[10px] font-mono uppercase rounded-full border"
                style={{
                  backgroundColor: "var(--wazuh-blue-bg)",
                  borderColor: "var(--wazuh-blue)",
                  color: "var(--wazuh-blue)",
                }}
              >
                {assessment.network_name} ({assessment.network_cidr})
              </span>
              <span className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
                Last scan: {formatTime(assessment.last_scan_at)}
              </span>
            </div>
            <p className="text-[11px] mt-1" style={{ color: "var(--text-secondary)" }}>
              {assessment.coverage_note}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          className="h-8 px-4 text-[12px] font-medium btn-gradient-secondary cursor-pointer"
        >
          Re-Evaluate
        </button>
      </section>

      {/* AI Security Analyst Brief Card */}
      <section className="eui-panel p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Sparkle size={19} weight="duotone" className="text-[#818CF8]" />
            <div>
              <h2 className="text-[13px] font-semibold">AI Security Analyst Brief</h2>
              <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                Generates a prioritized triage &amp; remediation summary from observed findings, CVSS, and EPSS scores.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <select
              aria-label="AI Brief Language"
              value={aiLang}
              onChange={(e) => setAiLang(e.target.value as "ar" | "en")}
              className="h-9 px-3 text-[12px] font-mono eui-input rounded-full"
            >
              <option value="ar">العربية</option>
              <option value="en">English</option>
            </select>
            <button
              type="button"
              onClick={() => void handleGenerateAi()}
              disabled={loadingAi}
              className="h-9 px-4 text-[12px] font-medium btn-gradient-primary flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <Sparkle size={15} weight="duotone" />
              <span>{loadingAi ? "Analyzing..." : "Generate AI Brief"}</span>
            </button>
          </div>
        </div>

        {aiBrief && (
          <div
            className="p-4 rounded-[12px] border space-y-2"
            dir={aiBrief.language === "ar" ? "rtl" : "ltr"}
            style={{
              backgroundColor: "var(--bg-inset)",
              borderColor: "var(--border-subtle)",
            }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono" style={{ color: "var(--text-muted)" }}>
              <span>
                Engine: {aiBrief.source === "gemini_api" ? `Gemini (${aiBrief.model})` : "Local SOC Fallback"}
              </span>
              <span>{formatTime(aiBrief.generated_at)}</span>
            </div>
            <div className="text-[12.5px] leading-relaxed whitespace-pre-wrap">
              {aiBrief.summary_text}
            </div>
            <div className="pt-2 border-t text-[11px]" style={{ borderColor: "var(--border-subtle)", color: "var(--text-muted)" }}>
              {aiBrief.disclaimer}
            </div>
          </div>
        )}
      </section>

      {/* 4 Assessment KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="so-kpi-card px-4 py-3.5 flex items-center justify-between">
          <div>
            <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
              Exposure Risk Score
            </div>
            <div className="text-[24px] font-bold font-mono tabular mt-0.5" style={{ color: riskColor }}>
              {summary.risk_score}
              <span className="text-[12px] font-normal ml-1" style={{ color: "var(--text-muted)" }}>
                /100
              </span>
            </div>
          </div>
          <ShieldWarning size={28} weight="duotone" style={{ color: riskColor }} />
        </div>

        <div className="so-kpi-card px-4 py-3.5 flex items-center justify-between">
          <div>
            <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
              Weakness Findings
            </div>
            <div className="text-[24px] font-bold font-mono tabular mt-0.5">
              {summary.total_findings}
            </div>
          </div>
          <Warning size={28} weight="duotone" className="text-[#F59E0B]" />
        </div>

        <div className="so-kpi-card px-4 py-3.5 flex items-center justify-between">
          <div>
            <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
              Potential CVEs
            </div>
            <div className="text-[24px] font-bold font-mono tabular mt-0.5 text-[#FB7185]">
              {summary.potential_cves_count}
            </div>
          </div>
          <Bug size={28} weight="duotone" className="text-[#F43F5E]" />
        </div>

        <div className="so-kpi-card px-4 py-3.5 flex items-center justify-between">
          <div>
            <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
              Crit / High Findings
            </div>
            <div className="text-[24px] font-bold font-mono tabular mt-0.5 text-[#FB923C]">
              {summary.critical_findings + summary.high_findings}
            </div>
          </div>
          <WarningCircle size={28} weight="duotone" className="text-[#F97316]" />
        </div>
      </div>

      {/* Sub-tabs */}
      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={() => setSubTab("findings")}
          className={`h-9 px-4 text-[12px] font-medium cursor-pointer flex items-center gap-2 ${
            subTab === "findings" ? "btn-gradient-primary" : "btn-gradient-secondary"
          }`}
        >
          <Warning size={16} weight="duotone" />
          <span>Weakness Checks ({assessment.findings.length})</span>
        </button>
        <button
          type="button"
          onClick={() => setSubTab("cves")}
          className={`h-9 px-4 text-[12px] font-medium cursor-pointer flex items-center gap-2 ${
            subTab === "cves" ? "btn-gradient-primary" : "btn-gradient-secondary"
          }`}
        >
          <Bug size={16} weight="duotone" />
          <span>Potential CVE / CVSS / EPSS ({assessment.cve_matches.length})</span>
        </button>
      </div>

      {/* Split-Pane Table + Inspector */}
      {subTab === "findings" ? (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <section className="xl:col-span-8 eui-panel overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr
                    className="border-b text-[11px] font-medium"
                    style={{
                      borderColor: "var(--border-subtle)",
                      backgroundColor: "var(--bg-inset)",
                      color: "var(--text-secondary)",
                    }}
                  >
                    <th className="py-2.5 px-4">Severity</th>
                    <th className="py-2.5 px-4">Host / Port</th>
                    <th className="py-2.5 px-4">Finding</th>
                    <th className="py-2.5 px-4">Confidence</th>
                  </tr>
                </thead>
                <tbody className="text-[12px]">
                  {assessment.findings.map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => setSelectedFinding(f)}
                      className="border-b last:border-b-0 cursor-pointer transition-colors"
                      style={{
                        borderColor: "var(--border-subtle)",
                        backgroundColor:
                          selectedFinding?.id === f.id ? "var(--bg-hover)" : "transparent",
                      }}
                    >
                      <td className="py-2.5 px-4">
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] tabular whitespace-nowrap">
                        <span style={{ color: "var(--wazuh-blue)" }}>{f.ip_address}</span>
                        {f.port ? <span style={{ color: "var(--text-muted)" }}>:{f.port}</span> : null}
                      </td>
                      <td className="py-2.5 px-4 font-medium">{f.title}</td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-[#2DD4BF] whitespace-nowrap">
                        {f.confidence}
                      </td>
                    </tr>
                  ))}
                  {assessment.findings.length === 0 && (
                    <tr>
                      <td colSpan={4} className="py-10 text-center">
                        <div className="inline-flex items-center gap-2 text-[12px] font-mono text-[#2DD4BF]">
                          <CheckCircle size={18} weight="duotone" />
                          <span>No exposed weakness findings detected on current observations.</span>
                        </div>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <aside className="xl:col-span-4 eui-panel p-5 space-y-4 self-start">
            <div className="flex items-center justify-between border-b pb-3" style={{ borderColor: "var(--border-subtle)" }}>
              <h3 className="text-[13px] font-semibold">Finding Details &amp; Remediation</h3>
              {selectedFinding && <SeverityBadge severity={selectedFinding.severity} />}
            </div>
            {selectedFinding ? (
              <div className="space-y-4">
                <div className="text-[13px] font-semibold leading-snug">{selectedFinding.title}</div>
                <div
                  className="p-3 rounded-[10px] border text-[11px] font-mono"
                  style={{ backgroundColor: "var(--bg-inset)", borderColor: "var(--border-subtle)" }}
                >
                  <div className="uppercase text-[10px] mb-1" style={{ color: "var(--text-muted)" }}>
                    Observed Evidence
                  </div>
                  <div>{selectedFinding.evidence}</div>
                </div>
                <div>
                  <div className="text-[11px] font-mono uppercase mb-1" style={{ color: "var(--text-muted)" }}>
                    Security Impact
                  </div>
                  <p className="text-[12px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                    {selectedFinding.impact}
                  </p>
                </div>
                <div
                  className="p-3.5 rounded-[10px] border space-y-1.5"
                  style={{
                    backgroundColor: "rgba(45, 212, 191, 0.06)",
                    borderColor: "rgba(45, 212, 191, 0.3)",
                  }}
                >
                  <div className="flex items-center gap-1.5 text-[11px] font-mono uppercase text-[#2DD4BF]">
                    <Wrench size={14} weight="duotone" />
                    <span>Manual Remediation Guidance</span>
                  </div>
                  <p className="text-[12px] leading-relaxed">{selectedFinding.remediation}</p>
                </div>
              </div>
            ) : (
              <p className="text-[12px] font-mono" style={{ color: "var(--text-muted)" }}>
                Select a weakness finding to inspect evidence and manual remediation steps.
              </p>
            )}
          </aside>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <section className="xl:col-span-8 eui-panel overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr
                    className="border-b text-[11px] font-medium"
                    style={{
                      borderColor: "var(--border-subtle)",
                      backgroundColor: "var(--bg-inset)",
                      color: "var(--text-secondary)",
                    }}
                  >
                    <th className="py-2.5 px-4">CVE ID</th>
                    <th className="py-2.5 px-4">CVSS</th>
                    <th className="py-2.5 px-4">EPSS (30d)</th>
                    <th className="py-2.5 px-4">Host / Product</th>
                    <th className="py-2.5 px-4">Confidence</th>
                  </tr>
                </thead>
                <tbody className="text-[12px]">
                  {assessment.cve_matches.map((c) => {
                    const epssPct =
                      c.epss_score !== null && c.epss_score !== undefined
                        ? `${(c.epss_score * 100).toFixed(1)}%`
                        : "N/A";
                    return (
                      <tr
                        key={c.id}
                        onClick={() => setSelectedCve(c)}
                        className="border-b last:border-b-0 cursor-pointer transition-colors"
                        style={{
                          borderColor: "var(--border-subtle)",
                          backgroundColor:
                            selectedCve?.id === c.id ? "var(--bg-hover)" : "transparent",
                        }}
                      >
                        <td className="py-2.5 px-4 font-mono font-semibold text-[#FB7185] whitespace-nowrap">
                          {c.cve_id}
                        </td>
                        <td className="py-2.5 px-4 font-mono font-bold tabular">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[11px] border ${
                              c.cvss >= 9.0
                                ? "bg-[#F43F5E]/15 text-[#FB7185] border-[#F43F5E]/40"
                                : "bg-[#F97316]/15 text-[#FB923C] border-[#F97316]/40"
                            }`}
                          >
                            {c.cvss.toFixed(1)}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono font-semibold tabular">
                          <span className="px-2 py-0.5 rounded-full text-[11px] border bg-[#818CF8]/15 text-[#A5B4FC] border-[#818CF8]/40">
                            {epssPct}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[11px]">
                          <span style={{ color: "var(--wazuh-blue)" }}>
                            {c.ip_address}:{c.port}
                          </span>{" "}
                          · {c.product} ({c.detected_version})
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[11px] text-[#FBBF24]">
                          {c.confidence}
                        </td>
                      </tr>
                    );
                  })}
                  {assessment.cve_matches.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-10 text-center text-[12px] font-mono" style={{ color: "var(--text-muted)" }}>
                        No candidate CVE matches for currently observed service versions. Run an Nmap (-sV) scan to enrich version banners.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <aside className="xl:col-span-4 eui-panel p-5 space-y-4 self-start">
            <div className="flex items-center justify-between border-b pb-3" style={{ borderColor: "var(--border-subtle)" }}>
              <h3 className="text-[13px] font-semibold">CVE Evidence &amp; EPSS</h3>
              {selectedCve && <SeverityBadge severity={selectedCve.severity} />}
            </div>
            {selectedCve ? (
              <div className="space-y-3.5">
                <div className="flex items-center justify-between">
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${selectedCve.cve_id}`}
                    target="_blank"
                    rel="noreferrer"
                    className="font-mono font-bold text-[15px] text-[#FB7185] hover:underline"
                  >
                    {selectedCve.cve_id} ↗
                  </a>
                  <div className="flex items-center gap-2 font-mono text-[11px]">
                    <span>CVSS {selectedCve.cvss.toFixed(1)}</span>
                    <span className="text-[#A5B4FC]">
                      EPSS{" "}
                      {selectedCve.epss_score !== null && selectedCve.epss_score !== undefined
                        ? `${(selectedCve.epss_score * 100).toFixed(1)}%`
                        : "N/A"}
                    </span>
                  </div>
                </div>
                <p className="text-[12px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  {selectedCve.summary}
                </p>
                <div
                  className="p-3 rounded-[10px] border text-[11px] font-mono space-y-1"
                  style={{ backgroundColor: "var(--bg-inset)", borderColor: "var(--border-subtle)" }}
                >
                  <div className="text-[10px] uppercase" style={{ color: "var(--text-muted)" }}>
                    Evidence ({selectedCve.source})
                  </div>
                  <div>{selectedCve.evidence}</div>
                </div>
                <div
                  className="p-3 rounded-[10px] border text-[11px] leading-relaxed"
                  style={{
                    backgroundColor: "rgba(245, 158, 11, 0.08)",
                    borderColor: "rgba(245, 158, 11, 0.35)",
                    color: "#FBBF24",
                  }}
                >
                  <strong>Confidence Caveat ({selectedCve.confidence}):</strong> {selectedCve.caveat}
                </div>
                <div
                  className="p-3 rounded-[10px] border space-y-1"
                  style={{
                    backgroundColor: "rgba(45, 212, 191, 0.06)",
                    borderColor: "rgba(45, 212, 191, 0.3)",
                  }}
                >
                  <div className="text-[10px] font-mono uppercase text-[#2DD4BF]">
                    Manual Next Steps
                  </div>
                  <p className="text-[12px] leading-relaxed">{selectedCve.remediation}</p>
                </div>
              </div>
            ) : (
              <p className="text-[12px] font-mono" style={{ color: "var(--text-muted)" }}>
                Select a CVE candidate to view CVSS, EPSS exploit probability, and evidence.
              </p>
            )}
          </aside>
        </div>
      )}
    </div>
  );
};
