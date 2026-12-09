import React, { useState } from "react";
import { PaperPlaneTilt, TerminalWindow, Trash } from "@phosphor-icons/react";
import { api } from "../api/client";
import type { IngestedLog } from "../types/api";
import { formatTime, SeverityBadge } from "./Inspectors";

interface LogCollectorPanelProps {
  logs: IngestedLog[];
  canManage: boolean;
  onRefresh: () => Promise<void>;
  onInspectJson: (title: string, subtitle: string, data: unknown) => void;
  onNotify: (kind: "ok" | "err", text: string) => void;
}

const SAMPLE_LOGS = [
  {
    label: "SSH Brute Force",
    source_host: "linux-gw-01",
    facility: "authpriv",
    raw_message: "sshd[4182]: Failed password for invalid user root from 192.168.1.45 port 54122 ssh2",
  },
  {
    label: "Firewall Drop",
    source_host: "edge-router",
    facility: "kern",
    raw_message: "kernel: [UFW BLOCK] IN=eth0 SRC=192.168.1.99 DST=192.168.1.7 PROTO=TCP DPT=445",
  },
  {
    label: "Sudo Root Escalation",
    source_host: "app-srv-02",
    facility: "auth",
    raw_message: "sudo: pam_unix(sudo:session): session opened for user root by analyst(uid=1000)",
  },
];

export const LogCollectorPanel: React.FC<LogCollectorPanelProps> = ({
  logs,
  canManage,
  onRefresh,
  onInspectJson,
  onNotify,
}) => {
  const [sourceHost, setSourceHost] = useState("linux-gw-01");
  const [facility, setFacility] = useState("syslog");
  const [rawMessage, setRawMessage] = useState("");
  const [sending, setSending] = useState(false);

  const handleIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sourceHost.trim() || !rawMessage.trim()) return;
    setSending(true);
    try {
      await api.ingestLog({
        source_host: sourceHost.trim(),
        facility,
        raw_message: rawMessage.trim(),
      });
      setRawMessage("");
      onNotify("ok", "Log entry ingested and auto-classified.");
      await onRefresh();
    } catch (err) {
      onNotify("err", err instanceof Error ? err.message : "Failed to ingest log.");
    } finally {
      setSending(false);
    }
  };

  const handleClear = async () => {
    try {
      await api.clearLogs();
      onNotify("ok", "SIEM log buffer cleared.");
      await onRefresh();
    } catch (err) {
      onNotify("err", err instanceof Error ? err.message : "Failed to clear logs.");
    }
  };

  return (
    <div className="space-y-4">
      {/* Live Ingest Form + Quick Samples */}
      <form onSubmit={handleIngest} className="eui-panel p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <TerminalWindow size={18} weight="duotone" style={{ color: "var(--wazuh-blue)" }} />
            <div>
              <h2 className="text-[13px] font-semibold">SIEM Syslog &amp; Webhook Collector</h2>
              <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                Stream raw syslog, firewall, or auth logs to <code className="font-mono">POST /api/v1/logs/ingest</code> for instant threat classification &amp; asset correlation.
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {SAMPLE_LOGS.map((s) => (
              <button
                key={s.label}
                type="button"
                onClick={() => {
                  setSourceHost(s.source_host);
                  setFacility(s.facility);
                  setRawMessage(s.raw_message);
                }}
                className="h-7 px-3 text-[10px] font-mono btn-gradient-secondary cursor-pointer"
              >
                + {s.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-2">
            <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
              Source Host
            </label>
            <input
              required
              value={sourceHost}
              onChange={(e) => setSourceHost(e.target.value)}
              className="w-full h-9 px-3 text-[12px] font-mono eui-input"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
              Facility
            </label>
            <select
              value={facility}
              onChange={(e) => setFacility(e.target.value)}
              className="w-full h-9 px-3 text-[12px] font-mono eui-input"
            >
              <option value="syslog">syslog</option>
              <option value="authpriv">authpriv</option>
              <option value="auth">auth</option>
              <option value="kern">kern / fw</option>
              <option value="daemon">daemon</option>
            </select>
          </div>
          <div className="md:col-span-6">
            <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
              Raw Syslog / Log Message
            </label>
            <input
              required
              value={rawMessage}
              onChange={(e) => setRawMessage(e.target.value)}
              placeholder="Paste raw syslog, SSH auth, or firewall line..."
              className="w-full h-9 px-3 text-[12px] font-mono eui-input"
            />
          </div>
          <div className="md:col-span-2">
            <button
              type="submit"
              disabled={sending}
              className="w-full h-9 text-[12px] font-medium btn-gradient-primary flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <PaperPlaneTilt size={14} weight="duotone" />
              <span>{sending ? "Sending..." : "Ingest Log"}</span>
            </button>
          </div>
        </div>
      </form>

      {/* Live Ingested Logs Table */}
      <section className="eui-panel overflow-hidden">
        <div
          className="px-4 py-3 border-b flex items-center justify-between"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <span className="text-[13px] font-semibold">Live SIEM Log Stream ({logs.length})</span>
          {canManage && logs.length > 0 && (
            <button
              type="button"
              onClick={() => void handleClear()}
              className="h-7 px-3 text-[11px] font-mono btn-gradient-danger flex items-center gap-1 cursor-pointer"
            >
              <Trash size={13} weight="duotone" />
              <span>Clear Buffer</span>
            </button>
          )}
        </div>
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
                <th className="py-2.5 px-4">Time (UTC)</th>
                <th className="py-2.5 px-4">Severity</th>
                <th className="py-2.5 px-4">Category</th>
                <th className="py-2.5 px-4">Host / IP</th>
                <th className="py-2.5 px-4">Message</th>
              </tr>
            </thead>
            <tbody className="text-[12px]">
              {logs.map((log) => (
                <tr
                  key={log.id}
                  onClick={() =>
                    onInspectJson(
                      `${log.category} · ${log.source_host}`,
                      formatTime(log.received_at),
                      log
                    )
                  }
                  className="border-b last:border-b-0 cursor-pointer hover:bg-[var(--bg-hover)]"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <td
                    className="py-2.5 px-4 font-mono text-[11px] tabular whitespace-nowrap"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {formatTime(log.received_at)}
                  </td>
                  <td className="py-2.5 px-4">
                    <SeverityBadge severity={log.severity} />
                  </td>
                  <td className="py-2.5 px-4 font-mono text-[11px]" style={{ color: "var(--wazuh-blue)" }}>
                    {log.category}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-[11px] whitespace-nowrap">
                    <span>{log.source_host}</span>
                    {log.source_ip && (
                      <span className="ml-1.5" style={{ color: "var(--text-muted)" }}>
                        ({log.source_ip})
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-[11px] truncate max-w-[420px]">
                    {log.raw_message}
                  </td>
                </tr>
              ))}
              {logs.length === 0 && (
                <tr>
                  <td
                    colSpan={5}
                    className="py-10 text-center text-[12px] font-mono"
                    style={{ color: "var(--text-muted)" }}
                  >
                    No logs ingested yet. Click one of the sample buttons above or stream logs from rsyslog / curl to POST /api/v1/logs/ingest.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
