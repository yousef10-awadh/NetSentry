import React, { useEffect, useState } from "react";
import {
  CheckCircle,
  Code,
  Copy,
  FloppyDisk,
  HardDrives,
  X,
} from "@phosphor-icons/react";
import type { Asset } from "../types/api";
import { lookupMacVendor } from "../utils/oui";

export function formatTime(ts?: string | null): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toISOString().replace("T", " ").slice(0, 19);
}

export const SeverityBadge: React.FC<{ severity?: string }> = ({ severity }) => {
  const s = (severity || "info").toLowerCase();
  const styles: Record<string, string> = {
    critical: "bg-[#F43F5E]/18 text-[#FB7185] border-[#F43F5E]/50",
    high: "bg-[#F97316]/18 text-[#FB923C] border-[#F97316]/50",
    medium: "bg-[#F59E0B]/18 text-[#FBBF24] border-[#F59E0B]/50",
    low: "bg-[#22B3FF]/15 text-[#38BDF8] border-[#22B3FF]/40",
    info: "bg-[#818CF8]/15 text-[#A5B4FC] border-[#818CF8]/40",
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 text-[10px] font-mono font-medium uppercase tracking-wider border rounded-full ${
        styles[s] || styles.info
      }`}
    >
      {s}
    </span>
  );
};

export const StatusBadge: React.FC<{ status?: string }> = ({ status }) => {
  const s = (status || "unknown").toLowerCase();
  const styles: Record<string, string> = {
    open: "bg-[#F43F5E]/18 text-[#FB7185] border-[#F43F5E]/50",
    active: "bg-[#2DD4BF]/18 text-[#2DD4BF] border-[#2DD4BF]/50",
    completed: "bg-[#2DD4BF]/18 text-[#2DD4BF] border-[#2DD4BF]/50",
    resolved: "bg-[#2DD4BF]/18 text-[#2DD4BF] border-[#2DD4BF]/50",
    success: "bg-[#2DD4BF]/18 text-[#2DD4BF] border-[#2DD4BF]/50",
    acknowledged: "bg-[#F59E0B]/18 text-[#FBBF24] border-[#F59E0B]/50",
    running: "bg-[#22B3FF]/18 text-[#38BDF8] border-[#22B3FF]/50",
    queued: "bg-[#818CF8]/15 text-[#A5B4FC] border-[#818CF8]/40",
    pending: "bg-[#818CF8]/15 text-[#A5B4FC] border-[#818CF8]/40",
    failed: "bg-[#F43F5E]/18 text-[#FB7185] border-[#F43F5E]/50",
    failure: "bg-[#F43F5E]/18 text-[#FB7185] border-[#F43F5E]/50",
    denied: "bg-[#F43F5E]/18 text-[#FB7185] border-[#F43F5E]/50",
    cancelled: "bg-[#687691]/20 text-[#98A6BE] border-[#687691]/40",
    closed: "bg-[#687691]/18 text-[#98A6BE] border-[#687691]/35",
    inactive: "bg-[#687691]/20 text-[#98A6BE] border-[#687691]/40",
    offline: "bg-[#687691]/20 text-[#98A6BE] border-[#687691]/40",
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 text-[10px] font-mono font-medium uppercase tracking-wider border rounded-full ${
        styles[s] || "bg-[#687691]/20 text-[#98A6BE] border-[#687691]/40"
      }`}
    >
      {s}
    </span>
  );
};

interface JsonDrawerProps {
  title: string;
  subtitle?: string;
  data: unknown;
  onClose: () => void;
}

export const JsonDocumentDrawer: React.FC<JsonDrawerProps> = ({
  title,
  subtitle,
  data,
  onClose,
}) => {
  const [copied, setCopied] = useState(false);
  const formatted = JSON.stringify(data, null, 2);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(formatted);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/55 backdrop-blur-[2px]">
      <div
        className="w-full max-w-[540px] h-full border-l flex flex-col"
        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      >
        <div
          className="h-14 px-4 border-b flex items-center justify-between"
          style={{ backgroundColor: "var(--bg-topbar)", borderColor: "var(--border-subtle)" }}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <Code size={20} weight="duotone" style={{ color: "var(--wazuh-blue)" }} className="shrink-0" />
            <div className="min-w-0">
              <div className="text-[13px] font-semibold truncate">{title}</div>
              {subtitle && (
                <div className="text-[11px] font-mono truncate" style={{ color: "var(--text-muted)" }}>
                  {subtitle}
                </div>
              )}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleCopy}
              className="h-8 px-3 text-[11px] font-mono btn-gradient-secondary flex items-center gap-1.5 cursor-pointer"
            >
              {copied ? (
                <>
                  <CheckCircle size={15} weight="duotone" className="text-[#2DD4BF]" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy size={15} weight="duotone" />
                  <span>Copy JSON</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="w-8 h-8 rounded-full flex items-center justify-center btn-gradient-secondary cursor-pointer"
              aria-label="Close inspector"
            >
              <X size={15} />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-auto p-4" style={{ backgroundColor: "var(--bg-page)" }}>
          <pre
            className="text-[12px] font-mono leading-relaxed whitespace-pre-wrap break-all"
            style={{ color: "var(--text-primary)" }}
          >
            {formatted}
          </pre>
        </div>
      </div>
    </div>
  );
};

interface AssetInspectorProps {
  asset: Asset;
  vendorMap?: Record<string, string>;
  canManage: boolean;
  onClose: () => void;
  onSave: (
    assetId: string,
    payload: { hostname?: string | null; status?: string }
  ) => Promise<void>;
}

export const AssetInspectorDrawer: React.FC<AssetInspectorProps> = ({
  asset,
  vendorMap,
  canManage,
  onClose,
  onSave,
}) => {
  const [hostname, setHostname] = useState(asset.hostname || "");
  const [status, setStatus] = useState(asset.status);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setHostname(asset.hostname || "");
    setStatus(asset.status);
  }, [asset]);

  const sortedPorts = [...(asset.ports || [])].sort((a, b) => {
    if (a.state === "open" && b.state !== "open") return -1;
    if (a.state !== "open" && b.state === "open") return 1;
    return a.port - b.port;
  });

  const openCount = sortedPorts.filter((p) => p.state.toLowerCase() === "open").length;

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await onSave(asset.id, {
        hostname: hostname.trim() || null,
        status,
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/55 backdrop-blur-[2px]">
      <div
        className="w-full max-w-[580px] h-full border-l flex flex-col"
        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
      >
        <div
          className="h-14 px-4 border-b flex items-center justify-between"
          style={{ backgroundColor: "var(--bg-topbar)", borderColor: "var(--border-subtle)" }}
        >
          <div className="flex items-center gap-2.5">
            <HardDrives size={20} weight="duotone" style={{ color: "var(--wazuh-blue)" }} />
            <div>
              <div className="text-[13px] font-mono font-semibold tabular">
                {asset.ip_address}
              </div>
              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                {asset.hostname || "Unresolved host"} · {openCount} open port
                {openCount === 1 ? "" : "s"}
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="w-8 h-8 rounded-full flex items-center justify-center btn-gradient-secondary cursor-pointer"
            aria-label="Close asset inspector"
          >
            <X size={15} />
          </button>
        </div>

        <div className="flex-1 overflow-auto p-4 space-y-5">
          <div
            className="grid grid-cols-2 gap-px border rounded-[12px] overflow-hidden"
            style={{ backgroundColor: "var(--border-subtle)", borderColor: "var(--border-subtle)" }}
          >
            <div className="p-3" style={{ backgroundColor: "var(--bg-inset)" }}>
              <div className="text-[10px] font-mono uppercase" style={{ color: "var(--text-muted)" }}>
                Status
              </div>
              <div className="mt-1">
                <StatusBadge status={asset.status} />
              </div>
            </div>
            <div className="p-3" style={{ backgroundColor: "var(--bg-inset)" }}>
              <div className="text-[10px] font-mono uppercase" style={{ color: "var(--text-muted)" }}>
                MAC Address
              </div>
              <div className="mt-1 text-[12px] font-mono tabular">
                {asset.mac_address ? `${asset.mac_address}${(vendorMap?.[asset.mac_address] || lookupMacVendor(asset.mac_address)) ? ` (${vendorMap?.[asset.mac_address] || lookupMacVendor(asset.mac_address)})` : ""}` : "—"}
              </div>
            </div>
            <div className="p-3" style={{ backgroundColor: "var(--bg-inset)" }}>
              <div className="text-[10px] font-mono uppercase" style={{ color: "var(--text-muted)" }}>
                First Seen
              </div>
              <div className="mt-1 text-[12px] font-mono tabular" style={{ color: "var(--text-secondary)" }}>
                {formatTime(asset.first_seen)}
              </div>
            </div>
            <div className="p-3" style={{ backgroundColor: "var(--bg-inset)" }}>
              <div className="text-[10px] font-mono uppercase" style={{ color: "var(--text-muted)" }}>
                Last Seen
              </div>
              <div className="mt-1 text-[12px] font-mono tabular" style={{ color: "var(--text-secondary)" }}>
                {formatTime(asset.last_seen)}
              </div>
            </div>
          </div>

          <div>
            <h3
              className="text-[11px] font-mono uppercase tracking-wider mb-2"
              style={{ color: "var(--text-secondary)" }}
            >
              Observed Ports &amp; Service Versions ({sortedPorts.length})
            </h3>
            <div
              className="border rounded-[12px] overflow-hidden"
              style={{ borderColor: "var(--border-subtle)", backgroundColor: "var(--bg-inset)" }}
            >
              {sortedPorts.length === 0 ? (
                <div className="p-4 text-[12px] font-mono" style={{ color: "var(--text-muted)" }}>
                  No port observations recorded for this host yet.
                </div>
              ) : (
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr
                      className="border-b text-[10px] font-mono uppercase"
                      style={{
                        borderColor: "var(--border-subtle)",
                        backgroundColor: "var(--bg-panel)",
                        color: "var(--text-muted)",
                      }}
                    >
                      <th className="py-2.5 px-3">Port</th>
                      <th className="py-2.5 px-3">State</th>
                      <th className="py-2.5 px-3">Service / Version</th>
                      <th className="py-2.5 px-3">Last Seen</th>
                    </tr>
                  </thead>
                  <tbody className="text-[12px]">
                    {sortedPorts.map((p) => (
                      <tr
                        key={p.id}
                        className="border-b last:border-b-0"
                        style={{ borderColor: "var(--border-subtle)" }}
                      >
                        <td className="py-2 px-3 font-mono font-medium tabular">
                          {p.port}/{p.protocol}
                        </td>
                        <td className="py-2 px-3">
                          <StatusBadge status={p.state} />
                        </td>
                        <td className="py-2 px-3 font-mono" style={{ color: "var(--text-primary)" }}>
                          {p.service_name || "unknown"}
                        </td>
                        <td
                          className="py-2 px-3 font-mono text-[11px] tabular"
                          style={{ color: "var(--text-muted)" }}
                        >
                          {formatTime(p.last_observed_at)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>

          <form
            onSubmit={handleSave}
            className="border rounded-[12px] p-4 space-y-3"
            style={{ borderColor: "var(--border-subtle)", backgroundColor: "var(--bg-inset)" }}
          >
            <div
              className="text-[11px] font-mono uppercase tracking-wider"
              style={{ color: "var(--text-secondary)" }}
            >
              Update Host Record
            </div>
            <div>
              <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                Hostname
              </label>
              <input
                type="text"
                disabled={!canManage}
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="e.g. prod-db-01.internal"
                className="w-full h-9 px-3 text-[12px] font-mono eui-input disabled:opacity-50"
              />
            </div>
            <div>
              <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                Asset Status
              </label>
              <select
                disabled={!canManage}
                value={status}
                onChange={(e) => setStatus(e.target.value as Asset["status"])}
                className="w-full h-9 px-3 text-[12px] font-mono eui-input disabled:opacity-50"
              >
                <option value="active">active</option>
                <option value="inactive">inactive</option>
                <option value="unknown">unknown</option>
              </select>
            </div>
            {canManage && (
              <div className="pt-1 flex justify-end">
                <button
                  type="submit"
                  disabled={saving}
                  className="h-9 px-4 text-[12px] font-medium btn-gradient-primary flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                >
                  <FloppyDisk size={15} weight="duotone" />
                  <span>{saving ? "Saving..." : "Save Changes"}</span>
                </button>
              </div>
            )}
          </form>
        </div>
      </div>
    </div>
  );
};
