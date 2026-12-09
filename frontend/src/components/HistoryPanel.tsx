import React, { useMemo, useState } from "react";
import {
  ClockCounterClockwise,
  Code,
  MagnifyingGlass,
  Trash,
  X,
} from "@phosphor-icons/react";
import { api } from "../api/client";
import type { ScanHistoryItem } from "../types/api";
import { formatTime, StatusBadge } from "./Inspectors";

interface HistoryPanelProps {
  history: ScanHistoryItem[];
  canDelete: boolean;
  onRefresh: () => Promise<void>;
  onInspectJson: (title: string, subtitle: string, data: unknown) => void;
  onNotify: (kind: "ok" | "err", text: string) => void;
}

export const HistoryPanel: React.FC<HistoryPanelProps> = ({
  history,
  canDelete,
  onRefresh,
  onInspectJson,
  onNotify,
}) => {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [engineFilter, setEngineFilter] = useState("all");
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [clearingAll, setClearingAll] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return history.filter((item) => {
      if (statusFilter !== "all" && item.status.toLowerCase() !== statusFilter) {
        return false;
      }
      if (engineFilter !== "all" && item.scan_type.toLowerCase() !== engineFilter) {
        return false;
      }
      if (!q) return true;
      const hay = [
        item.network_name || "",
        item.network_cidr || "",
        item.scan_type,
        item.status,
        (item.ports || []).join(","),
        item.error_message || "",
        item.id,
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [history, query, statusFilter, engineFilter]);

  const handleDeleteOne = async (scan: ScanHistoryItem) => {
    if (!window.confirm(`Delete scan (${scan.scan_type} on ${scan.network_name || scan.network_id})?`)) {
      return;
    }
    setDeletingId(scan.id);
    try {
      await api.deleteScan(scan.id);
      onNotify("ok", "Scan record deleted from history.");
      await onRefresh();
    } catch (err) {
      onNotify("err", err instanceof Error ? err.message : "Failed to delete scan.");
    } finally {
      setDeletingId(null);
    }
  };

  const handleClearFinished = async () => {
    if (
      !window.confirm(
        "Delete all completed, failed, and cancelled scans from history? (Running scans will be kept.)"
      )
    ) {
      return;
    }
    setClearingAll(true);
    try {
      const res = await api.clearScanHistory(statusFilter !== "all" ? statusFilter : undefined);
      onNotify("ok", `Deleted ${res.deleted} scan record(s) from history.`);
      await onRefresh();
    } catch (err) {
      onNotify("err", err instanceof Error ? err.message : "Failed to clear scan history.");
    } finally {
      setClearingAll(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Header + Search + Filters */}
      <section className="eui-panel p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ClockCounterClockwise size={20} weight="duotone" style={{ color: "var(--wazuh-blue)" }} />
            <div>
              <h2 className="text-[14px] font-semibold">Scan Execution History</h2>
              <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                Search, inspect, and clean up past discovery scans across all registered networks.
              </p>
            </div>
          </div>

          {canDelete && history.length > 0 && (
            <button
              type="button"
              disabled={clearingAll}
              onClick={() => void handleClearFinished()}
              className="h-9 px-4 text-[12px] font-medium btn-gradient-danger flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <Trash size={15} weight="duotone" />
              <span>{clearingAll ? "Clearing..." : "Clear Finished History"}</span>
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Search Input */}
          <div className="flex-1 min-w-[240px] relative flex items-center">
            <MagnifyingGlass
              size={16}
              weight="duotone"
              className="absolute left-3 pointer-events-none"
              style={{ color: "var(--wazuh-blue)" }}
            />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search by network, CIDR, engine, port, status, or error..."
              className="w-full h-9 pl-9 pr-8 text-[12px] font-mono eui-input"
            />
            {query && (
              <button
                type="button"
                onClick={() => setQuery("")}
                className="absolute right-2.5 cursor-pointer"
                style={{ color: "var(--text-muted)" }}
                aria-label="Clear search"
              >
                <X size={14} />
              </button>
            )}
          </div>

          {/* Engine Filter */}
          <select
            aria-label="Filter by Engine"
            value={engineFilter}
            onChange={(e) => setEngineFilter(e.target.value)}
            className="h-9 px-3 text-[12px] font-mono eui-input rounded-full"
          >
            <option value="all">Engine: ALL</option>
            <option value="nmap">nmap</option>
            <option value="tcp_connect">tcp_connect</option>
            <option value="scapy">scapy</option>
          </select>

          {/* Status Filter Pills */}
          <div className="flex flex-wrap items-center gap-1.5">
            {["all", "completed", "failed", "cancelled", "running"].map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`h-8 px-3 text-[10px] font-mono uppercase cursor-pointer ${
                  statusFilter === st ? "btn-gradient-primary" : "btn-gradient-secondary"
                }`}
              >
                {st}
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* History Table */}
      <section className="eui-panel overflow-hidden">
        <div
          className="px-4 py-3 border-b flex items-center justify-between"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <span className="text-[13px] font-semibold">
            Matching Scans ({filtered.length} / {history.length})
          </span>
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
                <th className="py-2.5 px-4">Target Network</th>
                <th className="py-2.5 px-4">Engine &amp; Ports</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-4">Findings</th>
                <th className="py-2.5 px-4">Executed (UTC)</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="text-[12px]">
              {filtered.map((s) => (
                <tr
                  key={s.id}
                  className="border-b last:border-b-0 hover:bg-[var(--bg-hover)] transition-colors"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <td className="py-2.5 px-4">
                    <div className="font-semibold">{s.network_name || "Unknown Network"}</div>
                    <div className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
                      {s.network_cidr || s.network_id.slice(0, 8)}
                    </div>
                  </td>
                  <td className="py-2.5 px-4">
                    <div className="font-mono font-semibold" style={{ color: "var(--wazuh-blue)" }}>
                      {s.scan_type}
                    </div>
                    <div
                      className="text-[11px] font-mono truncate max-w-[260px]"
                      style={{ color: "var(--text-muted)" }}
                    >
                      Ports: {s.ports?.join(", ") || "profile"}
                    </div>
                  </td>
                  <td className="py-2.5 px-4">
                    <StatusBadge status={s.status} />
                    {s.error_message && (
                      <div className="text-[11px] font-mono text-[#FB7185] mt-1 max-w-[240px] truncate">
                        {s.error_message}
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 px-4 font-mono tabular whitespace-nowrap">
                    <span>{s.discovered_hosts} hosts</span>
                    <span className="mx-1.5" style={{ color: "var(--text-muted)" }}>
                      ·
                    </span>
                    <span className="text-[#2DD4BF]">{s.open_ports_count} open</span>
                  </td>
                  <td
                    className="py-2.5 px-4 font-mono text-[11px] tabular whitespace-nowrap"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    <div>{formatTime(s.created_at)}</div>
                    {s.finished_at && (
                      <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                        Done: {formatTime(s.finished_at)}
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-1.5">
                    <button
                      type="button"
                      onClick={() =>
                        onInspectJson(
                          `Scan · ${s.scan_type}`,
                          `${s.network_name || s.network_id} · ${s.status.toUpperCase()}`,
                          s
                        )
                      }
                      className="h-7 px-2.5 text-[11px] font-mono btn-gradient-secondary inline-flex items-center gap-1 cursor-pointer"
                    >
                      <Code size={13} weight="duotone" />
                      <span>JSON</span>
                    </button>
                    {canDelete && s.status !== "running" && (
                      <button
                        type="button"
                        disabled={deletingId === s.id}
                        onClick={() => void handleDeleteOne(s)}
                        className="h-7 px-2.5 text-[11px] font-mono btn-gradient-danger inline-flex items-center gap-1 cursor-pointer disabled:opacity-50"
                      >
                        <Trash size={13} weight="duotone" />
                        <span>{deletingId === s.id ? "..." : "Delete"}</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td
                    colSpan={6}
                    className="py-10 text-center text-[12px] font-mono"
                    style={{ color: "var(--text-muted)" }}
                  >
                    No scans match your search or filter criteria.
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
