import React, { useMemo, useState } from "react";
import type * as echarts from "echarts";
import { Graph, HardDrives, Info, ShieldWarning } from "@phosphor-icons/react";
import type { Asset, Network, NetworkAssessment } from "../types/api";
import { EChartBox } from "./EChartBox";
import { lookupMacVendor } from "../utils/oui";
import { formatTime, StatusBadge } from "./Inspectors";

interface TopologyPanelProps {
  network: Network | undefined;
  assets: Asset[];
  vendorMap?: Record<string, string>;
  assessment: NetworkAssessment | null;
  theme: "dark" | "light";
  onInspectAsset: (asset: Asset) => void;
}

function makeAtomSymbol(primary: string, secondary: string): string {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
    <circle cx="32" cy="32" r="14" fill="${primary}" fill-opacity="0.22"/>
    <ellipse cx="32" cy="32" rx="11.5" ry="26" stroke="${primary}" stroke-width="2.6"/>
    <ellipse cx="32" cy="32" rx="11.5" ry="26" transform="rotate(60 32 32)" stroke="${secondary}" stroke-width="2.6"/>
    <ellipse cx="32" cy="32" rx="11.5" ry="26" transform="rotate(120 32 32)" stroke="${primary}" stroke-width="2.6"/>
    <circle cx="32" cy="6" r="2.8" fill="${secondary}"/>
    <circle cx="54.5" cy="45" r="2.6" fill="${primary}"/>
    <circle cx="9.5" cy="45" r="2.6" fill="${secondary}"/>
    <circle cx="32" cy="32" r="6" fill="${primary}"/>
    <circle cx="32" cy="32" r="2.8" fill="#FFFFFF"/>
  </svg>`;
  return `image://data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
}

const ATOM_SYMBOLS = {
  subnet: makeAtomSymbol("#0EA5E9", "#6366F1"),
  critical: makeAtomSymbol("#F43F5E", "#FB7185"),
  medium: makeAtomSymbol("#F59E0B", "#FBBF24"),
  active: makeAtomSymbol("#14B8A6", "#38BDF8"),
  idle: makeAtomSymbol("#64748B", "#94A3B8"),
};

export const TopologyPanel: React.FC<TopologyPanelProps> = ({
  network,
  assets,
  vendorMap,
  assessment,
  theme,
  onInspectAsset,
}) => {
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);

  const isDark = theme === "dark";
  const textColor = isDark ? "#EDF2F8" : "#0F172A";
  const mutedColor = isDark ? "#7F8EA8" : "#64748B";
  const tooltipBg = isDark ? "rgba(11, 17, 30, 0.95)" : "rgba(255, 255, 255, 0.97)";
  const tooltipBorder = isDark ? "#364564" : "#CBD5E1";

  const findingsByAsset = useMemo(() => {
    const map = new Map<string, number>();
    for (const f of assessment?.findings || []) {
      map.set(f.asset_id, (map.get(f.asset_id) || 0) + 1);
    }
    return map;
  }, [assessment]);

  const highRiskAssets = useMemo(() => {
    const set = new Set<string>();
    for (const f of assessment?.findings || []) {
      if (f.severity === "critical" || f.severity === "high") {
        set.add(f.asset_id);
      }
    }
    return set;
  }, [assessment]);

  const selectedAsset = useMemo(
    () => assets.find((a) => a.id === selectedAssetId) || assets[0] || null,
    [assets, selectedAssetId]
  );

  const graphOption = useMemo<echarts.EChartsOption>(() => {
    const subnetId = "subnet-root";
    const subnetLabel = network ? `${network.name}\n${network.cidr}` : "Authorized Subnet";

    const nodes: Record<string, unknown>[] = [
      {
        id: subnetId,
        name: subnetLabel,
        symbol: ATOM_SYMBOLS.subnet,
        symbolSize: 68,
        category: 0,
        value: `${assets.length} discovered host(s)`,
        label: {
          show: true,
          position: "bottom",
          distance: 6,
          color: textColor,
          fontSize: 11,
          fontWeight: 700,
          fontFamily: "monospace",
        },
      },
    ];

    const links: Record<string, unknown>[] = [];

    for (const asset of assets) {
      const openPorts = (asset.ports || []).filter((p) => p.state.toLowerCase() === "open");
      const hasHigh = highRiskAssets.has(asset.id);
      const findingCount = findingsByAsset.get(asset.id) || 0;

      const nodeSymbol = hasHigh
        ? ATOM_SYMBOLS.critical
        : openPorts.length >= 3 || findingCount > 0
          ? ATOM_SYMBOLS.medium
          : openPorts.length > 0
            ? ATOM_SYMBOLS.active
            : ATOM_SYMBOLS.idle;

      nodes.push({
        id: asset.id,
        name: asset.hostname ? `${asset.ip_address}\n(${asset.hostname})` : asset.ip_address,
        symbol: nodeSymbol,
        symbolSize: Math.min(54, 40 + openPorts.length * 2),
        category: hasHigh ? 1 : openPorts.length > 0 ? 2 : 3,
        value: `${openPorts.length} open port(s) · ${findingCount} finding(s)`,
        label: {
          show: true,
          position: "bottom",
          distance: 6,
          color: textColor,
          fontSize: 10.5,
          fontWeight: 600,
          fontFamily: "monospace",
        },
      });

      links.push({
        source: subnetId,
        target: asset.id,
        value: "Inferred: shared subnet membership (not a confirmed physical cable)",
        lineStyle: {
          color: isDark ? "#475569" : "#94A3B8",
          width: 1.8,
          type: "dashed",
          curveness: 0.08,
        },
      });
    }

    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "item",
        backgroundColor: tooltipBg,
        borderColor: tooltipBorder,
        textStyle: { color: textColor, fontSize: 12 },
      },
      series: [
        {
          type: "graph",
          layout: "force",
          roam: true,
          draggable: true,
          data: nodes,
          links,
          force: {
            repulsion: 420,
            edgeLength: [110, 165],
            gravity: 0.08,
          },
          emphasis: {
            focus: "adjacency",
            lineStyle: { width: 3, color: "#22B3FF" },
          },
        },
      ],
    };
  }, [network, assets, highRiskAssets, findingsByAsset, isDark, textColor, tooltipBg, tooltipBorder]);

  return (
    <div className="space-y-4">
      {/* Truthfulness Legend Banner */}
      <section className="eui-panel px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <Info size={18} weight="duotone" style={{ color: "var(--wazuh-blue)" }} className="shrink-0 mt-0.5" />
          <div className="text-[12px]">
            <span className="font-semibold">Topology Evidence Model:</span>{" "}
            <span style={{ color: "var(--text-secondary)" }}>
              Quantum Atom nodes represent observed hosts from authorized scans.{" "}
              <strong style={{ color: "var(--text-primary)" }}>Dashed edges</strong> denote{" "}
              <em>inferred subnet membership</em> — not confirmed physical switch or cable links.
            </span>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#0EA5E9]" /> Subnet Scope
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#F43F5E]" /> Crit/High Risk
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#F59E0B]" /> Medium Exposure
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#2DD4BF]" /> Active Host
          </span>
          <span className="flex items-center gap-1.5" style={{ color: mutedColor }}>
            <span className="w-4 border-t-2 border-dashed border-[#64748B]" /> Inferred Link
          </span>
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <section className="xl:col-span-8 eui-panel p-4 flex flex-col">
          <div className="flex items-center justify-between mb-2">
            <div className="flex items-center gap-2">
              <Graph size={18} weight="duotone" style={{ color: "var(--wazuh-blue)" }} />
              <h2 className="text-[13px] font-semibold">
                Network Topology Graph {network ? `— ${network.name} (${network.cidr})` : ""}
              </h2>
            </div>
            <span className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
              Drag atoms · Scroll to zoom
            </span>
          </div>

          {assets.length === 0 ? (
            <div
              className="h-[440px] flex items-center justify-center text-[12px] font-mono"
              style={{ color: "var(--text-muted)" }}
            >
              Run a discovery scan on this network to generate the topology graph.
            </div>
          ) : (
            <EChartBox option={graphOption} height={440} />
          )}
        </section>

        <aside className="xl:col-span-4 space-y-4">
          <section className="eui-panel p-4 space-y-3">
            <div className="flex items-center justify-between border-b pb-2.5" style={{ borderColor: "var(--border-subtle)" }}>
              <h3 className="text-[13px] font-semibold">Discovered Nodes ({assets.length})</h3>
              <span className="text-[10px] font-mono uppercase" style={{ color: "var(--text-muted)" }}>
                Select host
              </span>
            </div>
            <div className="space-y-1.5 max-h-[210px] overflow-auto pr-1">
              {assets.map((a) => {
                const openCount = (a.ports || []).filter((p) => p.state.toLowerCase() === "open").length;
                const active = selectedAsset?.id === a.id;
                return (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => setSelectedAssetId(a.id)}
                    className="w-full px-3 py-2 rounded-[10px] border text-left flex items-center justify-between transition-colors cursor-pointer"
                    style={{
                      backgroundColor: active ? "var(--bg-hover)" : "var(--bg-inset)",
                      borderColor: active ? "var(--wazuh-blue)" : "var(--border-subtle)",
                    }}
                  >
                    <div className="min-w-0">
                      <div className="font-mono text-[12px] font-semibold tabular truncate">
                        {a.ip_address}
                      </div>
                      <div className="text-[10px] font-mono truncate" style={{ color: "var(--text-muted)" }}>
                        {a.hostname || "Unknown hostname"}
                      </div>
                    </div>
                    <span className="px-2 py-0.5 text-[10px] font-mono rounded-full border border-[#2DD4BF]/40 text-[#2DD4BF] bg-[#2DD4BF]/10 shrink-0">
                      {openCount} open
                    </span>
                  </button>
                );
              })}
            </div>
          </section>

          {selectedAsset && (
            <section className="eui-panel p-4 space-y-3">
              <div className="flex items-center justify-between border-b pb-2.5" style={{ borderColor: "var(--border-subtle)" }}>
                <div className="flex items-center gap-2">
                  <HardDrives size={17} weight="duotone" style={{ color: "var(--wazuh-blue)" }} />
                  <span className="font-mono text-[13px] font-semibold tabular">
                    {selectedAsset.ip_address}
                  </span>
                </div>
                <StatusBadge status={selectedAsset.status} />
              </div>

              <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
                <div className="p-2.5 rounded-[8px] border" style={{ backgroundColor: "var(--bg-inset)", borderColor: "var(--border-subtle)" }}>
                  <div className="text-[10px] uppercase" style={{ color: "var(--text-muted)" }}>MAC</div>
                  <div className="mt-0.5 truncate">
                    {selectedAsset.mac_address
                      ? `${selectedAsset.mac_address}${
                          vendorMap?.[selectedAsset.mac_address] || lookupMacVendor(selectedAsset.mac_address)
                            ? ` · ${vendorMap?.[selectedAsset.mac_address] || lookupMacVendor(selectedAsset.mac_address)}`
                            : ""
                        }`
                      : "Unknown"}
                  </div>
                </div>
                <div className="p-2.5 rounded-[8px] border" style={{ backgroundColor: "var(--bg-inset)", borderColor: "var(--border-subtle)" }}>
                  <div className="text-[10px] uppercase" style={{ color: "var(--text-muted)" }}>Last Seen</div>
                  <div className="mt-0.5 truncate">{formatTime(selectedAsset.last_seen)}</div>
                </div>
              </div>

              <div className="text-[11px] flex items-center gap-1.5" style={{ color: "var(--text-secondary)" }}>
                <ShieldWarning size={15} weight="duotone" className="text-[#F59E0B] shrink-0" />
                <span>
                  {findingsByAsset.get(selectedAsset.id) || 0} weakness finding(s) linked to this host.
                </span>
              </div>

              <button
                type="button"
                onClick={() => onInspectAsset(selectedAsset)}
                className="w-full h-9 text-[12px] font-medium btn-gradient-primary cursor-pointer"
              >
                Open Full Port &amp; Service Inspector
              </button>
            </section>
          )}
        </aside>
      </div>
    </div>
  );
};
