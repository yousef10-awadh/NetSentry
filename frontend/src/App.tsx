import React, { useCallback, useEffect, useMemo, useState } from "react";
import type * as echarts from "echarts";
import {
  ArrowsClockwise,
  BellRinging,
  CalendarBlank,
  Check,
  CheckCircle,
  ClockCounterClockwise,
  Code,
  Crosshair,
  FileArrowDown,
  FileText,
  Graph,
  GlobeHemisphereWest,
  HardDrives,
  Info,
  MagnifyingGlass,
  MoonStars,
  Play,
  Plus,
  Pulse,
  ShieldWarning,
  SquaresFour,
  Stack,
  StopCircle,
  SunDim,
  TerminalWindow,
  Trash,
  UsersThree,
  Warning,
  WarningCircle,
  X,
} from "@phosphor-icons/react";
import { api, refreshAccessToken } from "./api/client";
import { AIChatWidget } from "./components/AIChatWidget";
import { AssessmentPanel } from "./components/AssessmentPanel";
import { ReportsPanel } from "./components/ReportsPanel";
import { TopologyPanel } from "./components/TopologyPanel";
import { EChartBox } from "./components/EChartBox";
import { HistoryPanel } from "./components/HistoryPanel";
import { HoverSidebar, type SidebarNavItem } from "./components/HoverSidebar";
import {
  AssetInspectorDrawer,
  formatTime,
  JsonDocumentDrawer,
  SeverityBadge,
  StatusBadge,
} from "./components/Inspectors";
import { LogCollectorPanel } from "./components/LogCollectorPanel";
import { LoginView } from "./components/LoginView";
import { inferDeviceProfile, lookupMacVendor } from "./utils/oui";
import { NetSentryLogo } from "./components/NetSentryLogo";
import type {
  AlertItem,
  AlertRule,
  Asset,
  AuditLog,
  AuthUser,
  HealthReady,
  IngestedLog,
  Network,
  NetworkAssessment,
  RoleItem,
  ScanHistoryItem,
  ScanJob,
  ScannerEngine,
  SecurityEvent,
  AutoScanConfig,
  UserItem,
  UserPresenceItem,
} from "./types/api";

type ModuleTab =
  | "overview"
  | "events"
  | "alerts"
  | "assets"
  | "scans"
  | "history"
  | "assessment"
  | "topology"
  | "reports"
  | "logs"
  | "users"
  | "audit";

type TimeWindow = "24h" | "7d" | "all";

const PORT_PRESETS: Record<string, string> = {
  "SOC Core": "22, 80, 443, 445, 3389, 5332, 6379, 8000, 8080",
  "Web & Proxy": "80, 443, 3000, 5000, 8000, 8080, 8443",
  "Data & Infra": "22, 53, 3306, 5432, 5332, 6379, 9200, 27017",
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#F43F5E",
  high: "#F97316",
  medium: "#F59E0B",
  low: "#22B3FF",
  info: "#818CF8",
};

const MODULE_TITLES: Record<ModuleTab, string> = {
  overview: "Overview",
  events: "Security Events",
  alerts: "Alerts",
  assets: "Assets",
  scans: "Discovery Scans",
  history: "History",
  assessment: "Assessment & CVEs",
  topology: "Network Topology",
  reports: "Reports",
  logs: "SIEM Log Collector",
  users: "Administration",
  audit: "Audit Trail",
};

export const App: React.FC = () => {
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [bootstrapping, setBootstrapping] = useState(true);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [activeTab, setActiveTab] = useState<ModuleTab>("overview");
  const [kqlQuery, setKqlQuery] = useState("");
  const [timeWindow, setTimeWindow] = useState<TimeWindow>("all");
  const [toast, setToast] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  // Core Data
  const [ready, setReady] = useState<HealthReady | null>(null);
  const [engines, setEngines] = useState<ScannerEngine[]>([]);
  const [networks, setNetworks] = useState<Network[]>([]);
  const [selectedNetworkId, setSelectedNetworkId] = useState<string>("");
  const [assets, setAssets] = useState<Asset[]>([]);
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [scanHistory, setScanHistory] = useState<ScanHistoryItem[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [alertRules, setAlertRules] = useState<AlertRule[]>([]);
  const [usersList, setUsersList] = useState<UserItem[]>([]);
  const [rolesList, setRolesList] = useState<RoleItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [siemLogs, setSiemLogs] = useState<IngestedLog[]>([]);
  const [vendorMap, setVendorMap] = useState<Record<string, string>>({});
  const [userPresence, setUserPresence] = useState<Record<string, UserPresenceItem>>({});
  const [autoScan, setAutoScan] = useState<AutoScanConfig | null>(null);
  const [autoEnabled, setAutoEnabled] = useState(false);
  const [autoInterval, setAutoInterval] = useState(15);
  const [autoEngine, setAutoEngine] = useState("nmap");
  const [autoPortsText, setAutoPortsText] = useState(PORT_PRESETS["SOC Core"]);
  const [savingAutoScan, setSavingAutoScan] = useState(false);
  const [assessment, setAssessment] = useState<NetworkAssessment | null>(null);
  const [loadingAssessment, setLoadingAssessment] = useState(false);

  // Security Onion Right-Hand Context Panel Selection
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);

  // Filters
  const [eventSeverityFilter, setEventSeverityFilter] = useState("all");
  const [alertStatusFilter, setAlertStatusFilter] = useState("all");

  // Drawers
  const [inspectedAsset, setInspectedAsset] = useState<Asset | null>(null);
  const [jsonInspect, setJsonInspect] = useState<{
    title: string;
    subtitle?: string;
    data: unknown;
  } | null>(null);

  // Forms
  const [scanEngine, setScanEngine] = useState("tcp_connect");
  const [scanPortProfile, setScanPortProfile] = useState<"custom" | "top_20" | "top_100" | "top_1000" | "all">("top_20");
  const [scanPortsText, setScanPortsText] = useState("21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 6379, 8080");
  const [launchingScan, setLaunchingScan] = useState(false);

  const [showNewNetwork, setShowNewNetwork] = useState(false);
  const [netName, setNetName] = useState("");
  const [netCidr, setNetCidr] = useState("");
  const [netDesc, setNetDesc] = useState("");

  const [showNewAsset, setShowNewAsset] = useState(false);
  const [assetIp, setAssetIp] = useState("");
  const [assetHostname, setAssetHostname] = useState("");
  const [assetMac, setAssetMac] = useState("");

  const [showNewRule, setShowNewRule] = useState(false);
  const [ruleName, setRuleName] = useState("");
  const [ruleSeverity, setRuleSeverity] = useState("high");
  const [ruleEventType, setRuleEventType] = useState("");
  const [ruleChannel, setRuleChannel] = useState("log");
  const [ruleWebhook, setRuleWebhook] = useState("");

  const [showNewUser, setShowNewUser] = useState(false);
  const [newUserEmail, setNewUserEmail] = useState("");
  const [newUserFullName, setNewUserFullName] = useState("");
  const [newUserPassword, setNewUserPassword] = useState("");
  const [newUserRole, setNewUserRole] = useState("analyst");

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const notify = useCallback((kind: "ok" | "err", text: string) => {
    setToast({ kind, text });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(t);
  }, [toast]);

  const hasPerm = useCallback(
    (perm: string): boolean => {
      if (!user) return false;
      if (user.roles.includes("admin")) return true;
      return user.permissions.includes(perm);
    },
    [user]
  );

  const loadCoreData = useCallback(
    async (explicitNetId?: string) => {
      setRefreshing(true);
      try {
        const [
          readyRes,
          enginesRes,
          netsRes,
          eventsRes,
          alertsRes,
          rulesRes,
          usersRes,
          rolesRes,
          auditRes,
          presenceRes,
          logsRes,
          historyRes,
        ] = await Promise.allSettled([
          api.getReady(),
          api.listEngines(),
          api.listNetworks(),
          api.listEvents({ limit: 200 }),
          api.listAlerts({}),
          api.listAlertRules(),
          api.listUsers(),
          api.listRoles(),
          api.listAuditLogs(),
          api.getUserPresence(),
          api.listLogs(),
          api.listAllScans(),
        ]);

        if (readyRes.status === "fulfilled") setReady(readyRes.value);
        if (enginesRes.status === "fulfilled") setEngines(enginesRes.value);
        if (eventsRes.status === "fulfilled") setEvents(eventsRes.value);
        if (alertsRes.status === "fulfilled") setAlerts(alertsRes.value);
        if (rulesRes.status === "fulfilled") setAlertRules(rulesRes.value);
        if (usersRes.status === "fulfilled") setUsersList(usersRes.value);
        if (rolesRes.status === "fulfilled") setRolesList(rolesRes.value);
        if (auditRes.status === "fulfilled") setAuditLogs(auditRes.value);
        if (presenceRes.status === "fulfilled") setUserPresence(presenceRes.value);
        if (logsRes.status === "fulfilled") setSiemLogs(logsRes.value);
        if (historyRes.status === "fulfilled") setScanHistory(historyRes.value);

        let activeNetId = explicitNetId || selectedNetworkId;
        if (netsRes.status === "fulfilled") {
          setNetworks(netsRes.value);
          if (!activeNetId && netsRes.value.length > 0) {
            activeNetId = netsRes.value[0].id;
            setSelectedNetworkId(activeNetId);
          } else if (
            activeNetId &&
            netsRes.value.length > 0 &&
            !netsRes.value.some((n) => n.id === activeNetId)
          ) {
            activeNetId = netsRes.value[0].id;
            setSelectedNetworkId(activeNetId);
          }
        }

        if (activeNetId) {
          const [assetsRes, scansRes, assessRes] = await Promise.allSettled([
            api.listAssets(activeNetId),
            api.listScans(activeNetId),
            api.getAssessment(activeNetId),
          ]);
          if (assetsRes.status === "fulfilled") {
            setAssets(assetsRes.value);
            setInspectedAsset((prev) =>
              prev ? assetsRes.value.find((a) => a.id === prev.id) || null : null
            );
          }
          if (scansRes.status === "fulfilled") setScans(scansRes.value);
          if (assessRes.status === "fulfilled") setAssessment(assessRes.value);
        } else {
          setAssets([]);
          setScans([]);
        }
      } finally {
        setRefreshing(false);
      }
    },
    [selectedNetworkId]
  );

  const loadAuthenticatedUser = useCallback(async () => {
    const me = await api.me();
    setUser(me);
    await loadCoreData();
  }, [loadCoreData]);

  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const token = await refreshAccessToken();
        if (token && mounted) {
          await loadAuthenticatedUser();
        }
      } catch {
        // Stay on login
      } finally {
        if (mounted) setBootstrapping(false);
      }
    })();
    return () => {
      mounted = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!user || !selectedNetworkId) return;
    let active = true;
    (async () => {
      setLoadingAssessment(true);
      const [assetsRes, scansRes, autoRes, assessRes] = await Promise.allSettled([
        api.listAssets(selectedNetworkId),
        api.listScans(selectedNetworkId),
        api.getAutoScan(selectedNetworkId),
        api.getAssessment(selectedNetworkId),
      ]);
      if (!active) return;
      setLoadingAssessment(false);
      if (assetsRes.status === "fulfilled") setAssets(assetsRes.value);
      if (scansRes.status === "fulfilled") setScans(scansRes.value);
      if (assessRes.status === "fulfilled") setAssessment(assessRes.value);
      if (autoRes.status === "fulfilled") {
        setAutoScan(autoRes.value);
        setAutoEnabled(autoRes.value.enabled);
        setAutoInterval(autoRes.value.interval_minutes);
        setAutoEngine(autoRes.value.scan_type);
        setAutoPortsText(autoRes.value.ports.join(", "));
      }
    })();
    return () => {
      active = false;
    };
  }, [user, selectedNetworkId]);

  useEffect(() => {
    const macs = Array.from(
      new Set(assets.map((x) => x.mac_address).filter((m): m is string => Boolean(m)))
    );
    if (macs.length === 0) return;
    let active = true;
    void api
      .resolveOui(macs)
      .then((res) => {
        if (active) setVendorMap((prev) => ({ ...prev, ...res }));
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [assets]);

  const hasRunningScan = useMemo(
    () => scans.some((s) => s.status === "queued" || s.status === "running"),
    [scans]
  );

  useEffect(() => {
    if (!user || !hasRunningScan) return;
    const timer = setInterval(() => {
      void loadCoreData();
    }, 3000);
    return () => clearInterval(timer);
  }, [user, hasRunningScan, loadCoreData]);

  const isInTimeWindow = useCallback(
    (iso?: string | null): boolean => {
      if (timeWindow === "all" || !iso) return true;
      const ms = new Date(iso).getTime();
      if (Number.isNaN(ms)) return true;
      const cutoff =
        timeWindow === "24h"
          ? Date.now() - 24 * 3600 * 1000
          : Date.now() - 7 * 24 * 3600 * 1000;
      return ms >= cutoff;
    },
    [timeWindow]
  );

  const qLower = kqlQuery.trim().toLowerCase();

  const scopedEvents = useMemo(
    () =>
      events.filter((e) => {
        if (!isInTimeWindow(e.created_at)) return false;
        if (eventSeverityFilter !== "all" && e.severity.toLowerCase() !== eventSeverityFilter) {
          return false;
        }
        if (!qLower) return true;
        return (
          e.title.toLowerCase().includes(qLower) ||
          e.event_type.toLowerCase().includes(qLower) ||
          (e.description || "").toLowerCase().includes(qLower) ||
          e.severity.toLowerCase().includes(qLower)
        );
      }),
    [events, isInTimeWindow, eventSeverityFilter, qLower]
  );

  const scopedAlerts = useMemo(
    () =>
      alerts.filter((a) => {
        if (!isInTimeWindow(a.created_at)) return false;
        if (alertStatusFilter !== "all" && a.status.toLowerCase() !== alertStatusFilter) {
          return false;
        }
        if (!qLower) return true;
        return (
          a.title.toLowerCase().includes(qLower) ||
          (a.message || "").toLowerCase().includes(qLower) ||
          a.severity.toLowerCase().includes(qLower) ||
          a.status.toLowerCase().includes(qLower)
        );
      }),
    [alerts, isInTimeWindow, alertStatusFilter, qLower]
  );

  const filteredAssets = useMemo(() => {
    if (!qLower) return assets;
    return assets.filter((a) => {
      const portsStr = (a.ports || [])
        .map((p) => `${p.port} ${p.service_name || ""}`)
        .join(" ")
        .toLowerCase();
      return (
        a.ip_address.toLowerCase().includes(qLower) ||
        (a.hostname || "").toLowerCase().includes(qLower) ||
        (a.mac_address || "").toLowerCase().includes(qLower) ||
        portsStr.includes(qLower)
      );
    });
  }, [assets, qLower]);

  const filteredAudit = useMemo(() => {
    return auditLogs.filter((l) => {
      if (!isInTimeWindow(l.created_at)) return false;
      if (!qLower) return true;
      return (
        l.action.toLowerCase().includes(qLower) ||
        (l.actor_user_id || "").toLowerCase().includes(qLower) ||
        (l.resource_type || "").toLowerCase().includes(qLower) ||
        l.outcome.toLowerCase().includes(qLower)
      );
    });
  }, [auditLogs, isInTimeWindow, qLower]);

  const openAlertsCount = useMemo(
    () => alerts.filter((a) => a.status === "open").length,
    [alerts]
  );
  const highCritAlertsCount = useMemo(
    () =>
      scopedAlerts.filter(
        (a) => a.severity === "critical" || a.severity === "high"
      ).length,
    [scopedAlerts]
  );
  const totalOpenPorts = useMemo(
    () =>
      assets.reduce(
        (sum, a) => sum + (a.ports || []).filter((p) => p.state.toLowerCase() === "open").length,
        0
      ),
    [assets]
  );

  const activeAlert = useMemo(
    () => scopedAlerts.find((a) => a.id === selectedAlertId) || scopedAlerts[0] || null,
    [scopedAlerts, selectedAlertId]
  );

  const activeEvent = useMemo(
    () => scopedEvents.find((e) => e.id === selectedEventId) || scopedEvents[0] || null,
    [scopedEvents, selectedEventId]
  );

  // ================= APACHE ECHARTS OPTIONS =================
  const isDark = theme === "dark";
  const axisLabelColor = isDark ? "#7F8EA8" : "#64748B";
  const splitLineColor = isDark ? "rgba(148, 163, 184, 0.1)" : "#E2E8F0";
  const tooltipBg = isDark ? "rgba(11, 17, 30, 0.94)" : "rgba(255, 255, 255, 0.96)";
  const tooltipBorder = isDark ? "#364564" : "#CBD5E1";
  const tooltipText = isDark ? "#EDF2F8" : "#0F172A";

  // 1. Smooth Gradient Spline Area Chart: Event Evolution
  const evolutionOption = useMemo<echarts.EChartsOption>(() => {
    const bucketMap = new Map<
      string,
      { time: string; critical: number; high: number; medium: number; low: number }
    >();
    const sorted = [...scopedEvents].sort(
      (a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime()
    );
    for (const ev of sorted) {
      const d = new Date(ev.created_at);
      const label = Number.isNaN(d.getTime())
        ? "Recent"
        : `${String(d.getUTCHours()).padStart(2, "0")}:${String(
            Math.floor(d.getUTCMinutes() / 10) * 10
          ).padStart(2, "0")}`;
      if (!bucketMap.has(label)) {
        bucketMap.set(label, { time: label, critical: 0, high: 0, medium: 0, low: 0 });
      }
      const row = bucketMap.get(label)!;
      const sev = (ev.severity || "low").toLowerCase();
      if (sev === "critical") row.critical += 1;
      else if (sev === "high") row.high += 1;
      else if (sev === "medium") row.medium += 1;
      else row.low += 1;
    }
    const rows = Array.from(bucketMap.values()).slice(-16);
    const times = rows.map((r) => r.time);

    const makeGradient = (top: string, bottom: string) => ({
      type: "linear" as const,
      x: 0,
      y: 0,
      x2: 0,
      y2: 1,
      colorStops: [
        { offset: 0, color: top },
        { offset: 1, color: bottom },
      ],
    });

    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "axis",
        backgroundColor: tooltipBg,
        borderColor: tooltipBorder,
        textStyle: { color: tooltipText, fontSize: 12 },
      },
      legend: {
        top: 0,
        right: 0,
        icon: "circle",
        itemWidth: 8,
        itemHeight: 8,
        textStyle: { color: axisLabelColor, fontSize: 11 },
      },
      grid: { left: 32, right: 14, top: 34, bottom: 26 },
      xAxis: {
        type: "category",
        boundaryGap: false,
        data: times,
        axisLine: { lineStyle: { color: splitLineColor } },
        axisLabel: { color: axisLabelColor, fontSize: 10 },
      },
      yAxis: {
        type: "value",
        minInterval: 1,
        splitLine: { lineStyle: { color: splitLineColor, type: "dashed" } },
        axisLabel: { color: axisLabelColor, fontSize: 10 },
      },
      series: [
        {
          name: "Low / Info",
          type: "line",
          smooth: 0.42,
          showSymbol: false,
          stack: "total",
          lineStyle: { width: 2, color: "#22B3FF" },
          itemStyle: { color: "#22B3FF" },
          areaStyle: { color: makeGradient("rgba(34,179,255,0.38)", "rgba(34,179,255,0.02)") },
          data: rows.map((r) => r.low),
        },
        {
          name: "Medium",
          type: "line",
          smooth: 0.42,
          showSymbol: false,
          stack: "total",
          lineStyle: { width: 2, color: "#F59E0B" },
          itemStyle: { color: "#F59E0B" },
          areaStyle: { color: makeGradient("rgba(245,158,11,0.38)", "rgba(245,158,11,0.02)") },
          data: rows.map((r) => r.medium),
        },
        {
          name: "High",
          type: "line",
          smooth: 0.42,
          showSymbol: false,
          stack: "total",
          lineStyle: { width: 2, color: "#F97316" },
          itemStyle: { color: "#F97316" },
          areaStyle: { color: makeGradient("rgba(249,115,22,0.4)", "rgba(249,115,22,0.02)") },
          data: rows.map((r) => r.high),
        },
        {
          name: "Critical",
          type: "line",
          smooth: 0.42,
          showSymbol: false,
          stack: "total",
          lineStyle: { width: 2, color: "#F43F5E" },
          itemStyle: { color: "#F43F5E" },
          areaStyle: { color: makeGradient("rgba(244,63,94,0.45)", "rgba(244,63,94,0.03)") },
          data: rows.map((r) => r.critical),
        },
      ],
    };
  }, [scopedEvents, axisLabelColor, splitLineColor, tooltipBg, tooltipBorder, tooltipText]);

  // 2. Modern Rounded-Cap Ring Donut: Severity Breakdown
  const severityDonutOption = useMemo<echarts.EChartsOption>(() => {
    const counts: Record<string, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    for (const ev of scopedEvents) {
      const k = (ev.severity || "info").toLowerCase();
      counts[k] = (counts[k] || 0) + 1;
    }
    const data = Object.entries(counts)
      .filter(([, v]) => v > 0)
      .map(([k, v]) => ({
        name: k.toUpperCase(),
        value: v,
        itemStyle: { color: SEVERITY_COLORS[k] || "#818CF8" },
      }));

    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "item",
        backgroundColor: tooltipBg,
        borderColor: tooltipBorder,
        textStyle: { color: tooltipText, fontSize: 12 },
      },
      legend: {
        bottom: 0,
        icon: "circle",
        itemWidth: 8,
        itemHeight: 8,
        textStyle: { color: axisLabelColor, fontSize: 11 },
      },
      series: [
        {
          type: "pie",
          radius: ["56%", "78%"],
          center: ["50%", "44%"],
          padAngle: 3,
          itemStyle: { borderRadius: 8 },
          label: {
            show: true,
            position: "center",
            formatter: `{val|${scopedEvents.length}}\n{lbl|EVENTS}`,
            rich: {
              val: {
                fontSize: 22,
                fontWeight: 700,
                color: tooltipText,
                fontFamily: "monospace",
              },
              lbl: {
                fontSize: 10,
                color: axisLabelColor,
                padding: [4, 0, 0, 0],
              },
            },
          },
          emphasis: { scale: true, scaleSize: 4 },
          data,
        },
      ],
    };
  }, [scopedEvents, axisLabelColor, tooltipBg, tooltipBorder, tooltipText]);

  // 3. Horizontal Gradient Bar Chart: Top Exposed Services
  const servicesBarOption = useMemo<echarts.EChartsOption>(() => {
    const map = new Map<string, number>();
    for (const a of assets) {
      for (const p of a.ports || []) {
        if (p.state.toLowerCase() !== "open") continue;
        const svc = (p.service_name || `tcp/${p.port}`).split(" ")[0];
        map.set(svc, (map.get(svc) || 0) + 1);
      }
    }
    const top = Array.from(map.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .reverse();

    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        backgroundColor: tooltipBg,
        borderColor: tooltipBorder,
        textStyle: { color: tooltipText, fontSize: 12 },
      },
      grid: { left: 76, right: 20, top: 10, bottom: 20 },
      xAxis: {
        type: "value",
        minInterval: 1,
        splitLine: { lineStyle: { color: splitLineColor, type: "dashed" } },
        axisLabel: { color: axisLabelColor, fontSize: 10 },
      },
      yAxis: {
        type: "category",
        data: top.map((t) => t[0]),
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: { color: tooltipText, fontSize: 11, fontFamily: "monospace" },
      },
      series: [
        {
          name: "Exposed Ports",
          type: "bar",
          barWidth: 14,
          itemStyle: {
            borderRadius: [0, 8, 8, 0],
            color: {
              type: "linear",
              x: 0,
              y: 0,
              x2: 1,
              y2: 0,
              colorStops: [
                { offset: 0, color: "#22B3FF" },
                { offset: 1, color: "#6366F1" },
              ],
            },
          },
          data: top.map((t) => t[1]),
        },
      ],
    };
  }, [assets, axisLabelColor, splitLineColor, tooltipBg, tooltipBorder, tooltipText]);

  // 4. Rounded Stacked Bar Histogram: Scan Telemetry
  const scanBarOption = useMemo<echarts.EChartsOption>(() => {
    const recent = [...scans].slice(0, 10).reverse();
    return {
      backgroundColor: "transparent",
      tooltip: {
        trigger: "axis",
        axisPointer: { type: "shadow" },
        backgroundColor: tooltipBg,
        borderColor: tooltipBorder,
        textStyle: { color: tooltipText, fontSize: 12 },
      },
      legend: {
        top: 0,
        right: 0,
        icon: "circle",
        itemWidth: 8,
        itemHeight: 8,
        textStyle: { color: axisLabelColor, fontSize: 11 },
      },
      grid: { left: 32, right: 14, top: 30, bottom: 24 },
      xAxis: {
        type: "category",
        data: recent.map((s, idx) => `#${idx + 1} ${s.scan_type.replace("tcp_connect", "tcp")}`),
        axisLine: { lineStyle: { color: splitLineColor } },
        axisLabel: { color: axisLabelColor, fontSize: 10, fontFamily: "monospace" },
      },
      yAxis: {
        type: "value",
        minInterval: 1,
        splitLine: { lineStyle: { color: splitLineColor, type: "dashed" } },
        axisLabel: { color: axisLabelColor, fontSize: 10 },
      },
      series: [
        {
          name: "Hosts",
          type: "bar",
          barMaxWidth: 22,
          itemStyle: { color: "#38BDF8", borderRadius: [6, 6, 0, 0] },
          data: recent.map((s) => s.discovered_hosts),
        },
        {
          name: "Open Ports",
          type: "bar",
          barMaxWidth: 22,
          itemStyle: { color: "#2DD4BF", borderRadius: [6, 6, 0, 0] },
          data: recent.map((s) => s.open_ports_count),
        },
      ],
    };
  }, [scans, axisLabelColor, splitLineColor, tooltipBg, tooltipBorder, tooltipText]);

  // ================= ACTION HANDLERS =================
  const handleLogout = async () => {
    await api.logout();
    setUser(null);
  };

  const handleLaunchScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedNetworkId) {
      notify("err", "Select or create a target network first.");
      return;
    }
    const expandPorts = (raw: string): number[] => {
      const out = new Set<number>();
      for (const token of raw.split(/[,\s]+/)) {
        const t = token.trim();
        if (!t) continue;
        if (t.includes("-")) {
          const [aStr, bStr] = t.split("-");
          const start = Number(aStr);
          const end = Number(bStr);
          if (Number.isInteger(start) && Number.isInteger(end) && start >= 1 && end <= 65535 && start <= end) {
            for (let p = start; p <= Math.min(end, start + 1023); p++) out.add(p);
          }
        } else {
          const n = Number(t);
          if (Number.isInteger(n) && n >= 1 && n <= 65535) out.add(n);
        }
      }
      return Array.from(out).slice(0, 1024);
    };

    const parsedPorts =
      scanPortProfile === "all" || scanPortProfile === "top_1000" || scanPortProfile === "top_100"
        ? [80, 443]
        : expandPorts(scanPortsText);
    if (parsedPorts.length === 0) {
      notify("err", "Specify at least one valid TCP port or range (e.g. 22, 80, 8000-8080).");
      return;
    }
    const effectiveEngine =
      scanPortProfile === "all" || scanPortProfile === "top_1000" || scanPortProfile === "top_100"
        ? "nmap"
        : scanEngine;
    setLaunchingScan(true);
    try {
      await api.createScan(selectedNetworkId, {
        scan_type: effectiveEngine,
        ports: parsedPorts,
        port_profile: scanPortProfile,
      });
      notify(
        "ok",
        `Scan job queued (${effectiveEngine}, profile: ${scanPortProfile.toUpperCase()}).`
      );
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to queue scan.");
    } finally {
      setLaunchingScan(false);
    }
  };

  const handleCancelScan = async (scanId: string) => {
    try {
      await api.cancelScan(scanId);
      notify("ok", "Cancellation request sent to worker.");
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to cancel scan.");
    }
  };

  const handleCreateNetwork = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!netName.trim() || !netCidr.trim()) return;
    try {
      const created = await api.createNetwork({
        name: netName.trim(),
        cidr: netCidr.trim(),
        description: netDesc.trim() || undefined,
      });
      setNetName("");
      setNetCidr("");
      setNetDesc("");
      setShowNewNetwork(false);
      setSelectedNetworkId(created.id);
      notify("ok", `Network ${created.name} (${created.cidr}) created.`);
      await loadCoreData(created.id);
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to create network.");
    }
  };

  const handleCreateAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedNetworkId || !assetIp.trim()) return;
    try {
      await api.createAsset(selectedNetworkId, {
        ip_address: assetIp.trim(),
        hostname: assetHostname.trim() || undefined,
        mac_address: assetMac.trim() || undefined,
        status: "active",
      });
      setAssetIp("");
      setAssetHostname("");
      setAssetMac("");
      setShowNewAsset(false);
      notify("ok", `Asset ${assetIp.trim()} registered.`);
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to register asset.");
    }
  };

  const handleDeleteAsset = async (asset: Asset) => {
    if (!window.confirm(`Delete asset ${asset.ip_address} from inventory?`)) return;
    try {
      await api.deleteAsset(asset.id);
      if (inspectedAsset?.id === asset.id) setInspectedAsset(null);
      notify("ok", `Asset ${asset.ip_address} deleted.`);
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to delete asset.");
    }
  };

  const handleUpdateAsset = async (
    assetId: string,
    payload: { hostname?: string | null; status?: string }
  ) => {
    try {
      await api.updateAsset(assetId, payload);
      notify("ok", "Asset record updated.");
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to update asset.");
    }
  };

  const handleAckEvent = async (eventId: string) => {
    try {
      await api.acknowledgeEvent(eventId);
      notify("ok", "Security event acknowledged.");
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to acknowledge event.");
    }
  };

  const handleAckAlert = async (alertId: string) => {
    try {
      await api.acknowledgeAlert(alertId);
      notify("ok", "Alert acknowledged.");
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to acknowledge alert.");
    }
  };

  const handleResolveAlert = async (alertId: string) => {
    const note = window.prompt(
      "Resolution note:",
      "Reviewed and verified by SOC analyst."
    );
    if (note === null) return;
    try {
      await api.resolveAlert(alertId, note.trim() || "Resolved by analyst.");
      notify("ok", "Alert resolved.");
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to resolve alert.");
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ruleName.trim()) return;
    try {
      await api.createAlertRule({
        name: ruleName.trim(),
        event_type: ruleEventType.trim() || "*",
        min_severity: ruleSeverity,
        alert_severity: ruleSeverity,
        notification_channel: ruleChannel,
        webhook_url: ruleChannel === "webhook" ? ruleWebhook.trim() || null : null,
      });
      setRuleName("");
      setRuleEventType("");
      setRuleWebhook("");
      setShowNewRule(false);
      notify("ok", "Alert detection rule created.");
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to create rule.");
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    try {
      await api.deleteAlertRule(ruleId);
      notify("ok", "Alert rule deleted.");
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to delete rule.");
    }
  };

  const handleSaveAutoScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedNetworkId) {
      notify("err", "Select a target network first.");
      return;
    }
    const parsedPorts = autoPortsText
      .split(/[,\s]+/)
      .map((p) => Number(p.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
    if (parsedPorts.length === 0) {
      notify("err", "Specify at least one valid TCP port (1–65535).");
      return;
    }
    setSavingAutoScan(true);
    try {
      const saved = await api.updateAutoScan(selectedNetworkId, {
        enabled: autoEnabled,
        interval_minutes: autoInterval,
        scan_type: autoEngine,
        ports: parsedPorts,
      });
      setAutoScan(saved);
      notify(
        "ok",
        saved.enabled
          ? `Continuous Auto-Scan enabled (every ${saved.interval_minutes} min).`
          : "Continuous Auto-Scan paused."
      );
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to save Auto-Scan schedule.");
    } finally {
      setSavingAutoScan(false);
    }
  };

  const handleToggleUserActive = async (target: UserItem) => {
    try {
      await api.updateUser(target.id, { is_active: !target.is_active });
      notify("ok", `Account ${target.email} ${!target.is_active ? "enabled" : "disabled"}.`);
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to update account status.");
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newUserEmail.trim() || !newUserFullName.trim() || !newUserPassword) return;
    try {
      await api.createUser({
        email: newUserEmail.trim(),
        display_name: newUserFullName.trim(),
        password: newUserPassword,
        role: newUserRole,
      });
      setNewUserEmail("");
      setNewUserFullName("");
      setNewUserPassword("");
      setShowNewUser(false);
      notify("ok", "Operator account created.");
      await loadCoreData();
    } catch (err) {
      notify("err", err instanceof Error ? err.message : "Failed to create user.");
    }
  };

  if (bootstrapping) {
    return (
      <div
        className="min-h-screen flex items-center justify-center font-mono text-[12px]"
        style={{ backgroundColor: "var(--bg-page)", color: "var(--text-secondary)" }}
      >
        Initializing NetSentry SOC Console...
      </div>
    );
  }

  if (!user) {
    return <LoginView onSuccess={loadAuthenticatedUser} />;
  }

  const pgOk = ready?.checks?.database === "ok" || ready?.status === "ready";
  const redisOk = ready?.checks?.redis === "ok" || ready?.status === "ready";

  const sidebarItems: SidebarNavItem[] = [
    {
      id: "overview",
      label: "Overview",
      icon: <SquaresFour size={20} weight="duotone" />,
      group: "core",
    },
    {
      id: "alerts",
      label: "Alerts",
      icon: <BellRinging size={20} weight="duotone" />,
      badge: openAlertsCount || undefined,
      group: "core",
    },
    {
      id: "events",
      label: "Security Events",
      icon: <Pulse size={20} weight="duotone" />,
      badge: scopedEvents.length || undefined,
      group: "ops",
    },
    {
      id: "logs",
      label: "Live Logs (SIEM)",
      icon: <TerminalWindow size={20} weight="duotone" />,
      badge: siemLogs.length || undefined,
      group: "ops",
    },
    {
      id: "assets",
      label: "Assets",
      icon: <HardDrives size={20} weight="duotone" />,
      badge: assets.length || undefined,
      group: "ops",
    },
    {
      id: "scans",
      label: "Discovery Scans",
      icon: <Crosshair size={20} weight="duotone" />,
      group: "ops",
    },
    {
      id: "history",
      label: "History",
      icon: <ClockCounterClockwise size={20} weight="duotone" />,
      badge: scanHistory.length || undefined,
      group: "ops",
    },
    {
      id: "topology",
      label: "Network Map",
      icon: <Graph size={20} weight="duotone" />,
      group: "ops",
    },
    {
      id: "assessment",
      label: "Assessment & CVEs",
      icon: <ShieldWarning size={20} weight="duotone" />,
      badge: assessment?.summary.total_findings || undefined,
      group: "ops",
    },
    {
      id: "reports",
      label: "Reports",
      icon: <FileArrowDown size={20} weight="duotone" />,
      group: "gov",
    },
    {
      id: "users",
      label: "Administration",
      icon: <UsersThree size={20} weight="duotone" />,
      group: "gov",
    },
    {
      id: "audit",
      label: "Audit Trail",
      icon: <FileText size={20} weight="duotone" />,
      group: "gov",
    },
  ];

  const renderSeverityIcon = (sev?: string) => {
    const s = (sev || "info").toLowerCase();
    if (s === "critical" || s === "high") {
      return <Warning size={16} weight="duotone" className="text-[#F43F5E] shrink-0" />;
    }
    if (s === "medium") {
      return <WarningCircle size={16} weight="duotone" className="text-[#F59E0B] shrink-0" />;
    }
    return <Info size={16} weight="duotone" className="text-[#22B3FF] shrink-0" />;
  };

  return (
    <div
      className="min-h-screen flex flex-col pl-[88px]"
      style={{ backgroundColor: "var(--bg-page)", color: "var(--text-primary)" }}
    >
      {/* Floating Animated Hover Sidebar (Untouched Hover Behavior + New Quantum Logo + Phosphor Icons) */}
      <HoverSidebar
        items={sidebarItems}
        activeId={activeTab}
        onSelect={(id) => setActiveTab(id as ModuleTab)}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
        onLogout={() => void handleLogout()}
        userLabel={user.display_name || user.email}
      />

      {/* Security Onion Top App Bar */}
      <header
        className="h-12 px-5 border-b flex items-center justify-between gap-3 sticky top-0 z-30"
        style={{ backgroundColor: "var(--bg-topbar)", borderColor: "var(--border-subtle)" }}
      >
        <div className="flex items-center gap-3 min-w-0">
          <div className="flex items-center gap-2 shrink-0">
            <NetSentryLogo size={26} />
            <span className="font-bold tracking-wide text-[15px]">NetSentry</span>
          </div>
          <span
            className="text-[14px] font-medium pl-3 border-l truncate"
            style={{ borderColor: "var(--border-subtle)", color: "var(--text-primary)" }}
          >
            {MODULE_TITLES[activeTab]}
          </span>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          {/* Network Scope Pill */}
          <div className="flex items-center gap-1.5">
            <GlobeHemisphereWest size={17} weight="duotone" style={{ color: "var(--wazuh-blue)" }} />
            <select
              aria-label="Target Network"
              value={selectedNetworkId}
              onChange={(e) => setSelectedNetworkId(e.target.value)}
              className="h-8 px-3 text-[12px] font-mono eui-input rounded-full"
            >
              {networks.length === 0 ? (
                <option value="">No networks</option>
              ) : (
                networks.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({n.cidr})
                  </option>
                ))
              )}
            </select>
          </div>

          {/* Health Pills */}
          <div
            className="hidden md:flex items-center gap-2.5 text-[11px] font-mono px-3 py-1 rounded-full border"
            style={{
              backgroundColor: "var(--bg-inset)",
              borderColor: "var(--border-subtle)",
              color: "var(--text-secondary)",
            }}
          >
            <span className="flex items-center gap-1.5">
              <span className={`w-2 h-2 rounded-full ${pgOk ? "bg-[#2DD4BF]" : "bg-[#F43F5E]"}`} />
              PG
            </span>
            <span className="flex items-center gap-1.5">
              <span className={`w-2 h-2 rounded-full ${redisOk ? "bg-[#2DD4BF]" : "bg-[#F43F5E]"}`} />
              REDIS
            </span>
          </div>

          <div className="hidden sm:flex items-center gap-2 pl-3 border-l" style={{ borderColor: "var(--border-subtle)" }}>
            <div className="text-right leading-tight">
              <div className="text-[12px] font-medium">{user.display_name || user.email}</div>
              <div className="text-[10px] font-mono uppercase" style={{ color: "var(--text-muted)" }}>
                {user.roles.join(", ") || "admin"}
              </div>
            </div>
          </div>
        </div>
      </header>

      {/* Main Security Onion Content Workspace */}
      <main className="flex-1 p-5 max-w-[1640px] w-full mx-auto space-y-4">
        {/* Security Onion Toolbar: Search + Time Picker + Circular Gradient Action Buttons */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex-1 min-w-[260px] eui-panel px-3 py-1.5 flex items-center gap-2">
            <MagnifyingGlass size={18} weight="duotone" style={{ color: "var(--wazuh-blue)" }} />
            <input
              type="text"
              value={kqlQuery}
              onChange={(e) => setKqlQuery(e.target.value)}
              placeholder="Filter alerts, IPs, services, rules, events..."
              className="flex-1 bg-transparent text-[12px] font-mono focus:outline-none"
              style={{ color: "var(--text-primary)" }}
            />
            {kqlQuery && (
              <button
                type="button"
                onClick={() => setKqlQuery("")}
                className="cursor-pointer"
                style={{ color: "var(--text-muted)" }}
                aria-label="Clear filter"
              >
                <X size={15} />
              </button>
            )}
            <Crosshair size={16} weight="duotone" style={{ color: "var(--text-muted)" }} />
          </div>

          <div className="eui-panel px-3 py-1.5 flex items-center gap-2">
            <CalendarBlank size={17} weight="duotone" style={{ color: "var(--wazuh-blue)" }} />
            <select
              aria-label="Time Window"
              value={timeWindow}
              onChange={(e) => setTimeWindow(e.target.value as TimeWindow)}
              className="bg-transparent text-[12px] font-mono focus:outline-none cursor-pointer"
              style={{ color: "var(--text-primary)" }}
            >
              <option value="24h" style={{ backgroundColor: "var(--bg-panel)" }}>
                Last 24 hours
              </option>
              <option value="7d" style={{ backgroundColor: "var(--bg-panel)" }}>
                Last 7 days
              </option>
              <option value="all" style={{ backgroundColor: "var(--bg-panel)" }}>
                All time
              </option>
            </select>
          </div>

          {/* Security Onion Signature Circular Action Buttons */}
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadCoreData()}
              disabled={refreshing}
              title="Refresh telemetry"
              className="so-circle-btn cursor-pointer disabled:opacity-60"
            >
              <ArrowsClockwise size={17} weight="bold" className={refreshing ? "animate-spin" : ""} />
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("scans")}
              title="Launch Discovery Scan"
              className="so-circle-btn cursor-pointer"
            >
              <Crosshair size={17} weight="duotone" />
            </button>
            <button
              type="button"
              onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
              title="Toggle Dark / Light Theme"
              className="so-circle-btn cursor-pointer"
            >
              {theme === "dark" ? (
                <SunDim size={17} weight="duotone" />
              ) : (
                <MoonStars size={17} weight="duotone" />
              )}
            </button>
          </div>
        </div>

        {/* Security Onion 4 KPI Stat Cards */}
        <section className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
          <div className="so-kpi-card px-4 py-3.5 flex items-center justify-between">
            <div>
              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                Total Events
              </div>
              <div className="text-[22px] font-bold font-mono tabular mt-0.5">
                {scopedEvents.length}
              </div>
            </div>
            <CheckCircle size={28} weight="duotone" style={{ color: "var(--wazuh-blue)" }} />
          </div>

          <div className="so-kpi-card px-4 py-3.5 flex items-center justify-between">
            <div>
              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                Open Alerts
              </div>
              <div className="text-[22px] font-bold font-mono tabular mt-0.5">
                {openAlertsCount}
              </div>
            </div>
            <Stack size={28} weight="duotone" className="text-[#818CF8]" />
          </div>

          <div className="so-kpi-card px-4 py-3.5 flex items-center justify-between">
            <div>
              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                Critical / High
              </div>
              <div className="text-[22px] font-bold font-mono tabular mt-0.5 text-[#FB7185]">
                {highCritAlertsCount}
              </div>
            </div>
            <WarningCircle size={28} weight="duotone" className="text-[#F43F5E]" />
          </div>

          <div className="so-kpi-card px-4 py-3.5 flex items-center justify-between">
            <div>
              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                Active Assets · Ports
              </div>
              <div className="text-[22px] font-bold font-mono tabular mt-0.5 text-[#2DD4BF]">
                {assets.length}
                <span className="text-[13px] font-normal ml-1.5" style={{ color: "var(--text-muted)" }}>
                  ({totalOpenPorts} open)
                </span>
              </div>
            </div>
            <BellRinging size={28} weight="duotone" className="text-[#2DD4BF]" />
          </div>
        </section>

        {/* Status Toast */}
        {toast && (
          <div
            className={`px-4 py-2.5 rounded-[12px] border text-[12px] flex items-center justify-between ${
              toast.kind === "ok"
                ? "bg-[#2DD4BF]/15 border-[#2DD4BF]/50 text-[#2DD4BF]"
                : "bg-[#F43F5E]/15 border-[#F43F5E]/50 text-[#FB7185]"
            }`}
          >
            <div className="flex items-center gap-2">
              {toast.kind === "ok" ? (
                <CheckCircle size={17} weight="duotone" />
              ) : (
                <Warning size={17} weight="duotone" />
              )}
              <span>{toast.text}</span>
            </div>
            <button type="button" onClick={() => setToast(null)} className="cursor-pointer">
              <X size={15} />
            </button>
          </div>
        )}

        {/* ================= 1. OVERVIEW (APACHE ECHARTS + SPLIT INSPECTOR) ================= */}
        {activeTab === "overview" && (
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            {/* Left Main Telemetry Area (8 cols) */}
            <div className="xl:col-span-8 space-y-4">
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                <section className="lg:col-span-8 eui-panel p-4">
                  <div className="flex items-center justify-between mb-2">
                    <h2 className="text-[13px] font-semibold">Event &amp; Alert Evolution</h2>
                    <span className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
                      Smooth Spline · ECharts
                    </span>
                  </div>
                  {scopedEvents.length === 0 ? (
                    <div
                      className="h-[225px] flex items-center justify-center text-[12px] font-mono"
                      style={{ color: "var(--text-muted)" }}
                    >
                      Run a discovery scan to populate live telemetry.
                    </div>
                  ) : (
                    <EChartBox option={evolutionOption} height={225} />
                  )}
                </section>

                <section className="lg:col-span-4 eui-panel p-4">
                  <div className="flex items-center justify-between mb-2">
                    <h2 className="text-[13px] font-semibold">Severity Mix</h2>
                  </div>
                  {scopedEvents.length === 0 ? (
                    <div
                      className="h-[225px] flex items-center justify-center text-[12px] font-mono"
                      style={{ color: "var(--text-muted)" }}
                    >
                      No events recorded.
                    </div>
                  ) : (
                    <EChartBox option={severityDonutOption} height={225} />
                  )}
                </section>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <section className="eui-panel p-4">
                  <div className="flex items-center justify-between mb-2">
                    <h2 className="text-[13px] font-semibold">Top Exposed Services</h2>
                    <span className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
                      {totalOpenPorts} open
                    </span>
                  </div>
                  {totalOpenPorts === 0 ? (
                    <div
                      className="h-[195px] flex items-center justify-center text-[12px] font-mono"
                      style={{ color: "var(--text-muted)" }}
                    >
                      No open ports observed yet.
                    </div>
                  ) : (
                    <EChartBox option={servicesBarOption} height={195} />
                  )}
                </section>

                <section className="eui-panel p-4">
                  <div className="flex items-center justify-between mb-2">
                    <h2 className="text-[13px] font-semibold">Recent Scan Telemetry</h2>
                    <span className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
                      {scans.length} jobs
                    </span>
                  </div>
                  {scans.length === 0 ? (
                    <div
                      className="h-[195px] flex items-center justify-center text-[12px] font-mono"
                      style={{ color: "var(--text-muted)" }}
                    >
                      No completed scans yet.
                    </div>
                  ) : (
                    <EChartBox option={scanBarOption} height={195} />
                  )}
                </section>
              </div>

              {/* Alerts Feed Table */}
              <section className="eui-panel overflow-hidden">
                <div
                  className="px-4 py-3 border-b flex items-center justify-between"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <h2 className="text-[13px] font-semibold">Recent Security Alerts</h2>
                  <button
                    type="button"
                    onClick={() => setActiveTab("alerts")}
                    className="h-7 px-3 text-[11px] font-medium btn-gradient-secondary cursor-pointer"
                  >
                    View All ({scopedAlerts.length})
                  </button>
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
                        <th className="py-2.5 px-4">Rule / Alert</th>
                        <th className="py-2.5 px-4">Severity</th>
                        <th className="py-2.5 px-4">Status</th>
                        <th className="py-2.5 px-4">Time</th>
                      </tr>
                    </thead>
                    <tbody className="text-[12px]">
                      {scopedAlerts.slice(0, 7).map((a) => {
                        const isSelected = activeAlert?.id === a.id;
                        return (
                          <tr
                            key={a.id}
                            onClick={() => setSelectedAlertId(a.id)}
                            className="border-b last:border-b-0 cursor-pointer transition-colors"
                            style={{
                              borderColor: "var(--border-subtle)",
                              backgroundColor: isSelected ? "var(--bg-hover)" : "transparent",
                            }}
                          >
                            <td className="py-2.5 px-4">
                              <div className="flex items-center gap-2">
                                {renderSeverityIcon(a.severity)}
                                <span className="font-medium truncate max-w-[300px]">
                                  {a.title}
                                </span>
                              </div>
                            </td>
                            <td className="py-2.5 px-4">
                              <SeverityBadge severity={a.severity} />
                            </td>
                            <td className="py-2.5 px-4">
                              <StatusBadge status={a.status} />
                            </td>
                            <td
                              className="py-2.5 px-4 font-mono text-[11px] tabular whitespace-nowrap"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              {formatTime(a.created_at)}
                            </td>
                          </tr>
                        );
                      })}
                      {scopedAlerts.length === 0 && (
                        <tr>
                          <td
                            colSpan={4}
                            className="py-8 text-center text-[12px] font-mono"
                            style={{ color: "var(--text-muted)" }}
                          >
                            No alerts triggered yet.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>

            {/* Right Persistent Security Onion Context Panel (4 cols) */}
            <aside className="xl:col-span-4 space-y-4">
              <section className="eui-panel p-5 space-y-4">
                <div className="flex items-center justify-between border-b pb-3" style={{ borderColor: "var(--border-subtle)" }}>
                  <h2 className="text-[13px] font-semibold">Alert Overview</h2>
                  {activeAlert && <SeverityBadge severity={activeAlert.severity} />}
                </div>

                {activeAlert ? (
                  <div className="space-y-4">
                    <div>
                      <div className="flex items-start gap-2">
                        {renderSeverityIcon(activeAlert.severity)}
                        <h3 className="text-[13px] font-semibold leading-snug">
                          {activeAlert.title}
                        </h3>
                      </div>
                      <div className="mt-3">
                        <div className="text-[11px] font-mono uppercase mb-1" style={{ color: "var(--text-muted)" }}>
                          Summary
                        </div>
                        <p className="text-[12px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                          {activeAlert.message || "Triggered by automated NetSentry change-detection rule evaluation."}
                        </p>
                      </div>
                    </div>

                    <div
                      className="grid grid-cols-2 gap-2 p-3 rounded-[10px] border text-[11px] font-mono"
                      style={{
                        backgroundColor: "var(--bg-inset)",
                        borderColor: "var(--border-subtle)",
                      }}
                    >
                      <div>
                        <span style={{ color: "var(--text-muted)" }}>Status</span>
                        <div className="mt-1">
                          <StatusBadge status={activeAlert.status} />
                        </div>
                      </div>
                      <div>
                        <span style={{ color: "var(--text-muted)" }}>Triggered</span>
                        <div className="mt-1 tabular">{formatTime(activeAlert.created_at)}</div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      {hasPerm("alerts:manage") && activeAlert.status === "open" && (
                        <button
                          type="button"
                          onClick={() => void handleAckAlert(activeAlert.id)}
                          className="h-8 px-3.5 text-[11px] font-medium btn-gradient-primary cursor-pointer"
                        >
                          Acknowledge
                        </button>
                      )}
                      {hasPerm("alerts:manage") && activeAlert.status !== "resolved" && (
                        <button
                          type="button"
                          onClick={() => void handleResolveAlert(activeAlert.id)}
                          className="h-8 px-3.5 text-[11px] font-medium btn-gradient-success cursor-pointer"
                        >
                          Resolve
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() =>
                          setJsonInspect({
                            title: activeAlert.title,
                            subtitle: `Alert · ${activeAlert.status.toUpperCase()}`,
                            data: activeAlert,
                          })
                        }
                        className="h-8 px-3.5 text-[11px] font-medium btn-gradient-secondary flex items-center gap-1.5 cursor-pointer"
                      >
                        <Code size={14} weight="duotone" />
                        <span>JSON</span>
                      </button>
                    </div>
                  </div>
                ) : (
                  <p className="text-[12px] font-mono" style={{ color: "var(--text-muted)" }}>
                    Select an alert row to inspect its summary and triage controls.
                  </p>
                )}
              </section>

              {/* Scanner Engines Card */}
              <section className="eui-panel p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-[13px] font-semibold">Scanner Engines</h2>
                  <button
                    type="button"
                    onClick={() => setActiveTab("scans")}
                    className="h-7 px-3 text-[11px] font-medium btn-gradient-primary flex items-center gap-1 cursor-pointer"
                  >
                    <Play size={12} weight="fill" />
                    <span>Scan</span>
                  </button>
                </div>
                <div className="space-y-2">
                  {engines.map((eng) => (
                    <div
                      key={eng.name}
                      className="flex items-center justify-between px-3 py-2 rounded-[10px] border text-[12px] font-mono"
                      style={{
                        backgroundColor: "var(--bg-inset)",
                        borderColor: "var(--border-subtle)",
                      }}
                    >
                      <span>{eng.name}</span>
                      <span
                        className={
                          eng.available ? "text-[#2DD4BF] font-semibold" : "text-[#FB7185]"
                        }
                      >
                        {eng.available ? "READY" : "OFFLINE"}
                      </span>
                    </div>
                  ))}
                </div>
              </section>
            </aside>
          </div>
        )}

        {/* ================= 2. ALERTS & RULES (SECURITY ONION SPLIT VIEW) ================= */}
        {activeTab === "alerts" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {["all", "open", "acknowledged", "resolved"].map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setAlertStatusFilter(st)}
                    className={`h-8 px-3.5 text-[11px] font-mono uppercase cursor-pointer ${
                      alertStatusFilter === st ? "btn-gradient-primary" : "btn-gradient-secondary"
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
              {hasPerm("alerts:manage") && (
                <button
                  type="button"
                  onClick={() => setShowNewRule((v) => !v)}
                  className="h-9 px-4 text-[12px] font-medium btn-gradient-primary flex items-center gap-1.5 cursor-pointer"
                >
                  <Plus size={15} weight="bold" />
                  <span>Create Alert Rule</span>
                </button>
              )}
            </div>

            {showNewRule && (
              <form
                onSubmit={handleCreateRule}
                className="eui-panel p-4 grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
              >
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    Rule Name
                  </label>
                  <input
                    required
                    value={ruleName}
                    onChange={(e) => setRuleName(e.target.value)}
                    placeholder="Critical Port Exposure"
                    className="w-full h-9 px-3 text-[12px] eui-input"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    Min Severity
                  </label>
                  <select
                    value={ruleSeverity}
                    onChange={(e) => setRuleSeverity(e.target.value)}
                    className="w-full h-9 px-3 text-[12px] font-mono eui-input"
                  >
                    <option value="low">low</option>
                    <option value="medium">medium</option>
                    <option value="high">high</option>
                    <option value="critical">critical</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    Event Type (opt)
                  </label>
                  <input
                    value={ruleEventType}
                    onChange={(e) => setRuleEventType(e.target.value)}
                    placeholder="port_opened"
                    className="w-full h-9 px-3 text-[12px] font-mono eui-input"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    Channel
                  </label>
                  <select
                    value={ruleChannel}
                    onChange={(e) => setRuleChannel(e.target.value)}
                    className="w-full h-9 px-3 text-[12px] font-mono eui-input"
                  >
                    <option value="log">log</option>
                    <option value="webhook">webhook</option>
                  </select>
                </div>
                <div className="flex gap-2">
                  <button
                    type="submit"
                    className="flex-1 h-9 text-[12px] font-medium btn-gradient-primary cursor-pointer"
                  >
                    Save
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowNewRule(false)}
                    className="h-9 px-3.5 text-[12px] btn-gradient-secondary cursor-pointer"
                  >
                    Cancel
                  </button>
                </div>
                {ruleChannel === "webhook" && (
                  <div className="md:col-span-5">
                    <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                      Webhook URL
                    </label>
                    <input
                      value={ruleWebhook}
                      onChange={(e) => setRuleWebhook(e.target.value)}
                      placeholder="https://hooks.slack.com/services/..."
                      className="w-full h-9 px-3 text-[12px] font-mono eui-input"
                    />
                  </div>
                )}
              </form>
            )}

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
              <section className="xl:col-span-8 eui-panel overflow-hidden">
                <div
                  className="px-4 py-3 border-b font-semibold text-[13px]"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  Alerts ({scopedAlerts.length})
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
                        <th className="py-2.5 px-4">Alert Rule</th>
                        <th className="py-2.5 px-4">Severity</th>
                        <th className="py-2.5 px-4">Status</th>
                        <th className="py-2.5 px-4">Triggered</th>
                      </tr>
                    </thead>
                    <tbody className="text-[12px]">
                      {scopedAlerts.map((a) => (
                        <tr
                          key={a.id}
                          onClick={() => setSelectedAlertId(a.id)}
                          className="border-b last:border-b-0 cursor-pointer transition-colors"
                          style={{
                            borderColor: "var(--border-subtle)",
                            backgroundColor:
                              activeAlert?.id === a.id ? "var(--bg-hover)" : "transparent",
                          }}
                        >
                          <td className="py-2.5 px-4">
                            <div className="flex items-center gap-2">
                              {renderSeverityIcon(a.severity)}
                              <span className="font-medium">{a.title}</span>
                            </div>
                          </td>
                          <td className="py-2.5 px-4">
                            <SeverityBadge severity={a.severity} />
                          </td>
                          <td className="py-2.5 px-4">
                            <StatusBadge status={a.status} />
                          </td>
                          <td
                            className="py-2.5 px-4 font-mono text-[11px] tabular whitespace-nowrap"
                            style={{ color: "var(--text-secondary)" }}
                          >
                            {formatTime(a.created_at)}
                          </td>
                        </tr>
                      ))}
                      {scopedAlerts.length === 0 && (
                        <tr>
                          <td
                            colSpan={4}
                            className="py-8 text-center text-[12px] font-mono"
                            style={{ color: "var(--text-muted)" }}
                          >
                            No alerts match the current filter.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>

              <aside className="xl:col-span-4 space-y-4">
                <section className="eui-panel p-5 space-y-4">
                  <div className="flex items-center justify-between border-b pb-3" style={{ borderColor: "var(--border-subtle)" }}>
                    <h2 className="text-[13px] font-semibold">Overview</h2>
                    {activeAlert && <StatusBadge status={activeAlert.status} />}
                  </div>
                  {activeAlert ? (
                    <div className="space-y-4">
                      <h3 className="text-[13px] font-semibold">{activeAlert.title}</h3>
                      <p className="text-[12px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                        {activeAlert.message || "Automated detection rule alert."}
                      </p>
                      {activeAlert.resolution_note && (
                        <div className="text-[11px] font-mono text-[#2DD4BF]">
                          Resolution: {activeAlert.resolution_note}
                        </div>
                      )}
                      <div className="flex flex-wrap gap-2">
                        {hasPerm("alerts:manage") && activeAlert.status === "open" && (
                          <button
                            type="button"
                            onClick={() => void handleAckAlert(activeAlert.id)}
                            className="h-8 px-3.5 text-[11px] font-medium btn-gradient-primary cursor-pointer"
                          >
                            Acknowledge
                          </button>
                        )}
                        {hasPerm("alerts:manage") && activeAlert.status !== "resolved" && (
                          <button
                            type="button"
                            onClick={() => void handleResolveAlert(activeAlert.id)}
                            className="h-8 px-3.5 text-[11px] font-medium btn-gradient-success cursor-pointer"
                          >
                            Resolve
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() =>
                            setJsonInspect({
                              title: activeAlert.title,
                              subtitle: `Alert · ${activeAlert.status.toUpperCase()}`,
                              data: activeAlert,
                            })
                          }
                          className="h-8 px-3.5 text-[11px] font-medium btn-gradient-secondary cursor-pointer"
                        >
                          Raw JSON
                        </button>
                      </div>
                    </div>
                  ) : (
                    <p className="text-[12px] font-mono" style={{ color: "var(--text-muted)" }}>
                      Select an alert to inspect details.
                    </p>
                  )}
                </section>

                <section className="eui-panel p-4 space-y-2.5">
                  <h2 className="text-[13px] font-semibold">
                    Detection Rules ({alertRules.length})
                  </h2>
                  <div className="space-y-2">
                    {alertRules.map((r) => (
                      <div
                        key={r.id}
                        className="p-3 rounded-[10px] border flex items-center justify-between gap-2"
                        style={{
                          backgroundColor: "var(--bg-inset)",
                          borderColor: "var(--border-subtle)",
                        }}
                      >
                        <div className="min-w-0">
                          <div className="text-[12px] font-medium truncate">{r.name}</div>
                          <div className="text-[10px] font-mono mt-0.5" style={{ color: "var(--text-muted)" }}>
                            {r.event_type} · {r.min_severity} · {r.notification_channel}
                          </div>
                        </div>
                        {hasPerm("alerts:manage") && (
                          <button
                            type="button"
                            onClick={() => void handleDeleteRule(r.id)}
                            className="w-7 h-7 rounded-full btn-gradient-danger flex items-center justify-center shrink-0 cursor-pointer"
                            title="Delete rule"
                          >
                            <Trash size={13} weight="duotone" />
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </section>
              </aside>
            </div>
          </div>
        )}

        {/* ================= 3. SECURITY EVENTS (SPLIT DISCOVER VIEW) ================= */}
        {activeTab === "events" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              {["all", "critical", "high", "medium", "low", "info"].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setEventSeverityFilter(sev)}
                  className={`h-8 px-3.5 text-[11px] font-mono uppercase cursor-pointer ${
                    eventSeverityFilter === sev ? "btn-gradient-primary" : "btn-gradient-secondary"
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>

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
                        <th className="py-2.5 px-4">Time (UTC)</th>
                        <th className="py-2.5 px-4">Severity</th>
                        <th className="py-2.5 px-4">Event Type</th>
                        <th className="py-2.5 px-4">Summary</th>
                        <th className="py-2.5 px-4 text-right">State</th>
                      </tr>
                    </thead>
                    <tbody className="text-[12px]">
                      {scopedEvents.map((ev) => (
                        <tr
                          key={ev.id}
                          onClick={() => setSelectedEventId(ev.id)}
                          className="border-b last:border-b-0 cursor-pointer transition-colors"
                          style={{
                            borderColor: "var(--border-subtle)",
                            backgroundColor:
                              activeEvent?.id === ev.id ? "var(--bg-hover)" : "transparent",
                          }}
                        >
                          <td
                            className="py-2.5 px-4 font-mono text-[11px] tabular whitespace-nowrap"
                            style={{ color: "var(--text-secondary)" }}
                          >
                            {formatTime(ev.created_at)}
                          </td>
                          <td className="py-2.5 px-4">
                            <SeverityBadge severity={ev.severity} />
                          </td>
                          <td className="py-2.5 px-4 font-mono text-[11px]" style={{ color: "var(--wazuh-blue)" }}>
                            {ev.event_type}
                          </td>
                          <td className="py-2.5 px-4 font-medium truncate max-w-[300px]">
                            {ev.title}
                          </td>
                          <td
                            className="py-2.5 px-4 text-right whitespace-nowrap"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {ev.acknowledged ? (
                              <span className="inline-flex items-center gap-1 text-[11px] font-mono text-[#2DD4BF]">
                                <Check size={14} weight="bold" /> ACK
                              </span>
                            ) : hasPerm("events:acknowledge") ? (
                              <button
                                type="button"
                                onClick={() => void handleAckEvent(ev.id)}
                                className="h-7 px-3 text-[11px] font-mono btn-gradient-secondary cursor-pointer"
                              >
                                Ack
                              </button>
                            ) : (
                              <span className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
                                NEW
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                      {scopedEvents.length === 0 && (
                        <tr>
                          <td
                            colSpan={5}
                            className="py-8 text-center text-[12px] font-mono"
                            style={{ color: "var(--text-muted)" }}
                          >
                            No security events match your query.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>

              <aside className="xl:col-span-4 eui-panel p-5 space-y-4 self-start">
                <div className="flex items-center justify-between border-b pb-3" style={{ borderColor: "var(--border-subtle)" }}>
                  <h2 className="text-[13px] font-semibold">Event Inspector</h2>
                  {activeEvent && <SeverityBadge severity={activeEvent.severity} />}
                </div>
                {activeEvent ? (
                  <div className="space-y-3">
                    <h3 className="text-[13px] font-semibold">{activeEvent.title}</h3>
                    <p className="text-[12px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                      {activeEvent.description || "No additional event description."}
                    </p>
                    <pre
                      className="p-3 rounded-[10px] border text-[11px] font-mono overflow-auto max-h-[260px]"
                      style={{
                        backgroundColor: "var(--bg-inset)",
                        borderColor: "var(--border-subtle)",
                      }}
                    >
                      {JSON.stringify(activeEvent.details || {}, null, 2)}
                    </pre>
                    <div className="flex gap-2">
                      {!activeEvent.acknowledged && hasPerm("events:acknowledge") && (
                        <button
                          type="button"
                          onClick={() => void handleAckEvent(activeEvent.id)}
                          className="h-8 px-3.5 text-[11px] font-medium btn-gradient-primary cursor-pointer"
                        >
                          Acknowledge
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() =>
                          setJsonInspect({
                            title: activeEvent.title,
                            subtitle: `${activeEvent.event_type} · ${formatTime(activeEvent.created_at)}`,
                            data: activeEvent,
                          })
                        }
                        className="h-8 px-3.5 text-[11px] font-medium btn-gradient-secondary cursor-pointer"
                      >
                        Full JSON
                      </button>
                    </div>
                  </div>
                ) : (
                  <p className="text-[12px] font-mono" style={{ color: "var(--text-muted)" }}>
                    Select an event row to inspect its details.
                  </p>
                )}
              </aside>
            </div>
          </div>
        )}

        {/* ================= 4. ASSETS ================= */}
        {activeTab === "assets" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-[14px] font-semibold">Assets &amp; Observed Services</h2>
                <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                  Click any host row to inspect open/closed ports and service fingerprints.
                </p>
              </div>
              {hasPerm("assets:manage") && (
                <button
                  type="button"
                  onClick={() => setShowNewAsset((v) => !v)}
                  className="h-9 px-4 text-[12px] font-medium btn-gradient-primary flex items-center gap-1.5 cursor-pointer"
                >
                  <Plus size={15} weight="bold" />
                  <span>Register Asset</span>
                </button>
              )}
            </div>

            {showNewAsset && (
              <form
                onSubmit={handleCreateAsset}
                className="eui-panel p-4 grid grid-cols-1 md:grid-cols-4 gap-3 items-end"
              >
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    IP Address
                  </label>
                  <input
                    required
                    value={assetIp}
                    onChange={(e) => setAssetIp(e.target.value)}
                    placeholder="10.0.1.15"
                    className="w-full h-9 px-3 text-[12px] font-mono eui-input"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    Hostname
                  </label>
                  <input
                    value={assetHostname}
                    onChange={(e) => setAssetHostname(e.target.value)}
                    placeholder="web-gateway-01"
                    className="w-full h-9 px-3 text-[12px] font-mono eui-input"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    MAC Address (opt)
                  </label>
                  <input
                    value={assetMac}
                    onChange={(e) => setAssetMac(e.target.value)}
                    placeholder="AA:BB:CC:DD:EE:FF"
                    className="w-full h-9 px-3 text-[12px] font-mono eui-input"
                  />
                </div>
                <div className="flex gap-2">
                  <button
                    type="submit"
                    className="flex-1 h-9 text-[12px] font-medium btn-gradient-primary cursor-pointer"
                  >
                    Save
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowNewAsset(false)}
                    className="h-9 px-3.5 text-[12px] btn-gradient-secondary cursor-pointer"
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}

            <section className="eui-panel overflow-hidden">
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
                      <th className="py-2.5 px-4">IP Address</th>
                      <th className="py-2.5 px-4">Device / OS</th>
                      <th className="py-2.5 px-4">MAC &amp; Vendor</th>
                      <th className="py-2.5 px-4">Open Services</th>
                      <th className="py-2.5 px-4">Status</th>
                    </tr>
                  </thead>
                  <tbody className="text-[12px]">
                    {filteredAssets.map((a) => {
                      const openPorts = (a.ports || []).filter(
                        (p) => p.state.toLowerCase() === "open"
                      );
                      const resolvedVendor = a.mac_address
                        ? vendorMap[a.mac_address] || lookupMacVendor(a.mac_address)
                        : null;
                      const profile = inferDeviceProfile(a.ports, resolvedVendor);
                      return (
                        <tr
                          key={a.id}
                          onClick={() => setInspectedAsset(a)}
                          className="border-b last:border-b-0 cursor-pointer hover:bg-[var(--bg-hover)]"
                          style={{ borderColor: "var(--border-subtle)" }}
                        >
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            <div
                              className="font-mono font-semibold tabular"
                              style={{ color: "var(--wazuh-blue)" }}
                            >
                              {a.ip_address}
                            </div>
                            {a.hostname && (
                              <div className="text-[10px] font-mono" style={{ color: "var(--text-muted)" }}>
                                {a.hostname}
                              </div>
                            )}
                          </td>
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            <div className="text-[12px] font-semibold">{profile.deviceType}</div>
                            <div className="text-[10px] font-mono" style={{ color: "var(--text-muted)" }}>
                              {profile.osHint}
                            </div>
                          </td>
                          <td className="py-2.5 px-4 font-mono whitespace-nowrap">
                            <div className="text-[11px] tabular">{a.mac_address || "Run ARP sync"}</div>
                            <div className="text-[10px] text-[#22B3FF]">
                              {resolvedVendor || (a.mac_address ? "Resolving..." : "—")}
                            </div>
                          </td>
                          <td className="py-2.5 px-4">
                            {openPorts.length === 0 ? (
                              <span className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
                                0 open ({(a.ports || []).length} checked)
                              </span>
                            ) : (
                              <div className="flex flex-wrap gap-1.5">
                                {openPorts.slice(0, 4).map((p) => (
                                  <span
                                    key={p.id}
                                    className="px-2 py-0.5 text-[10px] font-mono rounded-full border text-[#2DD4BF] border-[#2DD4BF]/40 bg-[#2DD4BF]/10 tabular"
                                  >
                                    {p.port}/{p.service_name || "tcp"}
                                  </span>
                                ))}
                                {openPorts.length > 4 && (
                                  <span className="text-[10px] font-mono" style={{ color: "var(--text-muted)" }}>
                                    +{openPorts.length - 4} more
                                  </span>
                                )}
                              </div>
                            )}
                          </td>
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            <div className="flex items-center justify-between gap-2">
                              <div>
                                <StatusBadge status={a.status} />
                                <div className="text-[10px] font-mono mt-0.5 tabular" style={{ color: "var(--text-muted)" }}>
                                  {formatTime(a.last_seen)}
                                </div>
                              </div>
                              {hasPerm("assets:manage") && (
                                <button
                                  type="button"
                                  title="Delete Asset"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void handleDeleteAsset(a);
                                  }}
                                  className="w-7 h-7 rounded-full btn-gradient-danger flex items-center justify-center cursor-pointer shrink-0"
                                >
                                  <Trash size={13} weight="duotone" />
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                    {filteredAssets.length === 0 && (
                      <tr>
                        <td
                          colSpan={5}
                          className="py-8 text-center text-[12px] font-mono"
                          style={{ color: "var(--text-muted)" }}
                        >
                          No assets discovered on this network yet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}

        {/* ================= 5. DISCOVERY SCANS ================= */}
        {activeTab === "scans" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-[14px] font-semibold">Network Discovery &amp; Scanner Queue</h2>
                <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                  Dispatch TCP Connect, Nmap service detection, or Scapy SYN scans.
                </p>
              </div>
              {hasPerm("networks:manage") && (
                <button
                  type="button"
                  onClick={() => setShowNewNetwork((v) => !v)}
                  className="h-9 px-4 text-[12px] font-medium btn-gradient-secondary flex items-center gap-1.5 cursor-pointer"
                >
                  <Plus size={15} weight="bold" />
                  <span>Add Target Network</span>
                </button>
              )}
            </div>

            {showNewNetwork && (
              <form
                onSubmit={handleCreateNetwork}
                className="eui-panel p-4 grid grid-cols-1 md:grid-cols-4 gap-3 items-end"
              >
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    Network Name
                  </label>
                  <input
                    required
                    value={netName}
                    onChange={(e) => setNetName(e.target.value)}
                    placeholder="Localhost Lab"
                    className="w-full h-9 px-3 text-[12px] eui-input"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    CIDR Range
                  </label>
                  <input
                    required
                    value={netCidr}
                    onChange={(e) => setNetCidr(e.target.value)}
                    placeholder="127.0.0.1/32 or 192.168.1.0/24"
                    className="w-full h-9 px-3 text-[12px] font-mono eui-input"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    Description
                  </label>
                  <input
                    value={netDesc}
                    onChange={(e) => setNetDesc(e.target.value)}
                    placeholder="Production DMZ"
                    className="w-full h-9 px-3 text-[12px] eui-input"
                  />
                </div>
                <div className="flex gap-2">
                  <button
                    type="submit"
                    className="flex-1 h-9 text-[12px] font-medium btn-gradient-primary cursor-pointer"
                  >
                    Create
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowNewNetwork(false)}
                    className="h-9 px-3.5 text-[12px] btn-gradient-secondary cursor-pointer"
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}

            {hasPerm("scans:create") && (
              <form onSubmit={handleLaunchScan} className="eui-panel p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[13px] font-semibold">Launch Discovery Scan</span>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(
                      [
                        { id: "top_20", label: "Top 20 (Fast)" },
                        { id: "top_100", label: "Top 100 (Nmap)" },
                        { id: "top_1000", label: "Top 1000 (Nmap)" },
                        { id: "all", label: "All 1–65535 (Nmap)" },
                        { id: "custom", label: "Custom / Range" },
                      ] as const
                    ).map((prof) => (
                      <button
                        key={prof.id}
                        type="button"
                        onClick={() => {
                          setScanPortProfile(prof.id);
                          if (prof.id === "top_100" || prof.id === "top_1000" || prof.id === "all") {
                            setScanEngine("nmap");
                          }
                          if (prof.id === "top_20") {
                            setScanPortsText("21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 6379, 8080");
                          }
                        }}
                        className={`h-7 px-3 text-[10px] font-mono cursor-pointer ${
                          scanPortProfile === prof.id ? "btn-gradient-primary" : "btn-gradient-secondary"
                        }`}
                      >
                        {prof.label}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
                  <div className="md:col-span-3">
                    <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                      Scanner Engine
                    </label>
                    <select
                      value={scanEngine}
                      onChange={(e) => setScanEngine(e.target.value)}
                      className="w-full h-10 px-3 text-[12px] font-mono eui-input"
                    >
                      {(engines.length > 0
                        ? engines
                        : [
                            { name: "tcp_connect", available: true, description: "TCP Connect" },
                            { name: "nmap", available: true, description: "Nmap -sV" },
                            { name: "scapy", available: true, description: "Scapy SYN" },
                          ]
                      ).map((eng) => (
                        <option key={eng.name} value={eng.name} disabled={!eng.available}>
                          {eng.name} {!eng.available ? "(unavailable)" : ""}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="md:col-span-7">
                    <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                      Target TCP Ports (supports ranges like 8000-8080)
                    </label>
                    <input
                      disabled={scanPortProfile === "all" || scanPortProfile === "top_1000" || scanPortProfile === "top_100"}
                      value={
                        scanPortProfile === "all"
                          ? "All 65,535 TCP Ports (nmap -p- -T4 --open)"
                          : scanPortProfile === "top_1000"
                            ? "Top 1,000 Common Ports (nmap --top-ports 1000)"
                            : scanPortProfile === "top_100"
                              ? "Top 100 Common Ports (nmap --top-ports 100)"
                              : scanPortsText
                      }
                      onChange={(e) => {
                        setScanPortProfile("custom");
                        setScanPortsText(e.target.value);
                      }}
                      className="w-full h-10 px-3 text-[12px] font-mono eui-input disabled:opacity-70"
                    />
                  </div>
                  <div className="md:col-span-2">
                    <button
                      type="submit"
                      disabled={launchingScan || !selectedNetworkId}
                      className="w-full h-10 text-[12px] font-medium btn-gradient-primary flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                      <Play size={14} weight="fill" />
                      <span>{launchingScan ? "Queuing..." : "Start Scan"}</span>
                    </button>
                  </div>
                </div>
              </form>
            )}

            {/* Continuous Auto-Scan Monitor Card */}
            {hasPerm("scans:create") && (
              <form onSubmit={handleSaveAutoScan} className="eui-panel p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-[13px] font-semibold">Continuous Auto-Scan Monitor</span>
                      <span
                        className={`px-2 py-0.5 text-[10px] font-mono uppercase rounded-full border ${
                          autoEnabled
                            ? "bg-[#2DD4BF]/15 text-[#2DD4BF] border-[#2DD4BF]/40"
                            : "bg-[#687691]/15 text-[#98A6BE] border-[#687691]/40"
                        }`}
                      >
                        {autoEnabled ? `ACTIVE · EVERY ${autoInterval}M` : "PAUSED"}
                      </span>
                    </div>
                    <p className="text-[11px] mt-0.5" style={{ color: "var(--text-secondary)" }}>
                      Automatically scans this subnet in the background to detect rogue devices or newly opened ports.
                    </p>
                  </div>
                  <div className="flex items-center gap-3 text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
                    {autoScan?.last_triggered_at && (
                      <span>Last: {formatTime(autoScan.last_triggered_at)}</span>
                    )}
                    {autoScan?.next_run_at && autoScan.enabled && (
                      <span className="text-[#22B3FF]">Next: {formatTime(autoScan.next_run_at)}</span>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
                  <div className="md:col-span-2">
                    <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                      Monitor State
                    </label>
                    <button
                      type="button"
                      onClick={() => setAutoEnabled((v) => !v)}
                      className={`w-full h-10 text-[12px] font-medium cursor-pointer ${
                        autoEnabled ? "btn-gradient-success" : "btn-gradient-secondary"
                      }`}
                    >
                      {autoEnabled ? "Enabled" : "Paused"}
                    </button>
                  </div>
                  <div className="md:col-span-2">
                    <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                      Interval
                    </label>
                    <select
                      value={autoInterval}
                      onChange={(e) => setAutoInterval(Number(e.target.value))}
                      className="w-full h-10 px-3 text-[12px] font-mono eui-input"
                    >
                      <option value={5}>Every 5 min</option>
                      <option value={15}>Every 15 min</option>
                      <option value={30}>Every 30 min</option>
                      <option value={60}>Every 60 min</option>
                    </select>
                  </div>
                  <div className="md:col-span-2">
                    <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                      Engine
                    </label>
                    <select
                      value={autoEngine}
                      onChange={(e) => setAutoEngine(e.target.value)}
                      className="w-full h-10 px-3 text-[12px] font-mono eui-input"
                    >
                      <option value="nmap">nmap</option>
                      <option value="tcp_connect">tcp_connect</option>
                      <option value="scapy">scapy</option>
                    </select>
                  </div>
                  <div className="md:col-span-4">
                    <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                      Monitored Ports
                    </label>
                    <input
                      value={autoPortsText}
                      onChange={(e) => setAutoPortsText(e.target.value)}
                      className="w-full h-10 px-3 text-[12px] font-mono eui-input"
                    />
                  </div>
                  <div className="md:col-span-2">
                    <button
                      type="submit"
                      disabled={savingAutoScan || !selectedNetworkId}
                      className="w-full h-10 text-[12px] font-medium btn-gradient-primary cursor-pointer disabled:opacity-50"
                    >
                      {savingAutoScan ? "Saving..." : "Save Schedule"}
                    </button>
                  </div>
                </div>
              </form>
            )}

            <section className="eui-panel overflow-hidden">
              <div
                className="px-4 py-3 border-b flex items-center justify-between"
                style={{ borderColor: "var(--border-subtle)" }}
              >
                <span className="text-[13px] font-semibold">Scan Queue ({scans.length})</span>
                {hasRunningScan && (
                  <span className="text-[11px] font-mono" style={{ color: "var(--wazuh-blue)" }}>
                    Live polling (3s)
                  </span>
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
                      <th className="py-2.5 px-4">Engine / Ports</th>
                      <th className="py-2.5 px-4">Status</th>
                      <th className="py-2.5 px-4">Results</th>
                      <th className="py-2.5 px-4">Created (UTC)</th>
                      <th className="py-2.5 px-4 text-right">Control</th>
                    </tr>
                  </thead>
                  <tbody className="text-[12px]">
                    {scans.map((s) => (
                      <tr
                        key={s.id}
                        className="border-b last:border-b-0 hover:bg-[var(--bg-hover)]"
                        style={{ borderColor: "var(--border-subtle)" }}
                      >
                        <td className="py-2.5 px-4">
                          <div className="font-mono font-semibold" style={{ color: "var(--wazuh-blue)" }}>
                            {s.scan_type}
                          </div>
                          <div
                            className="text-[11px] font-mono truncate max-w-[340px]"
                            style={{ color: "var(--text-muted)" }}
                          >
                            Ports: {s.ports?.join(", ") || "default"}
                          </div>
                        </td>
                        <td className="py-2.5 px-4">
                          <StatusBadge status={s.status} />
                          {s.error_message && (
                            <div className="text-[11px] font-mono text-[#FB7185] mt-1 max-w-[260px]">
                              {s.error_message}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular">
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
                          {formatTime(s.created_at)}
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          {hasPerm("scans:cancel") &&
                          (s.status === "queued" || s.status === "running") ? (
                            <button
                              type="button"
                              onClick={() => void handleCancelScan(s.id)}
                              className="h-7 px-3 text-[11px] font-mono btn-gradient-danger inline-flex items-center gap-1 cursor-pointer"
                            >
                              <StopCircle size={14} weight="duotone" />
                              <span>Cancel</span>
                            </button>
                          ) : (
                            <span style={{ color: "var(--text-muted)" }}>—</span>
                          )}
                        </td>
                      </tr>
                    ))}
                    {scans.length === 0 && (
                      <tr>
                        <td
                          colSpan={5}
                          className="py-8 text-center text-[12px] font-mono"
                          style={{ color: "var(--text-muted)" }}
                        >
                          No scans executed yet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}

        {/* ================= 5.4 SCAN HISTORY ================= */}
        {activeTab === "history" && (
          <HistoryPanel
            history={scanHistory}
            canDelete={hasPerm("scans:cancel")}
            onRefresh={() => loadCoreData()}
            onInspectJson={(title, subtitle, data) =>
              setJsonInspect({ title, subtitle, data })
            }
            onNotify={notify}
          />
        )}

        {/* ================= 5.5 ASSESSMENT & CVE ENRICHMENT ================= */}
        {activeTab === "assessment" && (
          <AssessmentPanel
            assessment={assessment}
            loading={loadingAssessment}
            onRefresh={() => {
              if (!selectedNetworkId) return;
              setLoadingAssessment(true);
              void api
                .getAssessment(selectedNetworkId)
                .then((res) => setAssessment(res))
                .catch(() => notify("err", "Failed to refresh network assessment."))
                .finally(() => setLoadingAssessment(false));
            }}
          />
        )}

        {/* ================= 5.6 NETWORK TOPOLOGY MAP ================= */}
        {activeTab === "topology" && (
          <TopologyPanel
            network={networks.find((n) => n.id === selectedNetworkId)}
            assets={assets}
            vendorMap={vendorMap}
            assessment={assessment}
            theme={theme}
            onInspectAsset={(asset) => setInspectedAsset(asset)}
          />
        )}

        {/* ================= 5.7 TECHNICAL & EXECUTIVE REPORTS ================= */}
        {activeTab === "reports" && (
          <ReportsPanel
            network={networks.find((n) => n.id === selectedNetworkId)}
            assets={assets}
            alerts={alerts}
            assessment={assessment}
          />
        )}

        {/* ================= 5.8 LIVE SIEM LOG COLLECTOR ================= */}
        {activeTab === "logs" && (
          <LogCollectorPanel
            logs={siemLogs}
            canManage={hasPerm("alerts:manage")}
            onRefresh={() => loadCoreData()}
            onInspectJson={(title, subtitle, data) =>
              setJsonInspect({ title, subtitle, data })
            }
            onNotify={notify}
          />
        )}

        {/* ================= 6. USERS & RBAC ================= */}
        {activeTab === "users" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-[14px] font-semibold">Users &amp; Role-Based Access Control</h2>
                <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                  Manage operator accounts and review role permission mappings.
                </p>
              </div>
              {hasPerm("users:manage") && (
                <button
                  type="button"
                  onClick={() => setShowNewUser((v) => !v)}
                  className="h-9 px-4 text-[12px] font-medium btn-gradient-primary flex items-center gap-1.5 cursor-pointer"
                >
                  <Plus size={15} weight="bold" />
                  <span>Create Operator</span>
                </button>
              )}
            </div>

            {showNewUser && (
              <form
                onSubmit={handleCreateUser}
                className="eui-panel p-4 grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
              >
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    Email
                  </label>
                  <input
                    required
                    type="email"
                    value={newUserEmail}
                    onChange={(e) => setNewUserEmail(e.target.value)}
                    placeholder="analyst@corp.local"
                    className="w-full h-9 px-3 text-[12px] eui-input"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    Full Name
                  </label>
                  <input
                    required
                    value={newUserFullName}
                    onChange={(e) => setNewUserFullName(e.target.value)}
                    placeholder="SOC Analyst"
                    className="w-full h-9 px-3 text-[12px] eui-input"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    Password
                  </label>
                  <input
                    required
                    type="password"
                    value={newUserPassword}
                    onChange={(e) => setNewUserPassword(e.target.value)}
                    placeholder="Min 12 chars"
                    className="w-full h-9 px-3 text-[12px] eui-input"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono mb-1" style={{ color: "var(--text-secondary)" }}>
                    Role
                  </label>
                  <select
                    value={newUserRole}
                    onChange={(e) => setNewUserRole(e.target.value)}
                    className="w-full h-9 px-3 text-[12px] font-mono eui-input"
                  >
                    <option value="admin">admin</option>
                    <option value="operator">operator</option>
                    <option value="analyst">analyst</option>
                    <option value="viewer">viewer</option>
                  </select>
                </div>
                <div className="flex gap-2">
                  <button
                    type="submit"
                    className="flex-1 h-9 text-[12px] font-medium btn-gradient-primary cursor-pointer"
                  >
                    Create
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowNewUser(false)}
                    className="h-9 px-3 text-[12px] btn-gradient-secondary cursor-pointer"
                  >
                    X
                  </button>
                </div>
              </form>
            )}

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
              <section className="xl:col-span-7 eui-panel overflow-hidden">
                <div
                  className="px-4 py-3 border-b font-semibold text-[13px]"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  Accounts ({usersList.length})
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
                        <th className="py-2.5 px-4">Operator</th>
                        <th className="py-2.5 px-4">Roles</th>
                        <th className="py-2.5 px-4">Session</th>
                        <th className="py-2.5 px-4">Account</th>
                      </tr>
                    </thead>
                    <tbody className="text-[12px]">
                      {usersList.map((u) => (
                        <tr
                          key={u.id}
                          className="border-b last:border-b-0 hover:bg-[var(--bg-hover)]"
                          style={{ borderColor: "var(--border-subtle)" }}
                        >
                          <td className="py-2.5 px-4">
                            <div className="font-medium">{u.display_name}</div>
                            <div className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
                              {u.email}
                            </div>
                          </td>
                          <td className="py-2.5 px-4">
                            <div className="flex flex-wrap gap-1">
                              {u.roles.map((r) => (
                                <span
                                  key={r}
                                  className="px-2 py-0.5 text-[10px] font-mono uppercase rounded-full border"
                                  style={{
                                    backgroundColor: "var(--wazuh-blue-bg)",
                                    borderColor: "var(--wazuh-blue)",
                                    color: "var(--wazuh-blue)",
                                  }}
                                >
                                  {r}
                                </span>
                              ))}
                            </div>
                          </td>
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            {userPresence[u.id]?.is_online ? (
                              <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 text-[10px] font-mono font-medium uppercase rounded-full border bg-[#2DD4BF]/15 text-[#2DD4BF] border-[#2DD4BF]/45">
                                <span className="w-1.5 h-1.5 rounded-full bg-[#2DD4BF]" />
                                ONLINE ({userPresence[u.id].active_sessions})
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 text-[10px] font-mono font-medium uppercase rounded-full border bg-[#687691]/15 text-[#98A6BE] border-[#687691]/35">
                                <span className="w-1.5 h-1.5 rounded-full bg-[#687691]" />
                                OFFLINE
                              </span>
                            )}
                          </td>
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            <div className="flex items-center gap-2">
                              <span
                                className={`text-[10px] font-mono uppercase ${
                                  u.is_active ? "text-[#22B3FF]" : "text-[#FB7185]"
                                }`}
                              >
                                {u.is_active ? "ENABLED" : "DISABLED"}
                              </span>
                              {hasPerm("users:manage") && u.id !== user.id && (
                                <button
                                  type="button"
                                  onClick={() => void handleToggleUserActive(u)}
                                  className="h-6 px-2.5 text-[10px] font-mono btn-gradient-secondary cursor-pointer"
                                >
                                  {u.is_active ? "Disable" : "Enable"}
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              <section className="xl:col-span-5 eui-panel overflow-hidden">
                <div
                  className="px-4 py-3 border-b font-semibold text-[13px]"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  RBAC Permission Matrix ({rolesList.length})
                </div>
                <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                  {rolesList.map((role) => (
                    <div key={role.id} className="p-3.5">
                      <div className="flex items-center justify-between mb-1.5">
                        <span className="text-[12px] font-mono font-semibold uppercase">
                          {role.name}
                        </span>
                        <span className="text-[10px] font-mono" style={{ color: "var(--text-muted)" }}>
                          {role.permissions.length} permissions
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-1">
                        {role.permissions.map((p) => (
                          <span
                            key={p}
                            className="px-2 py-0.5 text-[10px] font-mono rounded-full border"
                            style={{
                              backgroundColor: "var(--bg-inset)",
                              borderColor: "var(--border-subtle)",
                              color: "var(--text-secondary)",
                            }}
                          >
                            {p}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            </div>
          </div>
        )}

        {/* ================= 7. AUDIT TRAIL ================= */}
        {activeTab === "audit" && (
          <section className="eui-panel overflow-hidden">
            <div
              className="px-4 py-3 border-b flex items-center justify-between"
              style={{ borderColor: "var(--border-subtle)" }}
            >
              <div>
                <h2 className="text-[14px] font-semibold">Append-Only Audit Trail</h2>
                <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                  Click any audit record to inspect the raw JSON payload.
                </p>
              </div>
              <span className="text-[12px] font-mono" style={{ color: "var(--text-muted)" }}>
                {filteredAudit.length} records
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
                    <th className="py-2.5 px-4">Time (UTC)</th>
                    <th className="py-2.5 px-4">Actor ID</th>
                    <th className="py-2.5 px-4">Action</th>
                    <th className="py-2.5 px-4">Resource</th>
                    <th className="py-2.5 px-4">Outcome</th>
                    <th className="py-2.5 px-4">Source IP</th>
                  </tr>
                </thead>
                <tbody className="text-[12px]">
                  {filteredAudit.map((log) => (
                    <tr
                      key={log.id}
                      onClick={() =>
                        setJsonInspect({
                          title: log.action,
                          subtitle: `${log.actor_user_id || "system"} · ${formatTime(log.created_at)}`,
                          data: log,
                        })
                      }
                      className="border-b last:border-b-0 cursor-pointer hover:bg-[var(--bg-hover)]"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <td
                        className="py-2.5 px-4 font-mono text-[11px] tabular whitespace-nowrap"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {formatTime(log.created_at)}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px]">
                        {log.actor_user_id ? log.actor_user_id.slice(0, 8) : "system"}
                      </td>
                      <td className="py-2.5 px-4 font-mono" style={{ color: "var(--wazuh-blue)" }}>
                        {log.action}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px]" style={{ color: "var(--text-secondary)" }}>
                        {log.resource_type || "—"}
                      </td>
                      <td className="py-2.5 px-4">
                        <StatusBadge status={log.outcome} />
                      </td>
                      <td
                        className="py-2.5 px-4 font-mono text-[11px] tabular"
                        style={{ color: "var(--text-muted)" }}
                      >
                        {log.ip_address || "—"}
                      </td>
                    </tr>
                  ))}
                  {filteredAudit.length === 0 && (
                    <tr>
                      <td
                        colSpan={6}
                        className="py-8 text-center text-[12px] font-mono"
                        style={{ color: "var(--text-muted)" }}
                      >
                        No audit records found.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>

      {/* Security Onion Bottom Status Bar */}
      <footer
        className="h-8 px-5 border-t flex items-center justify-between text-[11px] font-mono"
        style={{
          backgroundColor: "var(--bg-topbar)",
          borderColor: "var(--border-subtle)",
          color: "var(--text-muted)",
        }}
      >
        <span>Version: 1.0.0</span>
        <span>NetSentry SOC Operations Platform</span>
        <span>FastAPI · PostgreSQL · Redis</span>
      </footer>

      {/* Floating Scoped NetSentry AI Assistant */}
      <AIChatWidget
        networkId={selectedNetworkId}
        networkLabel={
          networks.find((n) => n.id === selectedNetworkId)?.name || ""
        }
      />

      {/* Drawers */}
      {inspectedAsset && (
        <AssetInspectorDrawer
          asset={inspectedAsset}
          vendorMap={vendorMap}
          canManage={hasPerm("assets:manage")}
          onClose={() => setInspectedAsset(null)}
          onSave={handleUpdateAsset}
        />
      )}

      {jsonInspect && (
        <JsonDocumentDrawer
          title={jsonInspect.title}
          subtitle={jsonInspect.subtitle}
          data={jsonInspect.data}
          onClose={() => setJsonInspect(null)}
        />
      )}
    </div>
  );
};

export default App;
