import React, { useState } from "react";
import { MoonStars, SignOut, SunDim } from "@phosphor-icons/react";
import { NetSentryLogo } from "./NetSentryLogo";

export interface SidebarNavItem {
  id: string;
  label: string;
  icon: React.ReactNode;
  badge?: number;
  group: "core" | "ops" | "gov";
}

interface HoverSidebarProps {
  items: SidebarNavItem[];
  activeId: string;
  onSelect: (id: string) => void;
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onLogout: () => void;
  userLabel: string;
}

export const HoverSidebar: React.FC<HoverSidebarProps> = ({
  items,
  activeId,
  onSelect,
  theme,
  onToggleTheme,
  onLogout,
  userLabel,
}) => {
  const [expanded, setExpanded] = useState(false);

  const coreItems = items.filter((i) => i.group === "core");
  const opsItems = items.filter((i) => i.group === "ops");
  const govItems = items.filter((i) => i.group === "gov");

  const renderItem = (item: SidebarNavItem) => {
    const active = item.id === activeId;
    return (
      <button
        key={item.id}
        type="button"
        onClick={() => onSelect(item.id)}
        title={!expanded ? item.label : undefined}
        className={`relative w-full h-9 flex items-center rounded-full transition-all duration-300 cursor-pointer group ${
          active ? "sidebar-pill-active" : "sidebar-pill-idle"
        }`}
        style={{
          paddingLeft: "11px",
          paddingRight: expanded ? "12px" : "11px",
        }}
      >
        {active && <span aria-hidden="true" className="sidebar-edge-indicator" />}

        <span
          className="w-5 h-5 shrink-0 flex items-center justify-center transition-colors duration-200"
          style={{
            color: active ? "var(--wazuh-blue)" : "var(--text-secondary)",
          }}
        >
          {item.icon}
        </span>

        <span
          className={`ml-3 text-[13px] whitespace-nowrap overflow-hidden transition-all duration-300 ${
            expanded
              ? "opacity-100 translate-x-0 max-w-[140px]"
              : "opacity-0 -translate-x-2 max-w-0 pointer-events-none"
          }`}
          style={{
            color: active ? "var(--text-primary)" : "var(--text-secondary)",
            fontWeight: active ? 500 : 400,
          }}
        >
          {item.label}
        </span>

        {item.badge !== undefined && (
          <span
            className={`ml-auto px-2 py-0.5 text-[10px] font-mono tabular rounded-full border transition-all duration-300 ${
              expanded
                ? "opacity-100 scale-100"
                : "opacity-0 scale-75 pointer-events-none w-0 px-0 border-0 overflow-hidden"
            }`}
            style={{
              backgroundColor: "var(--bg-inset)",
              borderColor: "var(--border-strong)",
              color: "var(--text-secondary)",
            }}
          >
            {item.badge}
          </span>
        )}
      </button>
    );
  };

  return (
    <aside
      onMouseEnter={() => setExpanded(true)}
      onMouseLeave={() => setExpanded(false)}
      className="fixed left-3 top-3 bottom-3 z-40 flex flex-col justify-between py-3 px-3 rounded-[24px] border overflow-hidden select-none sidebar-shell"
      style={{
        width: expanded ? "236px" : "68px",
        transition: "width 320ms cubic-bezier(0.22, 1, 0.36, 1), box-shadow 320ms ease",
        boxShadow: expanded
          ? theme === "dark"
            ? "0 20px 48px rgba(2, 6, 18, 0.72)"
            : "0 14px 32px rgba(15, 23, 42, 0.14)"
          : theme === "dark"
            ? "0 10px 28px rgba(2, 6, 18, 0.48)"
            : "0 4px 16px rgba(15, 23, 42, 0.08)",
      }}
    >
      <div className="flex flex-col flex-1 min-h-0 overflow-y-auto overflow-x-hidden">
        <div className="h-10 flex items-center pl-[7px] mb-2">
          <NetSentryLogo size={28} className="shrink-0" />
          <span
            className={`ml-2.5 font-bold tracking-wide text-[14px] whitespace-nowrap overflow-hidden transition-all duration-300 ${
              expanded
                ? "opacity-100 translate-x-0 max-w-[150px]"
                : "opacity-0 -translate-x-2 max-w-0 pointer-events-none"
            }`}
            style={{ color: "var(--text-primary)" }}
          >
            NetSentry
          </span>
        </div>

        <div className="sidebar-divider my-2" />
        <div className="space-y-1">{coreItems.map(renderItem)}</div>
        <div className="sidebar-divider my-1.5" />
        <div className="space-y-1">{opsItems.map(renderItem)}</div>
      </div>

      <div className="flex flex-col shrink-0">
        <div className="sidebar-divider my-1.5" />
        <div className="space-y-1">{govItems.map(renderItem)}</div>
        <div className="sidebar-divider my-1.5" />

        <div className="space-y-1">
          <button
            type="button"
            onClick={onToggleTheme}
            title={!expanded ? (theme === "dark" ? "Light Mode" : "Dark Mode") : undefined}
            className="w-full h-9 flex items-center rounded-full sidebar-pill-idle transition-all duration-200 cursor-pointer"
            style={{ paddingLeft: "11px", paddingRight: "11px" }}
          >
            <span
              className="w-5 h-5 shrink-0 flex items-center justify-center"
              style={{ color: "var(--text-secondary)" }}
            >
              {theme === "dark" ? (
                <SunDim size={19} weight="duotone" />
              ) : (
                <MoonStars size={19} weight="duotone" />
              )}
            </span>
            <span
              className={`ml-3 text-[12px] whitespace-nowrap overflow-hidden transition-all duration-300 ${
                expanded
                  ? "opacity-100 translate-x-0 max-w-[140px]"
                  : "opacity-0 -translate-x-2 max-w-0 pointer-events-none"
              }`}
              style={{ color: "var(--text-secondary)" }}
            >
              {theme === "dark" ? "Light Theme" : "Dark Theme"}
            </span>
          </button>

          <button
            type="button"
            onClick={onLogout}
            title={!expanded ? `Sign Out (${userLabel})` : undefined}
            className="w-full h-9 flex items-center rounded-full sidebar-pill-idle transition-all duration-200 cursor-pointer"
            style={{ paddingLeft: "11px", paddingRight: "11px" }}
          >
            <span className="w-5 h-5 shrink-0 flex items-center justify-center text-[#FB7185]">
              <SignOut size={19} weight="duotone" />
            </span>
            <span
              className={`ml-3 text-[12px] whitespace-nowrap overflow-hidden transition-all duration-300 text-[#FB7185] ${
                expanded
                  ? "opacity-100 translate-x-0 max-w-[140px]"
                  : "opacity-0 -translate-x-2 max-w-0 pointer-events-none"
              }`}
            >
              Sign Out
            </span>
          </button>
        </div>
      </div>
    </aside>
  );
};
