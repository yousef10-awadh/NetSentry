import React, { useState } from "react";
import { LockKey, WarningCircle } from "@phosphor-icons/react";
import { api } from "../api/client";
import { NetSentryLogo } from "./NetSentryLogo";

interface LoginViewProps {
  onSuccess: () => Promise<void>;
}

export const LoginView: React.FC<LoginViewProps> = ({ onSuccess }) => {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email.trim() || !password) {
      setError("Please enter your email address and password.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await api.login(email.trim(), password);
      await onSuccess();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      data-theme="dark"
      className="min-h-screen flex flex-col justify-between"
      style={{ backgroundColor: "var(--bg-page)", color: "var(--text-primary)" }}
    >
      <header
        className="h-12 px-6 flex items-center justify-between border-b"
        style={{ backgroundColor: "var(--bg-topbar)", borderColor: "var(--border-subtle)" }}
      >
        <div className="flex items-center gap-2.5">
          <NetSentryLogo size={26} />
          <span className="font-bold tracking-wide text-[15px]">NetSentry</span>
          <span
            className="text-[11px] font-mono pl-2.5 border-l"
            style={{ color: "var(--text-muted)", borderColor: "var(--border-subtle)" }}
          >
            Security Operations Console
          </span>
        </div>
        <span className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
          Version: 1.0.0
        </span>
      </header>

      <main className="flex-1 flex items-center justify-center px-4 py-10">
        <div className="w-full max-w-[400px] eui-panel overflow-hidden">
          <div className="px-6 py-5 border-b" style={{ borderColor: "var(--border-subtle)" }}>
            <div className="flex items-center gap-2.5 mb-2">
              <NetSentryLogo size={34} />
              <span className="text-[17px] font-bold tracking-wide">NetSentry</span>
            </div>
            <h1 className="text-[14px] font-semibold">Analyst Authentication</h1>
            <p className="text-[12px] mt-1" style={{ color: "var(--text-secondary)" }}>
              Sign in with your authorized email and password to access SOC telemetry.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="p-6 space-y-4">
            {error && (
              <div className="flex items-start gap-2 px-3.5 py-2.5 rounded-[12px] bg-[#F43F5E]/15 border border-[#F43F5E]/50 text-[#FB7185] text-[12px]">
                <WarningCircle size={18} weight="duotone" className="shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <div>
              <label
                htmlFor="login-email"
                className="block text-[12px] font-medium mb-1.5"
                style={{ color: "var(--text-secondary)" }}
              >
                Email Address
              </label>
              <input
                id="login-email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@netsentry.local"
                className="w-full h-10 px-3.5 text-[13px] eui-input"
              />
            </div>

            <div>
              <label
                htmlFor="login-password"
                className="block text-[12px] font-medium mb-1.5"
                style={{ color: "var(--text-secondary)" }}
              >
                Password
              </label>
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                className="w-full h-10 px-3.5 text-[13px] eui-input"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full h-10 font-medium text-[13px] btn-gradient-primary disabled:opacity-50 flex items-center justify-center gap-2 cursor-pointer"
            >
              <LockKey size={17} weight="duotone" />
              <span>{submitting ? "Signing in..." : "Sign In"}</span>
            </button>
          </form>

          <div
            className="px-6 py-3 border-t flex items-center justify-between text-[11px] font-mono"
            style={{
              backgroundColor: "var(--bg-inset)",
              borderColor: "var(--border-subtle)",
              color: "var(--text-muted)",
            }}
          >
            <span>Argon2id · HttpOnly Rotation</span>
            <span>RBAC Enforced</span>
          </div>
        </div>
      </main>

      <footer
        className="h-9 px-6 border-t flex items-center justify-between text-[11px]"
        style={{
          backgroundColor: "var(--bg-topbar)",
          borderColor: "var(--border-subtle)",
          color: "var(--text-muted)",
        }}
      >
        <span>Version: 1.0.0</span>
        <span>NetSentry Security Operations Platform</span>
        <span className="font-mono">/api/v1</span>
      </footer>
    </div>
  );
};
