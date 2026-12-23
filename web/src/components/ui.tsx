import type { ReactNode } from "react";
import type { Severity } from "../lib/types";

export function Panel({ title, action, children }: { title?: ReactNode; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="border border-line bg-surface rounded-sm">
      {title ? (
        <header className="flex items-center justify-between border-b border-line px-4 py-2.5">
          <h2 className="font-display text-[13px] font-medium text-ink tracking-tight">{title}</h2>
          {action}
        </header>
      ) : null}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function KeyValue({ label, value, mono = true }: { label: string; value: ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-1.5 border-b border-line/60 last:border-0">
      <span className="text-ink-dim text-[12.5px]">{label}</span>
      <span className={`text-ink text-[12.5px] text-right ${mono ? "font-mono" : ""}`}>{value}</span>
    </div>
  );
}

const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "var(--color-critical)",
  high: "var(--color-critical)",
  medium: "var(--color-caution)",
  low: "var(--color-muted)",
  info: "var(--color-muted)",
};

export function SeverityBar({ severity }: { severity: Severity }) {
  return (
    <span
      className="inline-block w-[3px] self-stretch rounded-full shrink-0"
      style={{ background: SEVERITY_COLOR[severity] ?? "var(--color-muted)" }}
      aria-hidden="true"
    />
  );
}

export function StatusPill({
  tone,
  children,
}: {
  tone: "signal" | "verify" | "critical" | "muted";
  children: ReactNode;
}) {
  const tones: Record<string, string> = {
    signal: "border-signal-dim text-signal",
    verify: "border-verify-dim text-verify",
    critical: "border-critical-dim text-critical",
    muted: "border-line-strong text-ink-dim",
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11.5px] font-mono ${tones[tone]}`}
    >
      {children}
    </span>
  );
}

export function Button({
  children,
  onClick,
  disabled,
  variant = "default",
  type = "button",
}: {
  children: ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  variant?: "default" | "primary" | "danger";
  type?: "button" | "submit";
}) {
  const base =
    "px-3 py-1.5 text-[12.5px] rounded-sm border transition-colors whitespace-nowrap shrink-0 disabled:opacity-40 disabled:cursor-not-allowed";
  const variants: Record<string, string> = {
    default: "border-line-strong text-ink hover:border-ink-dim bg-surface-raised",
    primary: "border-signal-dim text-signal hover:bg-signal/10 bg-surface-raised",
    danger: "border-critical-dim text-critical hover:bg-critical/10 bg-surface-raised",
  };
  return (
    <button type={type} className={`${base} ${variants[variant]}`} onClick={onClick} disabled={disabled}>
      {children}
    </button>
  );
}

export function TextInput(props: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      {...props}
      className={`w-full rounded-sm border border-line-strong bg-bg px-2.5 py-1.5 text-[12.5px] font-mono text-ink placeholder:text-ink-faint focus:border-signal-dim ${props.className ?? ""}`}
    />
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <p className="text-ink-dim text-[12.5px] py-6 text-center">{children}</p>;
}
