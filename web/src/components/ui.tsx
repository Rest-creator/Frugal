import type { ReactNode, SelectHTMLAttributes } from "react";
import type { Severity } from "../lib/types";

export function PageHeader({
  kicker,
  title,
  description,
  action,
}: {
  kicker?: string;
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-1">
      <div className="min-w-0">
        {kicker ? (
          <div className="text-[11px] uppercase tracking-[0.08em] text-ink-faint font-medium mb-1.5">
            {kicker}
          </div>
        ) : null}
        <h1 className="font-display text-[24px] sm:text-[26px] font-semibold tracking-[-0.03em] text-ink leading-[1.15]">
          {title}
        </h1>
        {description ? (
          <p className="text-[13.5px] text-ink-dim mt-1.5 max-w-[68ch] leading-relaxed">
            {description}
          </p>
        ) : null}
      </div>
      {action ? <div className="flex flex-wrap items-center gap-2.5 shrink-0">{action}</div> : null}
    </div>
  );
}

export function MetricCard({
  label,
  value,
  subtext,
  accent,
}: {
  label: string;
  value: ReactNode;
  subtext?: ReactNode;
  accent?: "signal" | "verify" | "critical";
}) {
  const valueTone =
    accent === "signal"
      ? "text-signal"
      : accent === "verify"
        ? "text-verify"
        : accent === "critical"
          ? "text-critical"
          : "text-ink";
  return (
    <div className="rounded-2xl border border-line bg-surface p-5 shadow-sm flex flex-col justify-between gap-2 min-w-0">
      <div className="text-[12px] font-medium text-ink-dim">{label}</div>
      <div className={`text-[24px] sm:text-[26px] font-semibold tracking-[-0.03em] leading-none tabular-nums truncate ${valueTone}`}>
        {value}
      </div>
      {subtext ? <div className="text-[11.5px] font-mono text-ink-faint truncate">{subtext}</div> : null}
    </div>
  );
}

export function Panel({
  title,
  subtitle,
  action,
  children,
  className = "",
  bodyClassName = "p-6",
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={`rounded-2xl border border-line bg-surface shadow-sm overflow-hidden ${className}`}>
      {title || action ? (
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-6 py-4">
          <div className="min-w-0">
            {title ? (
              <h2 className="font-display text-[14px] font-medium text-ink tracking-[-0.015em]">
                {title}
              </h2>
            ) : null}
            {subtitle ? <p className="text-[12px] text-ink-dim mt-0.5">{subtitle}</p> : null}
          </div>
          {action ? <div className="flex flex-wrap items-center gap-2 shrink-0">{action}</div> : null}
        </header>
      ) : null}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

export function KeyValue({
  label,
  value,
  mono = true,
}: {
  label: string;
  value: ReactNode;
  mono?: boolean;
}) {
  return (
    <div className="flex items-baseline justify-between gap-6 py-2.5 border-b border-line last:border-0">
      <span className="text-ink-dim text-[12.5px] shrink-0">{label}</span>
      <span className={`text-ink text-[12.5px] text-right break-all ${mono ? "font-mono" : ""}`}>
        {value}
      </span>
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
      className="inline-block w-[3px] min-h-[18px] self-stretch rounded-full shrink-0"
      style={{ background: SEVERITY_COLOR[severity] ?? "var(--color-muted)" }}
      aria-hidden="true"
    />
  );
}

export function StatusPill({
  tone,
  dot = false,
  children,
}: {
  tone: "signal" | "verify" | "critical" | "muted";
  dot?: boolean;
  children: ReactNode;
}) {
  const tones: Record<string, string> = {
    signal: "border-signal-dim bg-signal/10 text-signal",
    verify: "border-verify-dim bg-verify/10 text-verify",
    critical: "border-critical-dim bg-critical/10 text-critical",
    muted: "border-line-strong bg-surface-raised text-ink-dim",
  };
  const dots: Record<string, string> = {
    signal: "bg-signal",
    verify: "bg-verify",
    critical: "bg-critical",
    muted: "bg-ink-faint",
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium font-mono whitespace-nowrap ${tones[tone]}`}
    >
      {dot ? <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dots[tone]}`} /> : null}
      {children}
    </span>
  );
}

export function Button({
  children,
  onClick,
  disabled,
  variant = "default",
  size = "md",
  type = "button",
  className = "",
  title,
}: {
  children: ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  variant?: "default" | "primary" | "accent" | "ghost" | "danger";
  size?: "sm" | "md";
  type?: "button" | "submit";
  className?: string;
  title?: string;
}) {
  const sizes: Record<string, string> = {
    sm: "px-2.5 py-1 text-[11.5px] rounded-lg",
    md: "px-3.5 py-2 text-[12.5px] rounded-xl",
  };
  const variants: Record<string, string> = {
    default:
      "border border-line-strong bg-surface-raised text-ink hover:bg-surface-hover hover:border-white/20",
    primary: "border border-transparent bg-ink text-bg hover:bg-white",
    accent: "border border-transparent bg-signal text-bg hover:brightness-110",
    ghost: "border border-transparent text-ink-dim hover:text-ink hover:bg-surface-raised",
    danger: "border border-critical-dim bg-critical/10 text-critical hover:bg-critical/20",
  };
  return (
    <button
      type={type}
      title={title}
      className={`inline-flex items-center justify-center gap-1.5 font-medium transition-all duration-150 active:scale-[0.98] whitespace-nowrap shrink-0 disabled:opacity-40 disabled:cursor-not-allowed disabled:active:scale-100 ${sizes[size]} ${variants[variant]} ${className}`}
      onClick={onClick}
      disabled={disabled}
    >
      {children}
    </button>
  );
}

export function TextInput(props: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      {...props}
      className={`w-full rounded-xl border border-line-strong bg-bg px-3.5 py-2 text-[13px] font-mono text-ink placeholder:text-ink-faint focus:border-white/30 transition-colors ${props.className ?? ""}`}
    />
  );
}

export function SelectInput(props: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      {...props}
      className={`rounded-xl border border-line-strong bg-bg px-3 py-2 text-[12.5px] font-mono text-ink focus:border-white/30 transition-colors ${props.className ?? ""}`}
    />
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <p className="text-ink-dim text-[13px] py-10 px-4 text-center">{children}</p>;
}
