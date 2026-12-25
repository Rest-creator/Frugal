interface IconProps {
  className?: string;
}

const baseProps = {
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 1.5,
  strokeLinecap: "round" as const,
  strokeLinejoin: "round" as const,
  viewBox: "0 0 24 24",
  "aria-hidden": true,
};

export function FrugalMark({ className = "w-5 h-5" }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
      <rect x="2.5" y="2.5" width="19" height="19" rx="5.5" stroke="currentColor" strokeWidth="1.5" />
      <path d="M8.5 16.5V7.5H15.5" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M8.5 12H13.5" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" />
      <circle cx="15.75" cy="15.75" r="1.5" fill="var(--color-signal)" />
    </svg>
  );
}

export function ShieldIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M12 3l7 3v5.5c0 4.5-3 7.9-7 9.5-4-1.6-7-5-7-9.5V6l7-3z" />
      <path d="M9.5 12l1.8 1.8 3.4-3.6" />
    </svg>
  );
}

export function WrenchIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 0 5.4-5.4l-2.3 2.3-2.4-2.4 1.7-2.9z" />
    </svg>
  );
}

export function RadarIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <circle cx="12" cy="12" r="8.5" />
      <circle cx="12" cy="12" r="4.5" />
      <path d="M12 12l5.5-5.5" />
      <circle cx="12" cy="12" r="1" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function NetworkIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <circle cx="6" cy="12" r="2.25" />
      <circle cx="18" cy="6.5" r="2.25" />
      <circle cx="18" cy="17.5" r="2.25" />
      <path d="M8.1 11l7.8-3.6M8.1 13l7.8 3.6" />
    </svg>
  );
}

export function SparklesIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M12 3.5l1.6 4.4 4.4 1.6-4.4 1.6L12 15.5l-1.6-4.4L6 9.5l4.4-1.6L12 3.5z" />
      <path d="M18.5 15l.7 1.8 1.8.7-1.8.7-.7 1.8-.7-1.8-1.8-.7 1.8-.7.7-1.8z" />
    </svg>
  );
}

export function FileCheckIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M14 3.5H7.5A2 2 0 0 0 5.5 5.5v13a2 2 0 0 0 2 2h9a2 2 0 0 0 2-2V8L14 3.5z" />
      <path d="M14 3.5V8h4.5" />
      <path d="M9.5 14l1.8 1.8 3.4-3.6" />
    </svg>
  );
}

export function LayersIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M12 4L3.5 8.5 12 13l8.5-4.5L12 4z" />
      <path d="M3.5 12.5L12 17l8.5-4.5" />
      <path d="M3.5 16.5L12 21l8.5-4.5" />
    </svg>
  );
}

export function RocketIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M14 4.5c3-.8 5.2-.5 5.5-.2.3.3.6 2.5-.2 5.5-.9 3.4-3.3 5.8-6.3 7.2L8 12c1.4-3 3.8-5.4 6-7.5z" />
      <path d="M8 12l-3.5 1.5L7 16l2.5-1.5" />
      <path d="M12 16l-1.5 3.5L8 17l1.5-2.5" />
      <circle cx="14.5" cy="9.5" r="1.25" />
    </svg>
  );
}

export function TerminalIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <rect x="3.5" y="4.5" width="17" height="15" rx="2.5" />
      <path d="M7.5 10l2.5 2.5-2.5 2.5" />
      <path d="M12.5 15h4" />
    </svg>
  );
}

export function CopyIcon({ className = "w-3.5 h-3.5" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <rect x="9" y="9" width="11" height="11" rx="2" />
      <path d="M6 15H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v1" />
    </svg>
  );
}

export function CheckIcon({ className = "w-3.5 h-3.5" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M5 12.5l4.2 4.2L19 7" />
    </svg>
  );
}

export function LockIcon({ className = "w-3 h-3" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <rect x="5" y="11" width="14" height="9.5" rx="2" />
      <path d="M8 11V7.5a4 4 0 0 1 8 0V11" />
    </svg>
  );
}

export function MenuIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M4 7h16M4 12h16M4 17h16" />
    </svg>
  );
}

export function CloseIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M6 6l12 12M18 6L6 18" />
    </svg>
  );
}

export function ChevronRightIcon({ className = "w-3.5 h-3.5" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M9 6l6 6-6 6" />
    </svg>
  );
}

export function RefreshIcon({ className = "w-3.5 h-3.5" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M20 11a8 8 0 1 0-2.3 5.7" />
      <path d="M20 5v6h-6" />
    </svg>
  );
}

export function ArrowUpRightIcon({ className = "w-3.5 h-3.5" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M7 17L17 7M9 7h8v8" />
    </svg>
  );
}

export function AlertIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M12 4L3.5 19h17L12 4z" />
      <path d="M12 10v4M12 16.8v.2" />
    </svg>
  );
}

export function BarChartIcon({ className = "w-4 h-4" }: IconProps) {
  return (
    <svg {...baseProps} className={className}>
      <path d="M5 19v-8M12 19V5M19 19v-5M3 19h18" />
    </svg>
  );
}
