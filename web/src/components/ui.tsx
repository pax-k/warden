import { Link } from "@tanstack/react-router";
import clsx from "clsx";
import { Loader2, ShieldOff } from "lucide-react";
import type { ButtonHTMLAttributes, HTMLAttributes, ReactNode } from "react";
import { useNow } from "../api/queries";
import type { ActionStatus, IncidentState, Severity } from "../api/types";
import { fullTime, relativeTime } from "../lib/format";

export const cn = clsx;

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "default" | "primary" | "danger" | "ghost";
  size?: "sm" | "md";
  busy?: boolean;
};

export function Button({
  variant = "default",
  size = "md",
  busy,
  className,
  children,
  disabled,
  ...rest
}: ButtonProps) {
  return (
    <button
      type="button"
      disabled={disabled || busy}
      className={cn(
        "inline-flex items-center justify-center gap-1.5 rounded-md border font-medium whitespace-nowrap transition-colors",
        "disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer",
        size === "sm" ? "h-6 px-2 text-xs" : "h-8 px-3 text-[13px]",
        variant === "default" && "border-line-strong bg-raised hover:bg-line text-fg",
        variant === "primary" && "border-accent/40 bg-accent/15 text-accent hover:bg-accent/25",
        variant === "danger" && "border-bad/40 bg-bad/10 text-bad hover:bg-bad/20",
        variant === "ghost" && "border-transparent text-muted hover:text-fg hover:bg-raised",
        className,
      )}
      {...rest}
    >
      {busy && <Loader2 className="size-3.5 animate-spin" />}
      {children}
    </button>
  );
}

export function Panel({
  title,
  actions,
  children,
  className,
  bodyClassName,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={cn("flex min-h-0 flex-col rounded-lg border border-line bg-panel", className)}>
      {(title || actions) && (
        <header className="flex h-9 shrink-0 items-center justify-between gap-2 border-b border-line px-3">
          <h2 className="text-xs font-semibold tracking-wide text-muted uppercase">{title}</h2>
          <div className="flex items-center gap-2">{actions}</div>
        </header>
      )}
      <div className={cn("min-h-0 flex-1", bodyClassName)}>{children}</div>
    </section>
  );
}

const sevClass: Record<Severity, string> = {
  info: "text-sev-info border-sev-info/40 bg-sev-info/10",
  low: "text-sev-low border-sev-low/40 bg-sev-low/10",
  medium: "text-sev-medium border-sev-medium/40 bg-sev-medium/10",
  high: "text-sev-high border-sev-high/40 bg-sev-high/10",
  critical: "text-sev-critical border-sev-critical/50 bg-sev-critical/15",
};

export function Badge({ className, ...rest }: HTMLAttributes<HTMLSpanElement>) {
  return (
    <span
      className={cn(
        "inline-flex h-[18px] items-center rounded border px-1.5 text-[11px] leading-none font-medium whitespace-nowrap",
        className,
      )}
      {...rest}
    />
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <Badge className={sevClass[severity]}>{severity}</Badge>;
}

const statusClass: Record<ActionStatus | IncidentState, string> = {
  pending: "text-warn border-warn/40 bg-warn/10",
  applied: "text-bad border-bad/40 bg-bad/10",
  dryrun: "text-sev-low border-sev-low/40 bg-sev-low/10",
  denied: "text-muted border-line-strong bg-raised",
  rejected: "text-muted border-line-strong bg-raised",
  reverted: "text-muted border-line-strong bg-raised",
  expired: "text-faint border-line bg-transparent",
  failed: "text-bad border-bad/60 bg-bad/20",
  open: "text-warn border-warn/40 bg-warn/10",
  actioned: "text-ok border-ok/40 bg-ok/10",
  closed: "text-faint border-line bg-transparent",
};

const statusLabel: Partial<Record<ActionStatus | IncidentState, string>> = {
  applied: "blocked",
  dryrun: "dry run",
};

export function StatusBadge({ status }: { status: ActionStatus | IncidentState }) {
  return <Badge className={statusClass[status]}>{statusLabel[status] ?? status}</Badge>;
}

/** An address that links to its page. Never rendered as HTML: log-derived. */
export function IpChip({ addr, className }: { addr: string; className?: string }) {
  return (
    <Link
      to="/ips/$addr"
      params={{ addr }}
      className={cn("mono rounded px-1 text-[12px] text-fg hover:bg-raised hover:text-accent", className)}
      onClick={(e) => e.stopPropagation()}
    >
      {addr}
    </Link>
  );
}

export function TimeAgo({ time, className }: { time: string; className?: string }) {
  const now = useNow();
  return (
    <time
      dateTime={time}
      title={fullTime(time)}
      className={cn("tnum whitespace-nowrap text-muted", className)}
    >
      {relativeTime(time, now)}
    </time>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="mono inline-flex h-[18px] min-w-[18px] items-center justify-center rounded border border-line-strong bg-raised px-1 text-[10px] text-muted">
      {children}
    </kbd>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 p-6 text-muted" role="status">
      <Loader2 className="size-4 animate-spin" />
      {label}…
    </div>
  );
}

export function Empty({ title, children, icon }: { title: string; children?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 px-6 py-10 text-center">
      <div className="mb-1 text-faint">{icon ?? <ShieldOff className="size-6" />}</div>
      <div className="font-medium text-fg">{title}</div>
      {children && <div className="max-w-sm text-muted">{children}</div>}
    </div>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  const msg = error instanceof Error ? error.message : String(error);
  return (
    <div role="alert" className="m-3 rounded-md border border-bad/40 bg-bad/10 px-3 py-2 text-bad">
      {msg}
    </div>
  );
}

export function Stat({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: "warn" | "bad" | "ok";
}) {
  return (
    <div className="rounded-lg border border-line bg-panel px-3 py-2.5">
      <div className="text-[11px] font-medium tracking-wide text-muted uppercase">{label}</div>
      <div
        className={cn(
          "tnum mt-0.5 text-2xl leading-tight font-semibold",
          tone === "warn" && "text-warn",
          tone === "bad" && "text-bad",
          tone === "ok" && "text-ok",
        )}
      >
        {value}
      </div>
      {hint && <div className="mt-0.5 truncate text-[11px] text-faint">{hint}</div>}
    </div>
  );
}

export function PageHeader({
  title,
  children,
  sub,
}: {
  title: ReactNode;
  sub?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        <h1 className="truncate text-lg font-semibold">{title}</h1>
        {sub && <div className="mt-0.5 text-muted">{sub}</div>}
      </div>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[9rem_1fr] gap-2 border-b border-line/60 px-3 py-1.5 last:border-0">
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

export const inputClass =
  "h-8 rounded-md border border-line-strong bg-bg px-2 text-[13px] text-fg placeholder:text-faint focus:border-accent focus:outline-none";
