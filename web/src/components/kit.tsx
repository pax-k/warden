// warden's small component kit: thin, opinionated wrappers over the shadcn/ui
// primitives in ./ui (compact sizes, severity and status colours, links that
// know the app's routes). Pages use these rather than the primitives directly.

import { Link } from "@tanstack/react-router";
import { Loader2, ShieldOff } from "lucide-react";
import type { ComponentProps, HTMLAttributes, ReactNode } from "react";
import { Badge as UIBadge } from "@/components/ui/badge";
import { Button as UIButton } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";
import { useNow } from "../api/queries";
import type { ActionStatus, IncidentState, Labels, Severity } from "../api/types";
import { fullTime, relativeTime } from "../lib/format";

export { cn };

type ButtonProps = Omit<ComponentProps<typeof UIButton>, "variant" | "size"> & {
  variant?: "default" | "primary" | "danger" | "ghost";
  size?: "sm" | "md";
  busy?: boolean;
};

const buttonVariant = {
  default: "outline",
  primary: "default",
  danger: "destructive",
  ghost: "ghost",
} as const;

export function Button({
  variant = "default",
  size = "md",
  busy,
  className,
  children,
  disabled,
  type = "button",
  ...rest
}: ButtonProps) {
  return (
    <UIButton
      type={type}
      variant={buttonVariant[variant]}
      disabled={disabled || busy}
      className={cn(
        "cursor-pointer gap-1.5 shadow-none",
        size === "sm" ? "h-6 px-2 text-xs has-[>svg]:px-1.5" : "h-8 px-3 text-[13px] has-[>svg]:px-2.5",
        variant === "default" && "border-input bg-muted hover:bg-accent dark:bg-muted",
        variant === "primary" && "font-semibold",
        variant === "ghost" && "text-muted-foreground hover:text-foreground",
        className,
      )}
      {...rest}
    >
      {busy && <Loader2 className="size-3.5 animate-spin" />}
      {children}
    </UIButton>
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
    <Card
      role={typeof title === "string" ? "region" : undefined}
      aria-label={typeof title === "string" ? title : undefined}
      className={cn("flex min-h-0 flex-col gap-0 rounded-lg py-0 shadow-none", className)}
    >
      {(title || actions) && (
        <CardHeader className="flex h-9 shrink-0 flex-row items-center justify-between gap-2 border-b px-3 py-0 [.border-b]:pb-0">
          <CardTitle className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
            {title}
          </CardTitle>
          <div className="flex items-center gap-2">{actions}</div>
        </CardHeader>
      )}
      <CardContent className={cn("min-h-0 flex-1 px-0", bodyClassName)}>{children}</CardContent>
    </Card>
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
    <UIBadge
      variant="outline"
      className={cn("h-[18px] rounded px-1.5 py-0 text-[11px] leading-none font-medium", className)}
      {...rest}
    />
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <Badge className={sevClass[severity]}>{severity}</Badge>;
}

const statusClass: Record<ActionStatus | IncidentState, string> = {
  pending: "text-warn border-warn/40 bg-warn/10",
  queued: "text-sev-medium border-sev-medium/40 bg-sev-medium/10",
  applied: "text-destructive border-destructive/40 bg-destructive/10",
  dryrun: "text-sev-low border-sev-low/40 bg-sev-low/10",
  denied: "text-muted-foreground border-input bg-muted",
  rejected: "text-muted-foreground border-input bg-muted",
  reverted: "text-muted-foreground border-input bg-muted",
  expired: "text-faint border-border bg-transparent",
  failed: "text-destructive border-destructive/60 bg-destructive/20",
  open: "text-warn border-warn/40 bg-warn/10",
  actioned: "text-ok border-ok/40 bg-ok/10",
  closed: "text-faint border-border bg-transparent",
};

const statusLabel: Partial<Record<ActionStatus | IncidentState, string>> = {
  applied: "blocked",
  dryrun: "dry run",
};

export function StatusBadge({ status }: { status: ActionStatus | IncidentState }) {
  return <Badge className={statusClass[status]}>{statusLabel[status] ?? status}</Badge>;
}

/** Label scales (model.Labels): confidence 1-3, spoofable 0-3. */
export const LEVEL = ["none", "low", "medium", "high"];

/** The MITRE ATT&CK page of a technique id: T1110.001 -> techniques/T1110/001/. */
export function attackURL(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}

/**
 * A rule's labels (model.Labels): how far a fire can be trusted, how easily
 * its key can be forged, and the ATT&CK techniques and CVEs it is about.
 * Policy rules can match all of these.
 */
export function LabelBadges({ labels, className }: { labels?: Labels; className?: string }) {
  if (!labels) return null;
  const { confidence: conf = 0, spoofable: spoof = 0, attack = [], cve = [] } = labels;
  if (!conf && !spoof && attack.length === 0 && cve.length === 0) return null;
  return (
    <span className={cn("inline-flex flex-wrap items-center gap-1", className)}>
      {conf > 0 && (
        <Hint text="Rule confidence that a fire is a real attack (labels.confidence, 1-3).">
          <span>
            <Badge className={cn(conf >= 3 ? "border-ok/40 bg-ok/10 text-ok" : "text-muted-foreground")}>
              conf {LEVEL[conf] ?? conf}
            </Badge>
          </span>
        </Hint>
      )}
      {spoof > 0 && (
        <Hint text="How easily the key can be forged or framed (labels.spoofable, 0-3).">
          <span>
            <Badge
              className={cn(spoof >= 2 ? "border-warn/40 bg-warn/10 text-warn" : "text-muted-foreground")}
            >
              spoofable {LEVEL[spoof] ?? spoof}
            </Badge>
          </span>
        </Hint>
      )}
      {attack.map((id) => (
        <a
          key={id}
          href={attackURL(id)}
          target="_blank"
          rel="noreferrer noopener"
          title={`MITRE ATT&CK ${id}${labels.attack_version ? ` (${labels.attack_version})` : ""}`}
          onClick={(e) => e.stopPropagation()}
        >
          <Badge className="mono text-muted-foreground hover:text-primary">{id}</Badge>
        </a>
      ))}
      {cve.map((id) => (
        <Badge key={id} className="mono text-muted-foreground">
          {id}
        </Badge>
      ))}
    </span>
  );
}

/** An address that links to its page. Never rendered as HTML: log-derived. */
export function IpChip({ addr, className }: { addr: string; className?: string }) {
  return (
    <Link
      to="/ips/$addr"
      params={{ addr }}
      className={cn(
        "mono rounded px-1 text-[12px] text-foreground hover:bg-muted hover:text-primary",
        className,
      )}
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
      className={cn("tnum whitespace-nowrap text-muted-foreground", className)}
    >
      {relativeTime(time, now)}
    </time>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="mono inline-flex h-[18px] min-w-[18px] items-center justify-center rounded border border-input bg-muted px-1 text-[10px] text-muted-foreground">
      {children}
    </kbd>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 p-6 text-muted-foreground" role="status">
      <Loader2 className="size-4 animate-spin" />
      {label}…
    </div>
  );
}

export function Empty({ title, children, icon }: { title: string; children?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 px-6 py-10 text-center">
      <div className="mb-1 text-faint">{icon ?? <ShieldOff className="size-6" />}</div>
      <div className="font-medium text-foreground">{title}</div>
      {children && <div className="max-w-sm text-muted-foreground">{children}</div>}
    </div>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  const msg = error instanceof Error ? error.message : String(error);
  return (
    <div
      role="alert"
      className="m-3 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-destructive"
    >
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
    <Card className="gap-0 rounded-lg px-3 py-2.5 shadow-none">
      <div className="text-[11px] font-medium tracking-wide text-muted-foreground uppercase">{label}</div>
      <div
        className={cn(
          "tnum mt-0.5 text-2xl leading-tight font-semibold",
          tone === "warn" && "text-warn",
          tone === "bad" && "text-destructive",
          tone === "ok" && "text-ok",
        )}
      >
        {value}
      </div>
      {hint && <div className="mt-0.5 truncate text-[11px] text-faint">{hint}</div>}
    </Card>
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
        {sub && <div className="mt-0.5 text-muted-foreground">{sub}</div>}
      </div>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[9rem_1fr] gap-2 border-b border-border/60 px-3 py-1.5 last:border-0">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

/** Compact sizing shared by the text inputs (applied on top of ui/input). */
export const inputClass =
  "h-8 rounded-md border-input bg-background px-2 text-[13px] shadow-none md:text-[13px] dark:bg-background";

const ALL = "__all__";

/**
 * A labelled dropdown. Radix Select cannot hold an empty value, so the "any"
 * choice (value "") is mapped to a sentinel internally.
 */
export function Choice({
  label,
  value,
  onChange,
  options,
  className,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: { value: string; label: string }[];
  className?: string;
}) {
  return (
    <Select value={value === "" ? ALL : value} onValueChange={(v) => onChange(v === ALL ? "" : v)}>
      <SelectTrigger
        aria-label={label}
        size="sm"
        className={cn(
          "h-8 gap-1.5 border-input bg-background px-2 text-[13px] shadow-none dark:bg-background",
          className,
        )}
      >
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {options.map((o) => (
          <SelectItem key={o.value} value={o.value === "" ? ALL : o.value} className="text-[13px]">
            {o.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

/** An icon-sized control with a real tooltip instead of a title attribute. */
export function Hint({ text, children }: { text: string; children: ReactNode }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>{children}</TooltipTrigger>
      <TooltipContent className="max-w-64 text-[12px]">{text}</TooltipContent>
    </Tooltip>
  );
}
