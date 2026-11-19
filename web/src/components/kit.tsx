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
        size === "md" && "rounded-lg",
        variant === "default" &&
          "border-input bg-transparent hover:bg-accent dark:bg-transparent dark:hover:bg-accent",
        variant === "primary" && "font-semibold hover:bg-primary/90",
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
      className={cn("flex min-h-0 flex-col gap-0 rounded-xl border-0 py-0 shadow-none", className)}
    >
      {(title || actions) && (
        <CardHeader className="flex h-11 shrink-0 flex-row items-center justify-between gap-2 px-4 py-0">
          <CardTitle className="text-[14px] font-semibold tracking-[-0.01em] text-foreground">
            {title}
          </CardTitle>
          <div className="flex items-center gap-2">{actions}</div>
        </CardHeader>
      )}
      <CardContent className={cn("min-h-0 flex-1 px-0", bodyClassName)}>{children}</CardContent>
    </Card>
  );
}

const sevDot: Record<Severity, string> = {
  info: "bg-sev-info",
  low: "bg-sev-low",
  medium: "bg-sev-medium",
  high: "bg-sev-high",
  critical: "bg-sev-critical",
};

// Text a shade lighter than the dot, for contrast on the dark surfaces.
const sevText: Record<Severity, string> = {
  info: "text-muted-foreground",
  low: "text-[#8cc8ff]",
  medium: "text-[#f5d77a]",
  high: "text-[#ffb870]",
  critical: "text-[#ff8a8a]",
};

export function Badge({ className, ...rest }: HTMLAttributes<HTMLSpanElement>) {
  return (
    <UIBadge
      variant="outline"
      className={cn(
        "h-[18px] rounded-md border-transparent px-1.5 py-0 text-[11px] leading-none font-medium",
        className,
      )}
      {...rest}
    />
  );
}

/** Severity as a coloured dot and the word, so colour is never the only cue. */
export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 text-[12px] leading-none font-medium whitespace-nowrap",
        sevText[severity],
        className,
      )}
    >
      <span className={cn("size-[7px] shrink-0 rounded-full", sevDot[severity])} aria-hidden />
      {severity}
    </span>
  );
}

export function SeverityDot({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span
      role="img"
      aria-label={severity}
      title={severity}
      className={cn("inline-block size-[7px] shrink-0 rounded-full", sevDot[severity], className)}
    />
  );
}

const statusClass: Record<ActionStatus | IncidentState, string> = {
  pending: "text-[#f5d77a] bg-warn/12",
  queued: "text-[#f5d77a] bg-sev-medium/12",
  applied: "text-[#ff8a8a] bg-destructive/12",
  dryrun: "text-[#8cc8ff] bg-sev-low/12",
  denied: "text-muted-foreground bg-muted",
  rejected: "text-muted-foreground bg-muted",
  reverted: "text-muted-foreground bg-muted",
  expired: "text-faint bg-transparent border-border",
  failed: "text-[#ff8a8a] bg-destructive/20",
  open: "text-[#f5d77a] bg-warn/12",
  actioned: "text-ok bg-ok/12",
  closed: "text-faint bg-transparent border-border",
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
        "mono rounded-md px-1 text-[12px] text-foreground hover:bg-muted hover:text-primary",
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
    <kbd className="mono inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-md border border-input px-1 text-[10px] text-muted-foreground">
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

/** An error message; nothing when there is no error (a query's error is null until it fails). */
export function ErrorNote({ error }: { error: unknown }) {
  if (error == null || error === false || error === "") return null;
  const msg = error instanceof Error ? error.message : String(error);
  return (
    <div role="alert" className="m-3 rounded-lg bg-destructive/10 px-3 py-2 text-[#ff8a8a]">
      {msg}
    </div>
  );
}

const toneText = { warn: "text-[#f5d77a]", bad: "text-[#ff8a8a]", ok: "text-ok" } as const;
const toneStroke = { warn: "#f2c94c", bad: "#ff6b6b", ok: "#7fd99a" } as const;

/**
 * A headline number with an optional sparkline (one value per bucket). With
 * `bare` it renders without its own card, for a row of stats on one surface.
 */
export function Stat({
  label,
  value,
  hint,
  tone,
  spark,
  sparkColor,
  bare,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: "warn" | "bad" | "ok";
  spark?: number[];
  sparkColor?: string;
  bare?: boolean;
}) {
  const body = (
    <>
      <div className="text-[12px] text-muted-foreground">{label}</div>
      <div className="mt-1.5 flex items-end justify-between gap-3">
        <div
          className={cn(
            "tnum text-[32px] leading-none font-semibold tracking-[-0.03em]",
            tone && toneText[tone],
          )}
        >
          {value}
        </div>
        {spark && spark.length > 1 && (
          <Sparkline values={spark} color={sparkColor ?? (tone ? toneStroke[tone] : "#7aa2ff")} />
        )}
      </div>
      {hint && <div className="mt-1.5 truncate text-[12px] text-faint">{hint}</div>}
    </>
  );
  if (bare) return <div className="min-w-0 px-5 py-4">{body}</div>;
  return <Card className="gap-0 rounded-xl border-0 px-5 py-4 shadow-none">{body}</Card>;
}

/** A decorative trend line; the number next to it carries the meaning. */
export function Sparkline({
  values,
  color,
  width = 112,
  height = 30,
}: {
  values: number[];
  color: string;
  width?: number;
  height?: number;
}) {
  const max = Math.max(1, ...values);
  const step = width / (values.length - 1);
  const pts = values.map(
    (v, i) => `${(i * step).toFixed(1)},${(height - 2 - (v / max) * (height - 4)).toFixed(1)}`,
  );
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden className="shrink-0">
      <polyline
        points={pts.join(" ")}
        fill="none"
        stroke={color}
        strokeWidth={1.5}
        strokeLinejoin="round"
        strokeLinecap="round"
      />
    </svg>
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
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        <h1 className="truncate text-[24px] leading-tight font-semibold tracking-[-0.02em]">{title}</h1>
        {sub && <div className="mt-1 text-[13px] text-muted-foreground">{sub}</div>}
      </div>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[9rem_1fr] gap-2 border-b border-border/70 px-4 py-2 last:border-0">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

/** Compact sizing shared by the text inputs (applied on top of ui/input). */
export const inputClass =
  "h-8 rounded-lg border-input bg-sunken px-2.5 text-[13px] shadow-none md:text-[13px] dark:bg-sunken";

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
          "h-8 gap-1.5 rounded-lg border-input bg-transparent px-2.5 text-[13px] shadow-none dark:bg-transparent dark:hover:bg-accent",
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
