import { Link, Outlet, useNavigate } from "@tanstack/react-router";
import {
  Activity,
  Ban,
  BookOpenCheck,
  Bot,
  FileSearch,
  Inbox,
  ListChecks,
  LogOut,
  type LucideIcon,
  MessageSquare,
  Radar,
  ScrollText,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useEffect, useState } from "react";
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandShortcut,
} from "@/components/ui/command";
import { api } from "../api/client";
import { useDrafts, useHealth, useStatus } from "../api/queries";
import { useStream } from "../api/stream";
import { compactNumber } from "../lib/format";
import { cn, Kbd } from "./kit";

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  key: string;
}

const NAV: NavItem[] = [
  { to: "/live", label: "Live", icon: Activity, key: "1" },
  { to: "/incidents", label: "Incidents", icon: ShieldAlert, key: "2" },
  { to: "/actions", label: "Approvals & bans", icon: Ban, key: "3" },
  { to: "/events", label: "Events", icon: ScrollText, key: "4" },
  { to: "/posture", label: "Posture", icon: BookOpenCheck, key: "5" },
  { to: "/rules", label: "Rules", icon: FileSearch, key: "6" },
  { to: "/intel", label: "Intel", icon: Radar, key: "i" },
  { to: "/system", label: "System", icon: Server, key: "7" },
  { to: "/inbox", label: "Inbox", icon: Inbox, key: "8" },
  { to: "/agent", label: "Agent activity", icon: Bot, key: "9" },
  { to: "/decisions", label: "Decisions", icon: ListChecks, key: "0" },
];

function isTyping(e: KeyboardEvent): boolean {
  const el = e.target as HTMLElement | null;
  return (
    !!el &&
    (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable)
  );
}

export function Shell({
  onLogout,
  chat,
}: {
  onLogout: () => void;
  chat?: { open: boolean; toggle: () => void; panel: React.ReactNode };
}) {
  const status = useStatus();
  const health = useHealth().data;
  const unhealthy = (health?.items ?? []).filter((i) => i.status === "warn" || i.status === "fail");
  const stream = useStream();
  const navigate = useNavigate();
  const [palette, setPalette] = useState(false);
  const s = status.data;
  const pending = s?.counts.actions_pending ?? 0;
  const drafts = useDrafts("draft").data?.length ?? 0;
  const dry = s?.mode === "dryrun";

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      if (mod && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((v) => !v);
        return;
      }
      if (mod && e.key.toLowerCase() === "j" && chat) {
        e.preventDefault();
        chat.toggle();
        return;
      }
      if (mod || e.altKey || isTyping(e)) return;
      // "g" then a digit jumps between sections, like a terminal multiplexer.
      const item = NAV.find((n) => n.key === e.key);
      if (
        item &&
        (window as { __wardenG?: number }).__wardenG &&
        Date.now() - (window as { __wardenG?: number }).__wardenG! < 1200
      ) {
        navigate({ to: item.to });
      }
      if (e.key === "g") (window as { __wardenG?: number }).__wardenG = Date.now();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navigate, chat]);

  const logout = async () => {
    await api.logout().catch(() => {});
    onLogout();
  };

  return (
    <div className="flex h-full flex-col">
      {dry && (
        <div
          className="flex h-7 shrink-0 items-center justify-center gap-2 border-b border-sev-low/30 bg-sev-low/10 text-[12px] text-sev-low"
          role="status"
        >
          <ShieldCheck className="size-3.5" />
          Dry-run mode: decisions are recorded, nothing is blocked.
        </div>
      )}
      {s?.replay && (
        <div
          className="flex h-7 shrink-0 items-center justify-center border-b border-border bg-muted text-[12px] text-muted-foreground"
          role="status"
        >
          Replayed data. Times are relative to {new Date(s.now).toLocaleString()}.
        </div>
      )}
      <div className="flex min-h-0 flex-1">
        <nav
          className="flex w-[14.5rem] shrink-0 flex-col border-r border-border bg-background"
          aria-label="Sections"
        >
          <div className="flex h-14 items-center gap-2.5 px-4">
            <ShieldCheck className="size-5 text-primary" strokeWidth={1.8} />
            <span className="text-[15px] font-semibold tracking-[-0.01em]">warden</span>
            <span className="mono ml-auto truncate text-[11px] text-faint" title={s?.host}>
              {s?.host}
            </span>
          </div>
          <ul className="flex-1 space-y-0.5 px-3 py-2">
            {NAV.map((n) => (
              <li key={n.to}>
                <Link
                  to={n.to}
                  activeOptions={{ exact: n.to === "/" }}
                  className="group flex h-9 items-center gap-2.5 rounded-lg px-2.5 text-[13px] text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground"
                  activeProps={{ className: "!bg-muted !text-foreground font-medium" }}
                >
                  <n.icon className="size-4 opacity-80" strokeWidth={1.8} />
                  <span>{n.label}</span>
                  {n.to === "/rules" && drafts > 0 && (
                    <span
                      className="tnum ml-auto rounded-full bg-warn px-1.5 text-[11px] leading-[18px] font-semibold text-background"
                      title={`${drafts} rule drafts awaiting review`}
                    >
                      {drafts}
                    </span>
                  )}
                  {n.to === "/actions" && pending > 0 && (
                    <span
                      className="tnum ml-auto rounded-full bg-warn px-1.5 text-[11px] leading-[18px] font-semibold text-background"
                      title={`${pending} awaiting approval`}
                    >
                      {pending}
                    </span>
                  )}
                </Link>
              </li>
            ))}
          </ul>
          <div className="space-y-0.5 px-3 py-3 text-[12px] text-faint">
            {chat && (
              <button
                type="button"
                onClick={chat.toggle}
                className="flex h-8 w-full cursor-pointer items-center gap-2.5 rounded-lg px-2.5 text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground"
              >
                <MessageSquare className="size-3.5" /> Ask warden
                <span className="ml-auto flex gap-0.5">
                  <Kbd>⌘</Kbd>
                  <Kbd>J</Kbd>
                </span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setPalette(true)}
              className="flex h-8 w-full cursor-pointer items-center gap-2.5 rounded-lg px-2.5 text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground"
            >
              Go to…
              <span className="ml-auto flex gap-0.5">
                <Kbd>⌘</Kbd>
                <Kbd>K</Kbd>
              </span>
            </button>
            <button
              type="button"
              onClick={logout}
              className="flex h-8 w-full cursor-pointer items-center gap-2.5 rounded-lg px-2.5 text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground"
            >
              <LogOut className="size-3.5" /> Sign out
            </button>
          </div>
        </nav>

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="flex h-12 shrink-0 items-center gap-5 border-b border-border px-8 text-[12px]">
            <span
              className="inline-flex items-center gap-1.5"
              title={stream.connected ? "Live updates connected" : "Reconnecting to live updates"}
            >
              <span
                className={cn("size-2 rounded-full", stream.connected ? "pulse-dot bg-ok" : "bg-destructive")}
              />
              <span className={stream.connected ? "text-muted-foreground" : "text-destructive"}>
                {stream.connected ? "live" : "offline"}
              </span>
            </span>
            <StripItem label="mode" value={s?.mode ?? "…"} tone={dry ? "low" : "ok"} />
            <StripItem
              label="events/s"
              value={
                stream.rate ? (stream.rate.total / Math.max(stream.rate.seconds, 0.001)).toFixed(1) : "–"
              }
            />
            <StripItem label="events" value={s ? compactNumber(s.counts.events ?? 0) : "…"} />
            <StripItem label="blocked" value={s ? String(s.counts.bans_active ?? 0) : "…"} />
            <StripItem label="pending" value={String(pending)} tone={pending > 0 ? "warn" : undefined} />
            {health && (
              <Link
                to="/system"
                className="inline-flex items-baseline gap-1.5 hover:underline"
                title={
                  unhealthy.length
                    ? unhealthy.map((i) => `${i.component}: ${i.reason ?? i.status}`).join("\n")
                    : "All components healthy"
                }
              >
                <span className="text-faint">health</span>
                <span
                  className={cn(
                    "mono font-medium",
                    health.status === "fail"
                      ? "text-destructive"
                      : health.status === "warn"
                        ? "text-warn"
                        : "text-ok",
                  )}
                >
                  {health.status === "ok" ? "ok" : unhealthy.map((i) => i.component).join(", ")}
                </span>
              </Link>
            )}
            <span className="ml-auto text-faint">
              {s?.version && <span className="mono">{s.version} · </span>}up {s?.uptime ?? "…"}
            </span>
          </header>
          <div className="flex min-h-0 flex-1">
            <main className="min-w-0 flex-1 overflow-auto px-8 pt-7 pb-12">
              <Outlet />
            </main>
            {chat?.open && chat.panel}
          </div>
        </div>
      </div>
      <Palette open={palette} setOpen={setPalette} toggleChat={chat?.toggle} />
    </div>
  );
}

function StripItem({ label, value, tone }: { label: string; value: string; tone?: "warn" | "ok" | "low" }) {
  return (
    <span className="inline-flex items-baseline gap-1.5">
      <span className="text-faint">{label}</span>
      <span
        className={cn(
          "tnum mono font-medium",
          tone === "warn" && "text-warn",
          tone === "ok" && "text-ok",
          tone === "low" && "text-sev-low",
        )}
      >
        {value}
      </span>
    </span>
  );
}

const IP_RE = /^[0-9a-fA-F:.]{3,45}$/;

function Palette({
  open,
  setOpen,
  toggleChat,
}: {
  open: boolean;
  setOpen: (v: boolean) => void;
  toggleChat?: () => void;
}) {
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  useEffect(() => {
    if (!open) setQ("");
  }, [open]);
  const go = (fn: () => void) => {
    setOpen(false);
    fn();
  };
  const term = q.trim();
  const looksLikeIp = IP_RE.test(term) && (term.includes(".") || term.includes(":"));
  return (
    <CommandDialog
      open={open}
      onOpenChange={setOpen}
      title="Go to"
      description="Jump to a section or an address"
      showCloseButton={false}
    >
      <CommandInput value={q} onValueChange={setQ} placeholder="Go to a section, or type an IP address…" />
      <CommandList>
        <CommandEmpty>Nothing matches.</CommandEmpty>
        {looksLikeIp && (
          <CommandGroup heading="Address">
            <CommandItem
              forceMount
              value={`ip ${term}`}
              onSelect={() => go(() => navigate({ to: "/ips/$addr", params: { addr: term } }))}
            >
              Open address <span className="mono text-primary">{term}</span>
            </CommandItem>
            <CommandItem
              forceMount
              value={`events ${term}`}
              onSelect={() => go(() => navigate({ to: "/events", search: { src_ip: term } }))}
            >
              Events from <span className="mono text-primary">{term}</span>
            </CommandItem>
          </CommandGroup>
        )}
        <CommandGroup heading="Sections">
          {NAV.map((n) => (
            <CommandItem key={n.to} value={n.label} onSelect={() => go(() => navigate({ to: n.to }))}>
              <n.icon />
              {n.label}
              <CommandShortcut>g {n.key}</CommandShortcut>
            </CommandItem>
          ))}
          {toggleChat && (
            <CommandItem value="Ask warden chat" onSelect={() => go(toggleChat)}>
              <MessageSquare />
              Ask warden
              <CommandShortcut>⌘J</CommandShortcut>
            </CommandItem>
          )}
        </CommandGroup>
      </CommandList>
    </CommandDialog>
  );
}
