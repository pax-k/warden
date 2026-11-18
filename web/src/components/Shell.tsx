import { Link, Outlet, useNavigate } from "@tanstack/react-router";
import { Command } from "cmdk";
import {
  Activity,
  Ban,
  BookOpenCheck,
  FileSearch,
  LogOut,
  type LucideIcon,
  MessageSquare,
  ScrollText,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api/client";
import { useDrafts, useStatus } from "../api/queries";
import { useStream } from "../api/stream";
import { compactNumber } from "../lib/format";
import { cn, Kbd } from "./ui";

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  key: string;
}

const NAV: NavItem[] = [
  { to: "/", label: "Live", icon: Activity, key: "1" },
  { to: "/incidents", label: "Incidents", icon: ShieldAlert, key: "2" },
  { to: "/actions", label: "Approvals & bans", icon: Ban, key: "3" },
  { to: "/events", label: "Events", icon: ScrollText, key: "4" },
  { to: "/posture", label: "Posture", icon: BookOpenCheck, key: "5" },
  { to: "/rules", label: "Rules", icon: FileSearch, key: "6" },
  { to: "/system", label: "System", icon: Server, key: "7" },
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
          className="flex h-7 shrink-0 items-center justify-center border-b border-line bg-raised text-[12px] text-muted"
          role="status"
        >
          Replayed data. Times are relative to {new Date(s.now).toLocaleString()}.
        </div>
      )}
      <div className="flex min-h-0 flex-1">
        <nav
          className="flex w-[13.5rem] shrink-0 flex-col border-r border-line bg-panel"
          aria-label="Sections"
        >
          <div className="flex h-11 items-center gap-2 border-b border-line px-3">
            <ShieldCheck className="size-4.5 text-accent" />
            <span className="font-semibold tracking-tight">warden</span>
            <span className="mono ml-auto truncate text-[11px] text-faint" title={s?.host}>
              {s?.host}
            </span>
          </div>
          <ul className="flex-1 space-y-0.5 p-2">
            {NAV.map((n) => (
              <li key={n.to}>
                <Link
                  to={n.to}
                  activeOptions={{ exact: n.to === "/" }}
                  className="group flex h-8 items-center gap-2 rounded-md px-2 text-muted hover:bg-raised hover:text-fg"
                  activeProps={{ className: "!bg-raised !text-fg" }}
                >
                  <n.icon className="size-4" />
                  <span>{n.label}</span>
                  {n.to === "/rules" && drafts > 0 && (
                    <span
                      className="tnum ml-auto rounded-full bg-warn/20 px-1.5 text-[11px] font-semibold text-warn"
                      title={`${drafts} rule drafts awaiting review`}
                    >
                      {drafts}
                    </span>
                  )}
                  {n.to === "/actions" && pending > 0 && (
                    <span
                      className="tnum ml-auto rounded-full bg-warn/20 px-1.5 text-[11px] font-semibold text-warn"
                      title={`${pending} awaiting approval`}
                    >
                      {pending}
                    </span>
                  )}
                </Link>
              </li>
            ))}
          </ul>
          <div className="space-y-1 border-t border-line p-2 text-[11px] text-faint">
            {chat && (
              <button
                type="button"
                onClick={chat.toggle}
                className="flex h-7 w-full cursor-pointer items-center gap-2 rounded-md px-2 text-muted hover:bg-raised hover:text-fg"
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
              className="flex h-7 w-full cursor-pointer items-center gap-2 rounded-md px-2 text-muted hover:bg-raised hover:text-fg"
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
              className="flex h-7 w-full cursor-pointer items-center gap-2 rounded-md px-2 text-muted hover:bg-raised hover:text-fg"
            >
              <LogOut className="size-3.5" /> Sign out
            </button>
          </div>
        </nav>

        <div className="flex min-w-0 flex-1 flex-col">
          <header className="flex h-11 shrink-0 items-center gap-4 border-b border-line px-4 text-[12px]">
            <span
              className="inline-flex items-center gap-1.5"
              title={stream.connected ? "Live updates connected" : "Reconnecting to live updates"}
            >
              <span className={cn("size-2 rounded-full", stream.connected ? "pulse-dot bg-ok" : "bg-bad")} />
              <span className={stream.connected ? "text-muted" : "text-bad"}>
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
            <span className="ml-auto text-faint">
              {s?.version && <span className="mono">{s.version} · </span>}up {s?.uptime ?? "…"}
            </span>
          </header>
          <div className="flex min-h-0 flex-1">
            <main className="min-w-0 flex-1 overflow-auto p-4">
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
  const itemClass =
    "flex h-8 cursor-pointer items-center gap-2 rounded px-2 text-fg data-[selected=true]:bg-raised";
  return (
    <Command.Dialog
      open={open}
      onOpenChange={setOpen}
      label="Go to"
      className="fixed top-[18%] left-1/2 z-50 w-[min(34rem,92vw)] -translate-x-1/2 overflow-hidden rounded-lg border border-line-strong bg-panel shadow-2xl"
      overlayClassName="fixed inset-0 z-40 bg-black/50"
    >
      <Command.Input
        value={q}
        onValueChange={setQ}
        placeholder="Go to a section, or type an IP address…"
        className="h-11 w-full border-b border-line bg-transparent px-3 text-[14px] outline-none placeholder:text-faint"
      />
      <Command.List className="max-h-80 overflow-auto p-1.5">
        <Command.Empty className="p-3 text-muted">Nothing matches.</Command.Empty>
        {looksLikeIp && (
          <Command.Group>
            <Command.Item
              forceMount
              value={`ip ${term}`}
              className={itemClass}
              onSelect={() => go(() => navigate({ to: "/ips/$addr", params: { addr: term } }))}
            >
              Open address <span className="mono text-accent">{term}</span>
            </Command.Item>
            <Command.Item
              forceMount
              value={`events ${term}`}
              className={itemClass}
              onSelect={() => go(() => navigate({ to: "/events", search: { src_ip: term } }))}
            >
              Events from <span className="mono text-accent">{term}</span>
            </Command.Item>
          </Command.Group>
        )}
        <Command.Group
          heading="Sections"
          className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:text-faint"
        >
          {NAV.map((n) => (
            <Command.Item
              key={n.to}
              value={n.label}
              className={itemClass}
              onSelect={() => go(() => navigate({ to: n.to }))}
            >
              <n.icon className="size-4 text-muted" />
              {n.label}
              <span className="ml-auto flex gap-0.5">
                <Kbd>g</Kbd>
                <Kbd>{n.key}</Kbd>
              </span>
            </Command.Item>
          ))}
          {toggleChat && (
            <Command.Item value="Ask warden chat" className={itemClass} onSelect={() => go(toggleChat)}>
              <MessageSquare className="size-4 text-muted" />
              Ask warden
            </Command.Item>
          )}
        </Command.Group>
      </Command.List>
    </Command.Dialog>
  );
}
