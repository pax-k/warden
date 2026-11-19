import { ExternalLink, LogOut } from "lucide-react";
import { api } from "../api/client";
import type { FleetBan, FleetHost } from "../api/gen/hub";
import { useFleet } from "../api/queries";
import {
  Badge,
  Button,
  cn,
  Empty,
  ErrorNote,
  PageHeader,
  Panel,
  SeverityDot,
  Spinner,
  Stat,
} from "../components/kit";
import { dashboardURL, fleetTotals, type Liveness, liveness, ocsfSeverity, sortHosts } from "../lib/fleet";
import { relativeTime } from "../lib/format";

const live: Record<Liveness, { label: string; className: string }> = {
  live: { label: "live", className: "text-[#8be3a7]" },
  quiet: { label: "quiet", className: "text-[#f5d77a]" },
  never: { label: "never seen", className: "text-faint" },
  revoked: { label: "key revoked", className: "text-faint" },
};

/**
 * warden-hub's dashboard (W3): one read-only view of a customer's hosts.
 * It has no write actions; each host's own dashboard is where its operator
 * approves, rejects and unbans.
 */
export function FleetShell({ onLogout }: { onLogout: () => void }) {
  const logout = async () => {
    await api.logout().catch(() => {});
    onLogout();
  };
  return (
    <div className="min-h-screen bg-background px-8 py-6">
      <div className="mx-auto flex max-w-[1200px] items-center justify-end pb-2">
        <Button variant="ghost" size="sm" onClick={logout}>
          <LogOut className="size-3.5" />
          Log out
        </Button>
      </div>
      <Fleet />
    </div>
  );
}

export function Fleet() {
  const q = useFleet();
  if (q.isLoading) return <Spinner label="Loading the fleet" />;
  if (q.error) return <ErrorNote error={q.error} />;
  const f = q.data;
  if (!f) return null;
  const now = Date.parse(f.time);
  const hosts = sortHosts(f.hosts);
  const t = fleetTotals(hosts);
  return (
    <div className="mx-auto flex max-w-[1200px] flex-col gap-3">
      <PageHeader
        title={f.customer ? `Fleet: ${f.customer}` : "Fleet"}
        sub="Read only. Approve, reject and unban on each host's own dashboard."
      />
      <div className="grid grid-cols-4 gap-2">
        <Stat label="Hosts" value={t.hosts} />
        <Stat label="Open incidents" value={t.openIncidents} />
        <Stat label="Bans in force" value={t.bans} />
        <Stat label="Shared bans waiting" value={t.pending} />
      </div>
      {hosts.length === 0 ? (
        <Empty title="No hosts yet">
          Add one with warden hub key add HOST and point its exporter.http here.
        </Empty>
      ) : (
        hosts.map((h) => <HostPanel key={h.name} host={h} now={now} />)
      )}
    </div>
  );
}

function HostPanel({ host: h, now }: { host: FleetHost; now: number }) {
  const l = live[liveness(h, now)];
  const url = dashboardURL(h);
  return (
    <Panel
      title={
        <span className="flex items-center gap-3">
          <span className="mono">{h.name}</span>
          <span className={cn("text-[12px] font-normal", l.className)}>{l.label}</span>
          {h.last_seen && (
            <span className="text-[12px] font-normal text-faint">
              last seen {relativeTime(h.last_seen, now)}
            </span>
          )}
        </span>
      }
      actions={
        url && (
          <a
            href={url}
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center gap-1 text-[12px] text-muted-foreground hover:text-foreground"
          >
            Open its dashboard <ExternalLink className="size-3" />
          </a>
        )
      }
    >
      <div className="grid grid-cols-3 gap-4 px-4 pb-4 text-[13px]" data-host={h.name}>
        <section aria-label={`${h.name} open incidents`}>
          <h3 className="mb-1.5 text-[12px] text-muted-foreground">Open incidents ({h.open_incidents})</h3>
          {h.incidents.length === 0 ? (
            <p className="text-faint">None</p>
          ) : (
            <ul className="flex flex-col gap-1">
              {h.incidents.map((i) => (
                <li key={i.id} className="flex items-center gap-2">
                  <SeverityDot severity={ocsfSeverity(i.severity_id)} />
                  <span className="truncate" title={i.key}>
                    {i.title}
                  </span>
                  <span className="ml-auto shrink-0 text-[11px] text-faint">{relativeTime(i.time, now)}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
        <BanList title="Bans in force" bans={h.bans} host={h.name} now={now} />
        <BanList title="Shared bans waiting here" bans={h.pending} host={h.name} now={now} shared />
      </div>
    </Panel>
  );
}

function BanList({
  title,
  bans,
  host,
  now,
  shared,
}: {
  title: string;
  bans: FleetBan[];
  host: string;
  now: number;
  shared?: boolean;
}) {
  return (
    <section aria-label={`${host} ${title.toLowerCase()}`}>
      <h3 className="mb-1.5 text-[12px] text-muted-foreground">
        {title} ({bans.length})
      </h3>
      {bans.length === 0 ? (
        <p className="text-faint">None</p>
      ) : (
        <ul className="flex flex-col gap-1">
          {bans.map((b) => (
            <li key={b.action_id} className="flex items-center gap-2">
              <span className="mono text-[12px]">{b.target}</span>
              {shared && b.origin && <Badge>from {b.origin}</Badge>}
              <span className="ml-auto shrink-0 text-[11px] text-faint">{relativeTime(b.since, now)}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
