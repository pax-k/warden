import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ShieldCheck } from "lucide-react";
import { api } from "../api/client";
import { useGeo, useHistogram, useIp, useNow, useUnban } from "../api/queries";
import { ActionCard } from "../components/ActionCard";
import { useAsk } from "../components/chat-context";
import { EventChart } from "../components/EventChart";
import {
  Button,
  Empty,
  ErrorNote,
  PageHeader,
  Panel,
  SeverityBadge,
  Spinner,
  Stat,
  StatusBadge,
  TimeAgo,
} from "../components/kit";
import { compactNumber, countdown, relativeTime } from "../lib/format";
import { EventLines } from "./Incidents";

export function Ip({ addr }: { addr: string }) {
  const q = useIp(addr);
  const hist = useHistogram({ src_ip: addr, since: "7d" });
  const events = useQuery({
    queryKey: ["ip-events", addr],
    queryFn: () => api.events({ src_ip: addr, limit: 100 }),
  });
  const unban = useUnban();
  const now = useNow();
  const ask = useAsk();
  const geoQ = useGeo([addr]).data;
  const geo = geoQ?.results[addr];
  const place = geo ? [geo.city, geo.country_name ?? geo.country].filter(Boolean).join(", ") : "";
  const network = geo?.asn ? `AS${geo.asn}${geo.org ? ` ${geo.org}` : ""}` : "";
  const d = q.data;
  if (q.error) return <ErrorNote error={q.error} />;
  if (!d) return <Spinner />;

  return (
    <div className="mx-auto flex max-w-[1300px] flex-col gap-3">
      <PageHeader
        title={
          <span className="flex items-baseline gap-2">
            <span className="mono">{d.addr}</span>
            {place && <span className="text-[13px] font-normal text-muted-foreground">{place}</span>}
            {network && (
              <span className="text-[13px] font-normal text-muted-foreground" title={geoQ?.attribution}>
                {network}
              </span>
            )}
          </span>
        }
        sub={
          d.protected ? (
            <span className="inline-flex items-center gap-1 text-ok">
              <ShieldCheck className="size-3.5" /> In never_touch: warden will never block this address.
            </span>
          ) : d.ban ? (
            <span className="text-destructive">Blocked, {countdown(d.ban.expires, now)} left.</span>
          ) : (
            "Not blocked."
          )
        }
      >
        <Link to="/events" search={{ src_ip: d.addr }} className="text-[12px] text-primary hover:underline">
          search its events
        </Link>
        {ask && (
          <Button
            onClick={() =>
              ask({ route: "ip", entity_id: d.addr }, `What has ${d.addr} been doing, and is it a threat?`)
            }
          >
            Ask about this
          </Button>
        )}
        {d.ban && (
          <Button variant="danger" busy={unban.isPending} onClick={() => unban.mutate(d.addr)}>
            Unban
          </Button>
        )}
      </PageHeader>
      {unban.error && <ErrorNote error={unban.error} />}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat
          label="Events stored"
          value={compactNumber(d.events?.count ?? 0)}
          hint={
            Object.entries(d.kinds)
              .map(([k, n]) => `${k} ${n}`)
              .join(", ") || "none within retention"
          }
        />
        <Stat
          label="First seen"
          value={d.events ? relativeTime(d.events.first, now) : "—"}
          hint={d.events?.first}
        />
        <Stat
          label="Last seen"
          value={d.events ? relativeTime(d.events.last, now) : "—"}
          hint={d.events?.last}
        />
        <Stat
          label="Incidents"
          value={d.incidents.length}
          hint={`${d.actions.length} actions`}
          tone={d.incidents.length ? "warn" : undefined}
        />
      </div>

      <Panel title="Activity (7 days)" bodyClassName="p-3">
        <EventChart data={hist.data} height={110} />
      </Panel>

      <div className="grid gap-3 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <Panel title="Recent events" bodyClassName="max-h-[30rem] overflow-auto">
          {events.isLoading ? <Spinner /> : <EventLines events={events.data?.events ?? []} />}
        </Panel>
        <div className="flex min-w-0 flex-col gap-3">
          <Panel title={`Incidents (${d.incidents.length})`}>
            {d.incidents.length === 0 ? (
              <Empty title="No incidents" />
            ) : (
              <ul>
                {d.incidents.map((inc) => (
                  <li
                    key={inc.id}
                    className="flex items-center gap-2 border-b border-border/60 px-3 py-1.5 last:border-0"
                  >
                    <SeverityBadge severity={inc.severity} />
                    <Link
                      to="/incidents/$id"
                      params={{ id: inc.id }}
                      className="mono min-w-0 flex-1 truncate text-[12px] hover:text-primary"
                    >
                      {[...new Set((inc.signals ?? []).map((s) => s.rule_id))].join(", ")}
                    </Link>
                    <StatusBadge status={inc.state} />
                    <TimeAgo time={inc.updated} className="text-[11px]" />
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title={`Actions (${d.actions.length})`} bodyClassName="space-y-2 p-2">
            {d.actions.length === 0 ? (
              <Empty title="No actions" />
            ) : (
              d.actions.map((a) => <ActionCard key={a.id} action={a} compact />)
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}
