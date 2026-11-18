import { useNavigate } from "@tanstack/react-router";
import { geoEqualEarth, geoPath } from "d3-geo";
import { useMemo, useState } from "react";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import landTopology from "world-atlas/land-110m.json";
import { useBans, useGeo, useTop } from "../api/queries";
import { compactNumber } from "../lib/format";
import { Panel } from "./kit";

const W = 960;
const H = 440;
const SOURCE = "#3987e5";

// The outline is bundled with the app (no tile server, no outbound requests).
const topology = landTopology as unknown as Topology<{ land: GeometryCollection }>;
const land = feature(topology, topology.objects.land);
const projection = geoEqualEarth().fitExtent(
  [
    [8, 8],
    [W - 8, H - 8],
  ],
  { type: "Sphere" },
);
const path = geoPath(projection);
const LAND_PATH = path(land) ?? "";
const SPHERE_PATH = path({ type: "Sphere" }) ?? "";

interface Spot {
  key: string;
  x: number;
  y: number;
  place: string;
  events: number;
  ips: { addr: string; count: number; blocked: boolean }[];
  blocked: boolean;
}

/**
 * Where the busiest sources are. Shown only when a City-level GeoIP database
 * is configured and at least one source could be placed. Marker area follows
 * event count; blocked sources are drawn in the status red with a ring, and
 * the legend and tooltip name the state so colour is not the only cue.
 */
export function SourcesMap({ range }: { range: string }) {
  const navigate = useNavigate();
  const top = useTop({ since: range, limit: 100 });
  const bans = useBans();
  const sources = top.data?.sources ?? [];
  const geo = useGeo(sources.map((s) => s.src_ip));
  const [hover, setHover] = useState<string>();

  const spots = useMemo(() => {
    const results = geo.data?.results ?? {};
    const blocked = new Set((bans.data ?? []).map((b) => b.target));
    const byPlace = new Map<string, Spot>();
    for (const s of sources) {
      const g = results[s.src_ip];
      if (!g || g.lat === undefined || g.lon === undefined) continue;
      const xy = projection([g.lon, g.lat]);
      if (!xy) continue;
      const key = `${g.lat.toFixed(2)},${g.lon.toFixed(2)}`;
      const spot = byPlace.get(key) ?? {
        key,
        x: xy[0],
        y: xy[1],
        place: [g.city, g.country_name ?? g.country].filter(Boolean).join(", "),
        events: 0,
        ips: [],
        blocked: false,
      };
      const isBlocked = blocked.has(s.src_ip);
      spot.events += s.count;
      spot.ips.push({ addr: s.src_ip, count: s.count, blocked: isBlocked });
      spot.blocked ||= isBlocked;
      byPlace.set(key, spot);
    }
    // Largest first, so small markers stay on top and clickable.
    return [...byPlace.values()].sort((a, b) => b.events - a.events);
  }, [sources, geo.data, bans.data]);

  if (!geo.data?.enabled || spots.length === 0) return null;

  const max = Math.max(...spots.map((s) => s.events));
  const radius = (n: number) => 5 + 11 * Math.sqrt(n / max);
  const hovered = spots.find((s) => s.key === hover);
  const placed = spots.reduce((n, s) => n + s.ips.length, 0);

  return (
    <Panel
      title={`Where sources are (${range})`}
      actions={
        <span className="flex items-center gap-3 text-[11px] text-muted-foreground">
          <span className="inline-flex items-center gap-1">
            <span className="size-2 rounded-full" style={{ background: SOURCE }} /> source
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="size-2 rounded-full bg-destructive ring-1 ring-destructive ring-offset-1 ring-offset-card" />{" "}
            blocked now
          </span>
        </span>
      }
      bodyClassName="relative p-2"
    >
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="mx-auto block max-h-[340px] w-full"
        role="img"
        aria-label={`Map of ${placed} source addresses in ${spots.length} places`}
      >
        <path d={SPHERE_PATH} fill="var(--color-background)" />
        <path d={LAND_PATH} fill="var(--color-muted)" stroke="var(--color-border)" strokeWidth={0.6} />
        {spots.map((s) => (
          <g
            key={s.key}
            role="button"
            tabIndex={0}
            aria-label={`${s.place}: ${s.events} events from ${s.ips.length} ${s.ips.length === 1 ? "address" : "addresses"}${s.blocked ? ", blocked" : ""}`}
            className="cursor-pointer outline-none"
            onMouseEnter={() => setHover(s.key)}
            onMouseLeave={() => setHover(undefined)}
            onFocus={() => setHover(s.key)}
            onBlur={() => setHover(undefined)}
            onClick={() => navigate({ to: "/ips/$addr", params: { addr: s.ips[0]!.addr } })}
            onKeyDown={(e) =>
              e.key === "Enter" && navigate({ to: "/ips/$addr", params: { addr: s.ips[0]!.addr } })
            }
          >
            {/* A generous invisible hit target around small markers. */}
            <circle cx={s.x} cy={s.y} r={Math.max(14, radius(s.events) + 4)} fill="transparent" />
            {s.blocked && (
              <circle
                cx={s.x}
                cy={s.y}
                r={radius(s.events) + 3.5}
                fill="none"
                stroke="var(--color-destructive)"
                strokeWidth={1.5}
              />
            )}
            <circle
              cx={s.x}
              cy={s.y}
              r={radius(s.events)}
              fill={s.blocked ? "var(--color-destructive)" : SOURCE}
              fillOpacity={hover === s.key ? 1 : 0.85}
              stroke="var(--color-card)"
              strokeWidth={2}
            />
          </g>
        ))}
      </svg>
      {hovered && (
        <div
          className="pointer-events-none absolute z-10 min-w-44 rounded-md border border-input bg-popover px-2 py-1.5 text-[11px] shadow-lg"
          style={{
            left: `${Math.min(78, Math.max(1, (hovered.x / W) * 100 + 2))}%`,
            top: `${Math.min(70, Math.max(2, (hovered.y / H) * 100 - 6))}%`,
          }}
        >
          <div className="mb-1 font-medium text-foreground">{hovered.place || "Unknown place"}</div>
          {hovered.ips.slice(0, 6).map((ip) => (
            <div key={ip.addr} className="flex items-center gap-2">
              <span className="mono text-foreground">{ip.addr}</span>
              {ip.blocked && <span className="text-destructive">blocked</span>}
              <span className="tnum ml-auto text-muted-foreground">{compactNumber(ip.count)}</span>
            </div>
          ))}
          {hovered.ips.length > 6 && <div className="text-faint">and {hovered.ips.length - 6} more</div>}
          <div className="tnum mt-1 flex justify-between border-t border-border pt-1 text-muted-foreground">
            <span>events</span>
            <span>{compactNumber(hovered.events)}</span>
          </div>
        </div>
      )}
      <p className="px-1 pt-1 text-[11px] text-faint">
        Locations come from the configured GeoIP database ({geo.data.database}) and are approximate. Click a
        marker to open the address.{geo.data.attribution ? ` ${geo.data.attribution}.` : ""}
      </p>
    </Panel>
  );
}
