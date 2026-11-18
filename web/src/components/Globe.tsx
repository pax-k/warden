import { useNavigate } from "@tanstack/react-router";
import { geoDistance, geoGraticule10, geoOrthographic, geoPath } from "d3-geo";
import { useEffect, useMemo, useRef, useState } from "react";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import landTopology from "world-atlas/land-110m.json";
import { useBans, useGeo, useTop } from "../api/queries";
import { compactNumber } from "../lib/format";
import { cn, Panel } from "./kit";

const SIZE = 400;
const R = 168;
const SOURCE = "#8b9cff";
const BLOCKED = "#ff6b6b";

// The outline is bundled with the app (no tile server, no outbound requests).
const topology = landTopology as unknown as Topology<{ land: GeometryCollection }>;
const land = feature(topology, topology.objects.land);
const graticule = geoGraticule10();
const projection = geoOrthographic()
  .scale(R)
  .translate([SIZE / 2, SIZE / 2])
  .clipAngle(90)
  .precision(0.6);
const path = geoPath(projection);

interface Spot {
  key: string;
  lon: number;
  lat: number;
  place: string;
  events: number;
  ips: { addr: string; count: number; blocked: boolean }[];
  blocked: boolean;
}

type Rot = [number, number]; // [lon, lat] facing the viewer

const reducedMotion = () =>
  typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

/** The point facing the viewer: the event-weighted centre of the sources. */
function centreOf(spots: Spot[]): Rot {
  let x = 0;
  let y = 0;
  let z = 0;
  for (const s of spots) {
    const l = (s.lon * Math.PI) / 180;
    const p = (s.lat * Math.PI) / 180;
    const w = Math.sqrt(s.events);
    x += w * Math.cos(p) * Math.cos(l);
    y += w * Math.cos(p) * Math.sin(l);
    z += w * Math.sin(p);
  }
  const n = Math.hypot(x, y, z);
  if (n < 1e-6 || !spots[0]) return spots[0] ? [spots[0].lon, spots[0].lat] : [0, 20];
  return [(Math.atan2(y, x) * 180) / Math.PI, (Math.asin(z / n) * 180) / Math.PI];
}

/** Shortest signed difference between two longitudes. */
const dLon = (a: number, b: number) => ((((b - a) % 360) + 540) % 360) - 180;

/**
 * Where the busiest sources are, on a slowly drifting globe. Shown only when a
 * City-level GeoIP database is configured and at least one source could be
 * placed. Marker area follows event count; blocked sources are red with a ring,
 * and the place list names the state so colour is not the only cue. Hovering or
 * focusing a place turns the globe to it; dragging turns it by hand.
 */
export function AttackGlobe({ range }: { range: string }) {
  const navigate = useNavigate();
  const top = useTop({ since: range, limit: 100 });
  const bans = useBans();
  const sources = top.data?.sources ?? [];
  const geo = useGeo(sources.map((s) => s.src_ip));
  const [focus, setFocus] = useState<string>();
  const [rot, setRot] = useState<Rot>([0, 20]);
  const target = useRef<Rot | undefined>(undefined);
  const drag = useRef<{ x: number; y: number; rot: Rot } | undefined>(undefined);
  const dragged = useRef(false);

  const spots = useMemo(() => {
    const results = geo.data?.results ?? {};
    const blocked = new Set((bans.data ?? []).map((b) => b.target));
    const byPlace = new Map<string, Spot>();
    for (const s of sources) {
      const g = results[s.src_ip];
      if (!g || g.lat === undefined || g.lon === undefined) continue;
      const key = `${g.lat.toFixed(2)},${g.lon.toFixed(2)}`;
      const spot = byPlace.get(key) ?? {
        key,
        lon: g.lon,
        lat: g.lat,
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
    return [...byPlace.values()].sort((a, b) => b.events - a.events);
  }, [sources, geo.data, bans.data]);

  const home = useMemo(() => centreOf(spots), [spots]);
  const focused = spots.find((s) => s.key === focus);

  // Ease towards the focused place (or home), drifting gently around home when
  // idle. One state update per frame; nothing runs while the tab is hidden.
  useEffect(() => {
    if (spots.length === 0) return;
    if (reducedMotion()) {
      setRot(focused ? [focused.lon, focused.lat] : home);
      return;
    }
    let raf = 0;
    const t0 = performance.now();
    const tick = (now: number) => {
      if (!drag.current) {
        const goal: Rot = focused
          ? [focused.lon, focused.lat]
          : (target.current ?? [home[0] + 22 * Math.sin((now - t0) / 7000), home[1]]);
        setRot((cur) => {
          const lon = cur[0] + dLon(cur[0], goal[0]) * (focused ? 0.12 : 0.05);
          const lat = cur[1] + (goal[1] - cur[1]) * (focused ? 0.12 : 0.05);
          return Math.abs(lon - cur[0]) < 0.01 && Math.abs(lat - cur[1]) < 0.01 ? cur : [lon, lat];
        });
      }
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [spots.length, home, focused]);

  if (!geo.data?.enabled || spots.length === 0) return null;

  projection.rotate([-rot[0], -rot[1]]);
  const centre: [number, number] = [rot[0], rot[1]];
  const max = Math.max(...spots.map((s) => s.events));
  const radius = (n: number) => 3.5 + 8 * Math.sqrt(n / max);
  const placed = spots.reduce((n, s) => n + s.ips.length, 0);
  const visible = spots
    .map((s) => ({ s, xy: projection([s.lon, s.lat]) }))
    .filter((v) => v.xy && geoDistance([v.s.lon, v.s.lat], centre) < Math.PI / 2 - 0.02);
  const open = (s: Spot) => navigate({ to: "/ips/$addr", params: { addr: s.ips[0]!.addr } });

  const onPointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    drag.current = { x: e.clientX, y: e.clientY, rot };
    dragged.current = false;
    e.currentTarget.setPointerCapture(e.pointerId);
  };
  const onPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const d = drag.current;
    if (!d) return;
    const dx = e.clientX - d.x;
    const dy = e.clientY - d.y;
    if (Math.abs(dx) + Math.abs(dy) > 3) dragged.current = true;
    const k = 0.35;
    setRot([d.rot[0] - dx * k, Math.max(-70, Math.min(70, d.rot[1] + dy * k))]);
  };
  const onPointerUp = () => {
    if (drag.current && dragged.current) target.current = rot;
    drag.current = undefined;
  };

  return (
    <Panel
      title="Where it comes from"
      actions={
        <span className="flex items-center gap-3 text-[11px] text-muted-foreground">
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full" style={{ background: SOURCE }} /> source
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full" style={{ background: BLOCKED }} /> blocked
          </span>
        </span>
      }
      bodyClassName="px-4 pb-4"
    >
      <section aria-label={`Map of ${placed} source addresses in ${spots.length} places`}>
        <div className="relative mx-auto aspect-square w-full max-w-[340px]">
          <svg
            viewBox={`0 0 ${SIZE} ${SIZE}`}
            className="block size-full cursor-grab touch-none select-none active:cursor-grabbing"
            aria-hidden
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={onPointerUp}
            onPointerCancel={onPointerUp}
          >
            <defs>
              <radialGradient id="globe-sphere" cx="38%" cy="32%" r="75%">
                <stop offset="0%" stopColor="#1a1d27" />
                <stop offset="70%" stopColor="#111217" />
                <stop offset="100%" stopColor="#0b0c0e" />
              </radialGradient>
              <radialGradient id="globe-halo" cx="50%" cy="50%" r="50%">
                <stop offset="80%" stopColor={SOURCE} stopOpacity="0" />
                <stop offset="86%" stopColor={SOURCE} stopOpacity="0.14" />
                <stop offset="100%" stopColor={SOURCE} stopOpacity="0" />
              </radialGradient>
              <filter id="globe-glow" x="-100%" y="-100%" width="300%" height="300%">
                <feGaussianBlur stdDeviation="3" result="b" />
                <feMerge>
                  <feMergeNode in="b" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>
            <circle cx={SIZE / 2} cy={SIZE / 2} r={R * 1.17} fill="url(#globe-halo)" />
            <circle cx={SIZE / 2} cy={SIZE / 2} r={R} fill="url(#globe-sphere)" />
            <path
              d={path(graticule) ?? ""}
              fill="none"
              stroke="#ffffff"
              strokeOpacity={0.05}
              strokeWidth={0.6}
            />
            <path d={path(land) ?? ""} fill="#3a3e4d" fillOpacity={0.85} stroke="#4c5163" strokeWidth={0.5} />
            <circle
              cx={SIZE / 2}
              cy={SIZE / 2}
              r={R}
              fill="none"
              stroke={SOURCE}
              strokeOpacity={0.28}
              strokeWidth={1}
            />
            {visible
              .slice()
              .reverse()
              .map(({ s, xy }) => {
                const [x, y] = xy!;
                const r = radius(s.events);
                const color = s.blocked ? BLOCKED : SOURCE;
                const on = focus === s.key;
                return (
                  <g key={s.key} className="cursor-pointer" onClick={() => !dragged.current && open(s)}>
                    {(s.blocked || on) && (
                      <circle
                        cx={x}
                        cy={y}
                        r={r}
                        fill="none"
                        stroke={color}
                        strokeWidth={1.5}
                        className="globe-ping"
                      />
                    )}
                    <circle cx={x} cy={y} r={r + 8} fill="transparent" />
                    <circle
                      cx={x}
                      cy={y}
                      r={r}
                      fill={color}
                      fillOpacity={on ? 1 : 0.9}
                      filter="url(#globe-glow)"
                    />
                    {on && (
                      <circle
                        cx={x}
                        cy={y}
                        r={r + 4}
                        fill="none"
                        stroke="#ecedef"
                        strokeOpacity={0.8}
                        strokeWidth={1}
                      />
                    )}
                  </g>
                );
              })}
          </svg>
        </div>
        <ul className="mt-3 space-y-0.5">
          {spots.slice(0, 6).map((s) => (
            <li key={s.key}>
              <button
                type="button"
                aria-label={`${s.place || "Unknown place"}: ${s.events} events from ${s.ips.length} ${s.ips.length === 1 ? "address" : "addresses"}${s.blocked ? ", blocked" : ""}`}
                className={cn(
                  "flex w-full cursor-pointer items-center gap-2.5 rounded-lg px-2 py-1.5 text-left text-[12px] transition-colors hover:bg-muted/70 focus-visible:bg-muted/70",
                  focus === s.key && "bg-muted/70",
                )}
                onMouseEnter={() => setFocus(s.key)}
                onMouseLeave={() => setFocus(undefined)}
                onFocus={() => setFocus(s.key)}
                onBlur={() => setFocus(undefined)}
                onClick={() => open(s)}
              >
                <span
                  className="size-2 shrink-0 rounded-full"
                  style={{ background: s.blocked ? BLOCKED : SOURCE }}
                  aria-hidden
                />
                <span className="min-w-0 flex-1 truncate">{s.place || "Unknown place"}</span>
                {s.blocked && <span className="text-[11px] text-[#ff8a8a]">blocked</span>}
                <span className="text-[11px] text-faint">
                  {s.ips.length} {s.ips.length === 1 ? "addr" : "addrs"}
                </span>
                <span className="tnum w-8 text-right text-muted-foreground">{compactNumber(s.events)}</span>
              </button>
            </li>
          ))}
        </ul>
        <p className="px-2 pt-2 text-[11px] text-faint">
          Approximate locations from {geo.data.database}. Drag to turn the globe.
          {geo.data.attribution ? ` ${geo.data.attribution}.` : ""}
        </p>
      </section>
    </Panel>
  );
}
