import { useEffect, useMemo, useRef, useState } from "react";
import uPlot from "uplot";
import "uplot/dist/uPlot.min.css";
import type { Histogram } from "../api/types";
import { clockTime, compactNumber, shortDate } from "../lib/format";

// Categorical colours follow the event kind, in a fixed order, and are never
// reassigned when a filter hides some kinds. Validated for the dark surface
// (colour-vision-deficiency separation and contrast) with the dataviz checker.
const KIND_ORDER = ["auth.fail", "http.req", "auth.invalid_user", "auth.preauth_disconnect", "auth.ok"];
const KIND_COLORS = ["#3987e5", "#d95926", "#199e70", "#c98500", "#d55181"];
const OTHER_COLOR = "#9085e9";
const AXIS = "#5d6a7d";
const GRID = "#222b38";

export function kindColor(kind: string): string {
  const i = KIND_ORDER.indexOf(kind);
  return i >= 0 ? KIND_COLORS[i]! : OTHER_COLOR;
}

interface Bar {
  t: number;
  total: number;
  parts: { kind: string; n: number }[];
}

interface Model {
  bars: Bar[];
  kinds: string[];
  max: number;
  total: number;
  step: number;
}

/** Fills empty buckets and folds unknown kinds into "other". */
function buildModel(data: Histogram): Model {
  const step = data.bucket_seconds * 1000;
  const start = Math.floor(Date.parse(data.since) / step) * step;
  const end = Date.parse(data.until);
  const n = Math.max(1, Math.min(2000, Math.ceil((end - start) / step)));
  const byTime = new Map(data.buckets.map((b) => [Date.parse(b.time), b]));
  const seen = new Set<string>();
  const bars: Bar[] = [];
  for (let i = 0; i < n; i++) {
    const t = start + i * step;
    const b = byTime.get(t);
    const parts: Bar["parts"] = [];
    let other = 0;
    for (const [kind, c] of Object.entries(b?.counts ?? {})) {
      if (KIND_ORDER.includes(kind)) seen.add(kind);
      else other += c;
    }
    for (const kind of KIND_ORDER) {
      const c = b?.counts[kind];
      if (c) parts.push({ kind, n: c });
    }
    if (other) {
      parts.push({ kind: "other", n: other });
      seen.add("other");
    }
    bars.push({ t, total: b?.total ?? 0, parts });
  }
  const kinds = [...KIND_ORDER.filter((k) => seen.has(k)), ...(seen.has("other") ? ["other"] : [])];
  return {
    bars,
    kinds,
    step,
    max: Math.max(1, ...bars.map((b) => b.total)),
    total: bars.reduce((s, b) => s + b.total, 0),
  };
}

/**
 * Stacked bars of events per time bucket, one segment per event kind, drawn
 * with uPlot. Stacking is done by plotting cumulative series from the tallest
 * down, so each shorter bar paints over the one behind it.
 */
export function EventChart({ data, height = 150 }: { data: Histogram | undefined; height?: number }) {
  const host = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState<number>();
  const model = useMemo(() => (data ? buildModel(data) : undefined), [data]);

  useEffect(() => {
    const el = host.current;
    if (!el || !model) return;
    const xs = model.bars.map((b) => b.t / 1000);
    // cumulative[i][j]: events of kinds[0..i] in bar j.
    const cumulative = model.kinds.map((_, i) =>
      model.bars.map((b) =>
        b.parts.filter((p) => model.kinds.indexOf(p.kind) <= i).reduce((s, p) => s + p.n, 0),
      ),
    );
    const order = model.kinds.map((_, i) => i).reverse(); // tallest first
    const bars = uPlot.paths.bars?.({ size: [0.78, 64], gap: 1, radius: 0 });
    const half = model.step / 2000;
    const opts: uPlot.Options = {
      width: Math.max(120, el.clientWidth),
      height,
      padding: [6, 8, 0, 0],
      legend: { show: false },
      cursor: { y: false, points: { show: false }, drag: { x: false, y: false, setScale: false } },
      scales: {
        x: { time: true, range: () => [xs[0]! - half, xs[xs.length - 1]! + half] },
        y: { range: () => [0, model.max * 1.05] },
      },
      axes: [
        {
          stroke: AXIS,
          font: "10px 'JetBrains Mono Variable', monospace",
          grid: { show: false },
          ticks: { stroke: GRID, size: 4 },
          size: 22,
        },
        {
          stroke: AXIS,
          font: "10px 'JetBrains Mono Variable', monospace",
          grid: { stroke: GRID, width: 1, dash: [2, 4] },
          ticks: { show: false },
          size: 34,
          splits: () => [0, Math.ceil(model.max / 2), model.max],
          values: (_u, vals) => vals.map((v) => compactNumber(v)),
        },
      ],
      series: [
        {},
        ...order.map((i) => ({
          label: model.kinds[i],
          stroke: kindColor(model.kinds[i]!),
          fill: kindColor(model.kinds[i]!),
          width: 0,
          paths: bars,
          points: { show: false },
        })),
      ],
      hooks: {
        setCursor: [(u) => setHover(u.cursor.idx ?? undefined)],
      },
    };
    const plot = new uPlot(opts, [xs, ...order.map((i) => cumulative[i]!)], el);
    const ro = new ResizeObserver(() => plot.setSize({ width: Math.max(120, el.clientWidth), height }));
    ro.observe(el);
    const leave = () => setHover(undefined);
    el.addEventListener("mouseleave", leave);
    return () => {
      ro.disconnect();
      el.removeEventListener("mouseleave", leave);
      plot.destroy();
    };
  }, [model, height]);

  if (!model) return <div style={{ height }} className="animate-pulse rounded bg-muted/40" />;

  const hovered = hover === undefined ? undefined : model.bars[hover];
  const multiDay = model.bars.length * model.step > 36 * 3600_000;
  const label = (t: number) =>
    multiDay ? shortDate(new Date(t).toISOString()) : clockTime(new Date(t).toISOString());

  return (
    <figure className="relative m-0">
      <div className="mb-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
        {model.kinds.map((k) => (
          <span key={k} className="inline-flex items-center gap-1">
            <span className="size-2 rounded-sm" style={{ background: kindColor(k) }} />
            <span className="mono">{k}</span>
          </span>
        ))}
        <span className="tnum ml-auto text-faint">peak {compactNumber(model.max)} / bucket</span>
      </div>
      <div
        ref={host}
        role="img"
        aria-label={`Events over time: ${model.total} events, peak ${model.max} per bucket`}
        style={{ height }}
      />
      {hovered && hover !== undefined && (
        <div
          className="pointer-events-none absolute top-6 z-10 min-w-36 rounded-md border border-input bg-popover px-2 py-1.5 text-[11px] shadow-lg"
          style={
            hover / model.bars.length > 0.6
              ? { right: `${100 - (hover / model.bars.length) * 100 + 1}%` }
              : { left: `${((hover + 1) / model.bars.length) * 100 + 1}%` }
          }
        >
          <div className="tnum mono mb-1 text-muted-foreground">{label(hovered.t)}</div>
          {hovered.parts.length === 0 && <div className="text-faint">no events</div>}
          {hovered.parts.map((p) => (
            <div key={p.kind} className="flex items-center gap-1.5">
              <span className="size-2 rounded-sm" style={{ background: kindColor(p.kind) }} />
              <span className="mono text-foreground">{p.kind}</span>
              <span className="tnum ml-auto pl-3 text-foreground">{p.n}</span>
            </div>
          ))}
          {hovered.parts.length > 1 && (
            <div className="tnum mt-1 flex justify-between border-t border-border pt-1 text-muted-foreground">
              <span>total</span>
              <span>{hovered.total}</span>
            </div>
          )}
        </div>
      )}
    </figure>
  );
}
