import { useMemo, useState } from "react";
import type { Histogram } from "../api/types";
import { clockTime, compactNumber, shortDate } from "../lib/format";

// Categorical colours follow the event kind, in a fixed order, and are never
// reassigned when a filter hides some kinds. Validated for the dark surface
// (colour-vision-deficiency separation and contrast) with the dataviz checker.
const KIND_ORDER = ["auth.fail", "http.req", "auth.invalid_user", "auth.preauth_disconnect", "auth.ok"];
const KIND_COLORS = ["#3987e5", "#d95926", "#199e70", "#c98500", "#d55181"];
const OTHER_COLOR = "#9085e9";

export function kindColor(kind: string): string {
  const i = KIND_ORDER.indexOf(kind);
  return i >= 0 ? KIND_COLORS[i]! : OTHER_COLOR;
}

interface Bar {
  t: number;
  total: number;
  parts: { kind: string; n: number }[];
}

/** Stacked bars of events per time bucket, one segment per event kind. */
export function EventChart({ data, height = 150 }: { data: Histogram | undefined; height?: number }) {
  const [hover, setHover] = useState<number>();

  const model = useMemo(() => {
    if (!data) return undefined;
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
    const max = Math.max(1, ...bars.map((b) => b.total));
    const kinds = [...KIND_ORDER.filter((k) => seen.has(k)), ...(seen.has("other") ? ["other"] : [])];
    return { bars, max, step, kinds, total: bars.reduce((s, b) => s + b.total, 0) };
  }, [data]);

  if (!model) return <div style={{ height }} className="animate-pulse rounded bg-raised/40" />;

  const W = 1000;
  const H = height;
  const padTop = 6;
  const plotH = H - padTop - 16;
  const bw = W / model.bars.length;
  const gap = Math.min(2, bw * 0.2);
  const hovered = hover === undefined ? undefined : model.bars[hover];
  const multiDay = model.bars.length * model.step > 36 * 3600_000;
  const label = (t: number) =>
    multiDay ? shortDate(new Date(t).toISOString()) : clockTime(new Date(t).toISOString());
  const ticks = [0, Math.floor(model.bars.length / 2), model.bars.length - 1];

  return (
    <figure className="relative m-0">
      <div className="mb-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted">
        {model.kinds.map((k) => (
          <span key={k} className="inline-flex items-center gap-1">
            <span className="size-2 rounded-sm" style={{ background: kindColor(k) }} />
            <span className="mono">{k}</span>
          </span>
        ))}
        <span className="tnum ml-auto text-faint">peak {compactNumber(model.max)} / bucket</span>
      </div>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        preserveAspectRatio="none"
        className="block w-full"
        style={{ height }}
        role="img"
        aria-label={`Events over time: ${model.total} events, peak ${model.max} per bucket`}
        onMouseLeave={() => setHover(undefined)}
        onMouseMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          const i = Math.floor(((e.clientX - r.left) / r.width) * model.bars.length);
          setHover(Math.max(0, Math.min(model.bars.length - 1, i)));
        }}
      >
        <line
          x1={0}
          x2={W}
          y1={padTop + plotH}
          y2={padTop + plotH}
          stroke="var(--color-line)"
          vectorEffect="non-scaling-stroke"
        />
        <line
          x1={0}
          x2={W}
          y1={padTop}
          y2={padTop}
          stroke="var(--color-line)"
          strokeDasharray="2 4"
          vectorEffect="non-scaling-stroke"
        />
        {hover !== undefined && (
          <rect
            x={hover * bw}
            y={0}
            width={bw}
            height={padTop + plotH}
            fill="var(--color-fg)"
            opacity={0.06}
          />
        )}
        {model.bars.map((b, i) => {
          let y = padTop + plotH;
          return b.parts.map((p) => {
            const h = (p.n / model.max) * plotH;
            y -= h;
            return (
              <rect
                key={`${b.t}-${p.kind}`}
                x={i * bw + gap / 2}
                y={y}
                width={Math.max(0.5, bw - gap)}
                height={Math.max(0, h - 0.6)}
                fill={kindColor(p.kind)}
              />
            );
          });
        })}
      </svg>
      <div className="tnum mono relative -mt-3.5 flex justify-between text-[10px] text-faint">
        {ticks.map((i) => (
          <span key={i}>{label(model.bars[i]!.t)}</span>
        ))}
      </div>
      {hovered && hover !== undefined && (
        <div
          className="pointer-events-none absolute top-6 z-10 min-w-36 rounded-md border border-line-strong bg-raised px-2 py-1.5 text-[11px] shadow-lg"
          style={
            hover / model.bars.length > 0.6
              ? { right: `${100 - (hover / model.bars.length) * 100 + 1}%` }
              : { left: `${((hover + 1) / model.bars.length) * 100 + 1}%` }
          }
        >
          <div className="tnum mono mb-1 text-muted">{label(hovered.t)}</div>
          {hovered.parts.length === 0 && <div className="text-faint">no events</div>}
          {hovered.parts.map((p) => (
            <div key={p.kind} className="flex items-center gap-1.5">
              <span className="size-2 rounded-sm" style={{ background: kindColor(p.kind) }} />
              <span className="mono text-fg">{p.kind}</span>
              <span className="tnum ml-auto pl-3 text-fg">{p.n}</span>
            </div>
          ))}
          {hovered.parts.length > 1 && (
            <div className="tnum mt-1 flex justify-between border-t border-line pt-1 text-muted">
              <span>total</span>
              <span>{hovered.total}</span>
            </div>
          )}
        </div>
      )}
    </figure>
  );
}
