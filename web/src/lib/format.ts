import type { Severity } from "../api/types";

const NS_PER_SEC = 1e9;

/** Formats a Go duration (nanoseconds) compactly: "45s", "10m", "1h 30m", "7d". */
export function formatDuration(ns: number): string {
  if (!Number.isFinite(ns) || ns <= 0) return "0s";
  let s = Math.floor(ns / NS_PER_SEC);
  if (s < 1) return "<1s";
  const d = Math.floor(s / 86400);
  s -= d * 86400;
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  s -= m * 60;
  const parts: string[] = [];
  if (d) parts.push(`${d}d`);
  if (h) parts.push(`${h}h`);
  if (m && !d) parts.push(`${m}m`);
  if (s && !d && !h) parts.push(`${s}s`);
  return parts.slice(0, 2).join(" ") || "0s";
}

/** "3s ago", "12m ago", "in 4h"; falls back to a date beyond a week. */
export function relativeTime(iso: string, nowMs: number): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "";
  const diff = nowMs - t;
  const abs = Math.abs(diff);
  const unit = (n: number, u: string) => (diff >= 0 ? `${n}${u} ago` : `in ${n}${u}`);
  if (abs < 5_000) return "just now";
  if (abs < 60_000) return unit(Math.floor(abs / 1000), "s");
  if (abs < 3_600_000) return unit(Math.floor(abs / 60_000), "m");
  if (abs < 86_400_000) return unit(Math.floor(abs / 3_600_000), "h");
  if (abs < 7 * 86_400_000) return unit(Math.floor(abs / 86_400_000), "d");
  return shortDate(iso);
}

/** Remaining time until iso, as "59m 12s" / "23h 4m"; "expired" once past. */
export function countdown(iso: string, nowMs: number): string {
  const left = Date.parse(iso) - nowMs;
  if (Number.isNaN(left)) return "";
  if (left <= 0) return "expired";
  return formatDuration(left * 1e6);
}

const pad = (n: number) => String(n).padStart(2, "0");

export function clockTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** Month-day and clock time, both in the browser's timezone ("11-18 23:59:58"). */
export function dayClock(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${clockTime(iso)}`;
}

export function shortDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function fullTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${shortDate(iso)}:${pad(d.getSeconds())} (${iso})`;
}

export function compactNumber(n: number): string {
  if (n < 1000) return String(n);
  if (n < 10_000) return `${(n / 1000).toFixed(1)}k`;
  if (n < 1_000_000) return `${Math.round(n / 1000)}k`;
  return `${(n / 1_000_000).toFixed(1)}M`;
}

export const severityRank: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** Incident keys look like "src_ip:198.51.100.23"; returns the address part if it is one. */
export function ipFromKey(key: string): string | undefined {
  const i = key.indexOf(":");
  if (i < 0 || key.slice(0, i) !== "src_ip") return undefined;
  return key.slice(i + 1);
}

/** ULIDs carry their creation time in the first 10 characters. */
export function ulidTime(id: string): Date | undefined {
  const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  if (id.length < 10) return undefined;
  let ms = 0;
  for (const ch of id.slice(0, 10).toUpperCase()) {
    const v = alphabet.indexOf(ch);
    if (v < 0) return undefined;
    ms = ms * 32 + v;
  }
  return new Date(ms);
}

/** "rule:ssh-bruteforce" -> ["rule", "ssh-bruteforce"]. */
export function splitBy(by: string): [string, string] {
  const i = by.indexOf(":");
  return i < 0 ? [by, ""] : [by.slice(0, i), by.slice(i + 1)];
}
