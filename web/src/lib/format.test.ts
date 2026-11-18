import { describe, expect, it } from "vitest";
import {
  compactNumber,
  countdown,
  dayClock,
  formatDuration,
  ipFromKey,
  relativeTime,
  splitBy,
  ulidTime,
} from "./format";

const H = 3600e9;

describe("formatDuration", () => {
  it("formats Go nanosecond durations", () => {
    expect(formatDuration(0)).toBe("0s");
    expect(formatDuration(45e9)).toBe("45s");
    expect(formatDuration(10 * 60e9)).toBe("10m");
    expect(formatDuration(1.5 * H)).toBe("1h 30m");
    expect(formatDuration(24 * H)).toBe("1d");
    expect(formatDuration(7 * 24 * H)).toBe("7d");
    expect(formatDuration(26 * H)).toBe("1d 2h");
    expect(formatDuration(5e8)).toBe("<1s");
  });
});

describe("relativeTime", () => {
  const now = Date.parse("2026-11-18T12:00:00Z");
  it("handles past and future", () => {
    expect(relativeTime("2026-11-18T11:59:58Z", now)).toBe("just now");
    expect(relativeTime("2026-11-18T11:59:30Z", now)).toBe("30s ago");
    expect(relativeTime("2026-11-18T11:48:00Z", now)).toBe("12m ago");
    expect(relativeTime("2026-11-18T09:00:00Z", now)).toBe("3h ago");
    expect(relativeTime("2026-11-16T12:00:00Z", now)).toBe("2d ago");
    expect(relativeTime("2026-11-18T16:00:00Z", now)).toBe("in 4h");
    expect(relativeTime("garbage", now)).toBe("");
  });
});

describe("countdown", () => {
  const now = Date.parse("2026-11-18T12:00:00Z");
  it("counts down and expires", () => {
    expect(countdown("2026-11-18T12:59:12Z", now)).toBe("59m 12s");
    expect(countdown("2026-11-19T11:04:00Z", now)).toBe("23h 4m");
    expect(countdown("2026-11-18T11:00:00Z", now)).toBe("expired");
  });
});

describe("helpers", () => {
  it("compacts numbers", () => {
    expect(compactNumber(999)).toBe("999");
    expect(compactNumber(1500)).toBe("1.5k");
    expect(compactNumber(42_000)).toBe("42k");
    expect(compactNumber(2_500_000)).toBe("2.5M");
  });
  it("extracts addresses from incident keys", () => {
    expect(ipFromKey("src_ip:198.51.100.23")).toBe("198.51.100.23");
    expect(ipFromKey("src_ip:2001:db8::1")).toBe("2001:db8::1");
    expect(ipFromKey("user:root")).toBeUndefined();
  });
  it("splits attribution", () => {
    expect(splitBy("rule:ssh-bruteforce")).toEqual(["rule", "ssh-bruteforce"]);
    expect(splitBy("operator")).toEqual(["operator", ""]);
  });
  it("decodes ULID timestamps", () => {
    // 01ARZ3NDEKTSV4RRFFQ69G5FAV is the canonical example: 2016-07-30T23:54:10.259Z
    expect(ulidTime("01ARZ3NDEKTSV4RRFFQ69G5FAV")?.toISOString()).toBe("2016-07-30T23:54:10.259Z");
    expect(ulidTime("short")).toBeUndefined();
  });
});

describe("dayClock", () => {
  it("takes the date and the time from the same (local) timezone", () => {
    // Midnight UTC is a different local day in most timezones: the date must
    // follow the local clock, not the UTC string.
    const iso = "2026-11-18T00:30:00Z";
    const d = new Date(iso);
    const pad = (n: number) => String(n).padStart(2, "0");
    expect(dayClock(iso)).toBe(
      `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:00`,
    );
  });
});
