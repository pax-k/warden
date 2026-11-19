import type { Assessment, DecisionLabel, DecisionRecord } from "../api/types";

/** The newest label that pred accepts (labels are a history; the newest counts). */
export function latestLabel(
  labels: DecisionLabel[] | undefined,
  pred: (l: DecisionLabel) => boolean,
): DecisionLabel | undefined {
  let best: DecisionLabel | undefined;
  for (const l of labels ?? []) {
    if (!pred(l)) continue;
    if (!best || l.time > best.time || (l.time === best.time && l.id > best.id)) best = l;
  }
  return best;
}

/**
 * The decision-log row of the assessment an incident shows (same analyst and
 * time), or undefined when the log has none, so a label never lands on an
 * older assessment.
 */
export function rowFor(
  rows: DecisionRecord[] | undefined,
  shown: Assessment | null | undefined,
): DecisionRecord | undefined {
  if (!shown) return undefined;
  const t = Date.parse(shown.time);
  return rows?.find((d) => d.by === shown.by && Date.parse(d.time) === t);
}
