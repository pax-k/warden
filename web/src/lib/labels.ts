import type { DecisionLabel } from "../api/types";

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
