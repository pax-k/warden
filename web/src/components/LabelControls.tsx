import type { LabelValue } from "../api/client";
import { useLabel } from "../api/queries";
import type { DecisionLabel } from "../api/types";
import { Button, ErrorNote, TimeAgo } from "./kit";

/**
 * Two buttons that store an operator label on an incident, assessment or
 * action, and the label that counts now (the newest). The daemon records who
 * gave it; nothing here decides anything.
 */
export function LabelControls({
  id,
  choices,
  current,
}: {
  id: string;
  choices: { value: LabelValue; text: string }[];
  current?: DecisionLabel;
}) {
  const label = useLabel();
  return (
    <div className="flex flex-wrap items-center gap-2" data-testid={`labels-${id}`}>
      {choices.map((c) => (
        <Button
          key={c.value}
          size="sm"
          variant={current?.label === c.value ? "primary" : "default"}
          busy={label.isPending && label.variables?.label === c.value}
          aria-pressed={current?.label === c.value}
          onClick={() => label.mutate({ id, label: c.value })}
        >
          {c.text}
        </Button>
      ))}
      {current && (
        <span className="text-[12px] text-muted-foreground">
          Marked <span className="font-medium text-foreground">{current.label}</span> by{" "}
          <span className="mono">{current.actor}</span> <TimeAgo time={current.time} />
        </span>
      )}
      {label.error && <ErrorNote error={label.error} />}
    </div>
  );
}
