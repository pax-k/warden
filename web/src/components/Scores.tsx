import type { Scores } from "../api/gen/model";
import { scoreRows } from "../lib/scores";
import { Empty, Panel } from "./kit";

/** The scorer's typed answers (J1, shadow mode): shown, and acted on by nothing. */
export function ScoresPanel({ scores }: { scores?: Scores }) {
  return (
    <Panel title="Jev scores (shadow)">
      {scores ? (
        <div className="space-y-2 p-3">
          <div className="flex items-center gap-2">
            <span className="font-semibold capitalize">{scores.verdict}</span>
            <span className="tnum text-muted-foreground">
              {Math.round(scores.confidence * 100)}% confidence
            </span>
            <span className="mono ml-auto text-[11px] text-faint">{scores.model_version}</span>
          </div>
          <p className="text-muted-foreground">{scores.summary}</p>
          <ul className="space-y-1.5">
            {scoreRows(scores.answers).map((r) => (
              <li key={r.question} className="text-[12px]">
                <div className="flex gap-2">
                  <span className="mono text-faint">{r.question}</span>
                  <span className="font-medium">{r.answer}</span>
                  <span className="tnum ml-auto text-muted-foreground">
                    {r.value.toFixed(2)}
                    {r.confidence !== undefined && ` · conf ${r.confidence.toFixed(2)}`}
                  </span>
                </div>
                {r.dist.length > 0 && (
                  <div className="mt-0.5 flex flex-wrap gap-x-3 text-[11px] text-faint">
                    {r.dist.map((d) => (
                      <span key={d.option} className="tnum">
                        {d.option} {d.p.toFixed(2)}
                      </span>
                    ))}
                  </div>
                )}
              </li>
            ))}
          </ul>
          <p className="text-[11px] text-faint">
            Shadow mode: recorded in the decision log, changes no decision. Questions v
            {scores.questions_version}.
          </p>
        </div>
      ) : (
        <Empty title="Not scored">
          The scorer is off, or this incident was below its severity threshold.
        </Empty>
      )}
    </Panel>
  );
}
