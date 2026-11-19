import type { Answer } from "../api/gen/model";

/** One row of the scorer panel: the question, its answer and the full distribution, largest first. */
export interface ScoreRow {
  question: string;
  answer: string;
  /** 0-1: the answer's probability (choice, score) or P(yes) (noul). */
  value: number;
  confidence?: number;
  dist: { option: string; p: number }[];
}

/** Turns scorer answers into display rows; levels of a score keep their order. */
export function scoreRows(answers: Answer[]): ScoreRow[] {
  return answers.map((a) => {
    const dist = Object.entries(a.probabilities ?? {}).map(([option, p]) => ({ option, p }));
    if (a.kind === "score") dist.sort((x, y) => Number(x.option) - Number(y.option));
    else dist.sort((x, y) => y.p - x.p);
    const value = a.kind === "noul" ? (a.value ?? 0) : a.probability;
    const answer = a.kind === "score" ? `${(a.value ?? 0).toFixed(1)} (level ${a.answer})` : a.answer;
    return { question: a.question, answer, value, confidence: a.confidence ?? undefined, dist };
  });
}
