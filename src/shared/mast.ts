import type { PentestRunDetail } from "./pentest";

export function mastEligible(run: Pick<PentestRunDetail, "state" | "paused" | "finishedAt" | "auditPending">) {
  return !run.auditPending && !run.paused && ["complete", "failed", "cancelled"].includes(run.state)
    && typeof run.finishedAt === "string" && Number.isFinite(Date.parse(run.finishedAt));
}

export type Source = "events" | "trace" | "planner" | "report";
export const files = {
  events: "events.jsonl", trace: "transcript.jsonl", planner: "planner-audit.jsonl", report: "report.json",
} as const;

export interface Evidence {
  file: Source; line?: number; field?: string; label: string;
  /** Public fields only. Never return the underlying object or arbitrary text from the run. */
  at?: string; record?: string;
}
// Only aggregate measurements with these literal names may leave the local reader.
export const metricNames = [
  "closures", "blocked", "resumed", "citations", "matchedSource", "assignments", "modelErrors",
  "repeatedReceipts", "receipts", "summariesAllZero", "pressureAlerts", "beforeLimit", "atLimit",
  "afterLimit", "earlyStops", "partialVerification", "requests", "answers", "matches", "stageChanges",
  "citedSources", "cancelled", "failed",
] as const;
export type Measurements = Partial<Record<typeof metricNames[number], number | boolean>>;
export interface Signal {
  metrics?: Measurements;
  mode: string; level: "signal" | "context" | "clear";
  title: string; detail: string; limit: string; refs: Evidence[];
}
export interface Mode {
  id: string; name: string; question: string; required: string; alternative: string; next: string; verify: string;
}
export interface MastReport {
  revision: string;
  outcome?: "complete" | "failed" | "cancelled";
  files: { file: Source; status: "read" | "missing" | "unavailable"; rows: number; invalid: number }[];
  segments: number;
  signals: (Signal & { episode: string })[];
  omitted: number;
}
