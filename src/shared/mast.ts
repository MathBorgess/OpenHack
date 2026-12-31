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
export interface Signal {
  mode: string; level: "signal" | "context" | "clear";
  title: string; detail: string; limit: string; refs: Evidence[];
}
export interface Mode {
  id: string; name: string; question: string; required: string; alternative: string; next: string; verify: string;
}
export interface MastReport {
  revision: string;
  files: { file: Source; status: "read" | "missing" | "unavailable"; rows: number; invalid: number }[];
  segments: number;
  signals: (Signal & { episode: string })[];
  omitted: number;
}
