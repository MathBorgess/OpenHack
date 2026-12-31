import type { PentestPause, PentestReportFinding, RunState } from "./pentest";

/** Who or what a statement rests on. Text a model wrote is always inferred. */
export type PlanBasis = "observed" | "inferred" | "declared" | "unknown";

/** One statement of the plan. Without `text` the run kept no record of it: that is never a zero or a pass. */
export interface PlanFact { text?: string; basis: PlanBasis }
/** A bounded list that always says how many there are. */
export interface PlanList<T> { items: T[]; total: number }

/** `pending` is for a run still at work; `none` means there was nothing to check, by the engine's own count. */
export type PlanResult = "met" | "not_met" | "pending" | "none" | "not_recorded";
export interface PlanCriterion { result: PlanResult; detail?: string }

export type PlanPhaseId = "pre" | "recon" | "model" | "identify" | "prove" | "impact" | "close";
/** What each phase is for. This describes the method, not what the run did: only recorded signals decide the results. */
export const PLAN_PHASES: Record<PlanPhaseId, { name: string; activity: string; entry: string; exit: string }> = {
  pre: { name: "Pre-engagement", activity: "Agree on the scope, the rules and who authorized the test.", entry: "A saved pentest", exit: "Authorization confirmed and target in scope" },
  recon: { name: "Autonomous recon", activity: "The engine follows links, reads scripts and tries common paths. The operator does not list endpoints.", entry: "Run started", exit: "Map finished" },
  model: { name: "Threat model", activity: "List what could go wrong at each trust boundary.", entry: "First route found", exit: "Threats listed" },
  identify: { name: "Identification", activity: "Test one idea at a time, per route and role.", entry: "A known route", exit: "A verdict with evidence for every task" },
  prove: { name: "Proof", activity: "Check each candidate again, then run a proof and its control.", entry: "A candidate", exit: "Each candidate confirmed, not proven or rejected" },
  impact: { name: "Limited impact", activity: "Show the least that proves the impact. No persistence.", entry: "A confirmed finding", exit: "A verdict with evidence for every impact task" },
  close: { name: "Close-out", activity: "Report, fixes, retest and cleanup.", entry: "Testing ended", exit: "Every item resolved" },
};

export type PlanPhaseState = "not_started" | "running" | "pending" | "ended" | "gaps" | "none";
export type PlanTaskState = "waiting" | "running" | "candidate" | "closed" | "blocked" | "stopped" | "replaced" | "interrupted" | "unknown";
export interface PlanTask { label: string; state: PlanTaskState; worker?: string }
export interface PlanPhase {
  id: PlanPhaseId;
  state: PlanPhaseState;
  summary: PlanFact;
  entry: PlanCriterion;
  exit: PlanCriterion;
  facts: PlanFact[];
  /** Tool calls by name. Absent when the run kept none, or is still at work. */
  tools?: PlanList<{ name: string; calls: number }>;
  tasks?: PlanList<PlanTask> & { counts: Partial<Record<PlanTaskState, number>> };
}

export interface PlanHost { host: string; kind: "target_scope" | "osint_provider"; at: string; /** Recorded on a stopped run: it takes effect on Resume. */ onResume: boolean }
export interface PlanDecision { at: string; actor: "Operator" | "Planner" | "Engine"; text: string; reason?: string; basis: PlanBasis }
export interface PlanFinding {
  /** The engine's id. Only findings in the report's own list have a page to open. */
  id: string;
  key?: string;
  title: string;
  place?: string;
  severity: PentestReportFinding["severity"];
  /** The validator did not rate it: the severity follows the tester's confidence. */
  provisional: boolean;
  cwe?: string;
  cvss?: number;
  status: "confirmed" | "unvalidated" | "unproven" | "rejected";
  /** The engine ran the proof and it worked. */
  proven: boolean;
  triage?: "open" | "resolved" | "dismissed";
  triagedAt?: string;
  fix?: string;
}

export type PlanWaiting = "recon_gate" | "batch_gate" | "code" | "check" | "allowlist" | "usage_limit";

/** The run read as a pentest plan and its record (GET /api/pentests/<id>/runs/<runId>/plan). Read only and redacted. */
export interface PentestRunPlan {
  schema: 1;
  mode: "live" | "finished";
  preset?: "baseline" | "artex_full";
  asOf: string;
  /** Some records could not be read, so counts cover only what was. */
  partial: boolean;
  parts: number;
  scope: {
    /** False: the rules and the authorization are the pentest's current settings, not this run's record. */
    recorded: boolean;
    authorizedBy: PlanFact;
    reference: PlanFact;
    hosts: PlanList<string>;
    /** False: the hosts too are the current settings. */
    hostsRecorded: boolean;
    added: PlanHost[];
    refused?: number;
    /** Lines of the notes that read like an exclusion. The proxy does not enforce them. */
    exclusions: string[];
    notes?: string;
    rules: string[];
    accounts: { label: string; role: string }[];
    source?: boolean;
  };
  now?: {
    waiting: PlanWaiting[];
    until?: string;
    busy: number;
    workers?: number;
    secondsLeft?: number;
    tasks: PlanList<PlanTask>;
  };
  outcome?: { state: RunState; paused?: PentestPause; interrupted: boolean; reason: PlanFact };
  counts: Record<PlanFinding["status"], number>;
  phases: PlanPhase[];
  decisions: PlanList<PlanDecision>;
  guardrailBlocks: number;
  findings: PlanList<PlanFinding>;
  /** Absent while the run works: these are written when it ends. */
  limits?: PlanFact[];
  missing: string[];
}
