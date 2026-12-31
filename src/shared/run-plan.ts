import { PENTEST_WORKERS, type EngagementSettings, type PentestPause, type PentestReportFinding, type RunState } from "./pentest";

/** Who or what a statement rests on. Text a model wrote is always inferred. */
export type PlanBasis = "observed" | "inferred" | "declared" | "unknown";

/** One statement of the plan. Without `text` the run kept no record of it: that is never a zero or a pass. */
export interface PlanFact { text?: string; basis: PlanBasis }
/** A bounded list that always says how many there are. */
export interface PlanList<T> { items: T[]; total: number }

/** What a run was for, taken by the engine from the notes and the target. */
export type PlanObjectiveId = "business_goals" | "security_requirements" | "compliance_frameworks";
export type PlanObjectives = Record<PlanObjectiveId, PlanList<PlanFact & { source?: string }>>;
/** What the engine saw of the target. An empty list was not recorded: it never means that there is none. */
export interface PlanInventory {
  hosts: PlanList<string>;
  apis: PlanList<{ host?: string; route: string }>;
  components: PlanList<{ name: string; version?: string; source?: string }>;
  dataClasses: PlanList<{ name: string; source?: string }>;
  gaps: PlanList<string>;
}

/** The engine starts ARTEX-FULL only when both parts say so. Any other block runs Baseline. */
export const planPreset = (experiment: { preset?: unknown; cognition?: unknown } | undefined): "baseline" | "artex_full" =>
  experiment?.preset === "artex_full" && experiment.cognition === true ? "artex_full" : "baseline";

/** `pending` is for a run still at work; `none` means there was nothing to check, by the engine's own count. */
export type PlanResult = "met" | "not_met" | "pending" | "none" | "not_recorded";
export interface PlanCriterion { result: PlanResult; detail?: string }

export type PlanPhaseId = "pre" | "recon" | "model" | "identify" | "prove" | "impact" | "close";
/** What each phase is for. This describes the method, not what the run did: only recorded signals decide the results. */
export const PLAN_PHASES: Record<PlanPhaseId, { name: string; activity: string; technique: string; entry: string; exit: string }> = {
  pre: { name: "Pre-engagement", activity: "Agree on the scope, the rules and who authorized the test.", technique: "Settings saved with the pentest and checked by the engine", entry: "A saved pentest", exit: "Authorization confirmed and target in scope" },
  recon: { name: "Autonomous recon", activity: "The engine follows links, reads scripts and tries common paths. The operator does not list endpoints.", technique: "Crawling, script reading and wordlists", entry: "Run started", exit: "Map finished" },
  model: { name: "Threat model", activity: "List what could go wrong at each trust boundary.", technique: "STRIDE at each trust boundary, with one threat catalogue", entry: "First route found", exit: "Threats listed" },
  identify: { name: "Identification", activity: "Test one idea at a time, per route and role.", technique: "Requests that change one thing, compared with a normal one", entry: "A known route", exit: "A verdict with evidence for every task" },
  prove: { name: "Proof", activity: "Check each candidate again, then run a proof and its control.", technique: "A separate validation, then the proof beside a control", entry: "A candidate", exit: "Each candidate confirmed, not proven or rejected" },
  impact: { name: "Limited impact", activity: "Show the least that proves the impact. No persistence.", technique: "The smallest demonstration that the rules allow", entry: "A confirmed finding", exit: "A verdict with evidence for every impact task" },
  close: { name: "Close-out", activity: "Report, fixes, retest and cleanup.", technique: "Report built from the saved records", entry: "Testing ended", exit: "Every item resolved" },
};

export type PlanPhaseState = "not_started" | "running" | "pending" | "ended" | "gaps" | "none";
export type PlanTaskState = "waiting" | "running" | "candidate" | "closed" | "blocked" | "stopped" | "replaced" | "interrupted" | "unknown";
export interface PlanTask { label: string; state: PlanTaskState; worker?: string; /** The run-scoped key that opens it in Tasks and in Trace. */ key?: string }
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
  vector?: string;
  /** Who wrote the vector. Absent when the run did not say. */
  cvssOrigin?: "validator" | "rule";
  /** What a later run of its proof showed. It never changes the status or the mark. */
  retest?: PlanRetest;
  /** For a confirmed finding only. */
  impact?: PlanImpact;
  status: "confirmed" | "unvalidated" | "unproven" | "rejected";
  /** The engine ran the proof and it worked. */
  proven: boolean;
  triage?: "open" | "resolved" | "dismissed";
  triagedAt?: string;
  fix?: string;
  /** `fix` is only the start of the recorded text. */
  fixCut?: boolean;
}

export interface PlanRetest { result: "reproduced" | "not_reproduced" | "inconclusive"; reason?: string }
/** What a confirmed finding means. Each part has its own basis: inferred, declared, then observed. */
export interface PlanImpact {
  /** The threats it stands under, in the catalogue's words. Inferred. */
  consequence: { threat: string; text: string }[];
  /** Linked only by words they share, which are listed. The basis is that of the objective itself. */
  objectives: { id: PlanObjectiveId; text: string; basis: PlanBasis; words: string[] }[];
  asset: PlanFact;
  /** Kinds of data that the inventory recorded on the same route group. */
  data: string[];
}
/** One position in the order of the fixes. */
export interface PlanFix { /** Its place in `findings.items`. */ finding: number; why: string[]; /** Why it comes after the one before it. */ below?: string }

export const PLAN_TREE_TYPES = ["and", "or", "precondition", "step", "evidence"] as const;
export const PLAN_TREE_STATES = ["met", "missing", "testing", "confirmed", "falsified", "inconclusive", "superseded", "not_tested"] as const;
export interface PlanTreeNode {
  text: string;
  type?: (typeof PLAN_TREE_TYPES)[number];
  /** As the engine recorded it. It is not a verdict on the threat. */
  state?: (typeof PLAN_TREE_STATES)[number];
  task?: PlanTask;
  record?: string;
  children: PlanTreeNode[];
}
export interface PlanTree { goal?: string; nodes: PlanTreeNode[]; total: number; capec: string[]; attack: string[] }

/** The parts of a layered score, as the engine names them. */
export const PRIORITY_PARTS = ["base", "evidence", "corroboration", "pasta", "failures", "age"] as const;
/** The last time the engine compared a layered order with the order in use. The layered one chose no task. */
export interface TaskRank {
  at: string;
  /** 1 operator, 2 proof of a finding, 3 score. */
  layer?: 1 | 2 | 3;
  score?: number;
  parts: Partial<Record<(typeof PRIORITY_PARTS)[number], number>>;
  /** Which order picked this task. Absent when one of the two picks was not recorded. */
  pick?: { now: boolean; layers: boolean; /** What the other order picked. */ other?: string };
}
type TreeStep = Pick<PlanTreeNode, "text" | "type" | "state">;
/** The way from the top of an attack tree down to one task. */
export interface LiveBranch { threat?: { key: string; text: string }; goal?: string; path: TreeStep[]; /** Preconditions on the way. */ needs: TreeStep[] }
/** What Tasks shows beside the work itself. Each part is absent when the run did not record it. */
export interface LiveTaskPlan {
  rank?: TaskRank;
  /** The threats the task names. Empty for one that is not in the recorded model. */
  threats?: PlanList<{ key?: string; text?: string }>;
  branches?: PlanList<LiveBranch>;
  capec?: string[];
  attack?: string[];
  /** Added by a worker, not by the planner. */
  origin?: { worker?: string; parent?: string; depth?: number };
}
export interface LiveTaskPlans { byId: Record<string, LiveTaskPlan>; /** Choices where both orders were recorded, and those where they agreed. */ compared: number; same: number }

/** Something the run changed on the target. */
export interface PlanChange {
  at: string;
  text: string;
  /** `stated` by the tester, or `seen` in a request. */
  kind?: "stated" | "seen";
  place?: string;
  /** Nobody checks a cleanup, so no value says that it is done. */
  cleanup: "undone_claimed" | "pending" | "unknown";
  worker?: string;
  task?: PlanTask;
  probe?: string;
}

export type PlanStride = "S" | "T" | "R" | "I" | "D" | "E";
export type PlanBoundaryId = "network" | "authentication" | "ownership" | "privilege" | "browser_origin" | "internal" | "third_party";
/** Most pressing first: a cell with several threats shows the first of these. */
export const PLAN_THREAT_STATES = ["confirmed", "lead", "testing", "inconclusive", "not_tested", "no_effect", "excluded", "unverifiable"] as const;
export type PlanThreatState = (typeof PLAN_THREAT_STATES)[number];

/**
 * What the engine writes when threats guide the tests (ARTEX-FULL only). Baseline and older runs have none, so every
 * reader treats it, and each field, as optional. Each event is the whole list at that revision, and the last one counts: events survive
 * a Resume. A task names the threats it tests in its graph data, as `threat_ids`.
 *
 * It carries no state on purpose. The page works the state out from findings, tasks, probes and coverage, so an event
 * can never declare a threat tested, closed or excluded.
 */
export interface PentestThreatModelEvent {
  event: "threat_model";
  at: string;
  /** Grows by one each time the list changes. */
  revision: number;
  /** `version` of threat_catalogue.json. */
  catalogue: number;
  /** All the threats found, including those over the engine's limit of active ones. */
  total: number;
  threats: {
    /** `threat:` and 6 to 64 hex digits. The same threat keeps its id in every revision and after a Resume. */
    id: string;
    /** A rule id of the catalogue. It gives the letter, the boundary, the CWE and the WSTG tests. */
    rule: string;
    /** Host, with its port when it is not the default. Absent when it is not known. */
    host?: string;
    /** The route or its group, starting with "/" and without a query. */
    route: string;
    /** Why it left the model. A retired threat stays in the list. */
    retired?: string;
    attacker?: PlanAttacker;
    /** Why it is plausible here. At most 3. */
    why?: string[];
    /** Known CVEs behind it, with what the local copy of the public lists says. At most 3. */
    kb?: { cve: string; kev?: boolean; epss?: number }[];
    /** Indications at most, 6 of `weaknesses_total`. They never confirm or exclude a threat. */
    weaknesses?: { kind: PlanWeaknessKind; /** Graph node or probe. */ ref?: string; cwe?: string; cve?: string; text: string }[];
    weaknesses_total?: number;
  }[];
}

export type PlanAttacker = "anonymous" | "user" | "second_user" | "privileged";
export type PlanWeaknessKind = "dast" | "cve" | "hypothesis";
/** Something that points at a threat. It has no part in the threat's state. */
export interface PlanWeakness { kind: PlanWeaknessKind; text: string; cwe?: string; cve?: string; task?: PlanTask; /** Where else its record is. */ record?: string }

/** A route group. A missing part was not recorded. */
export interface PlanPlace { host?: string; route?: string }
export type PlanFindingRef = Pick<PlanFinding, "id" | "key" | "title" | "status" | "proven">;
export interface PlanFlow { from: string; to: string; boundary: PlanBoundaryId; evidence: PlanFact; /** The threat behind it, when a finding is the evidence. */ threat?: string }
export interface PlanBoundary {
  id: PlanBoundaryId; name: string; invariant: string;
  exists: PlanFact;
  /** A separate question from `exists`: seeing a login page does not show that the login holds. */
  held: "not_tested" | "inconclusive" | "held" | /** Held on some routes, while another threat on it is a lead or has no clear result. */ "partial" | "crossed" | "mixed";
  threats: number;
  crossed: { key: string; text: string }[];
}
export interface PlanMatrixRow { place: PlanPlace; cells: Partial<Record<PlanStride, { state: PlanThreatState; threat?: string; /** Other threats in the same cell. */ more: number }>> }
export interface PlanThreat {
  /** Stable across refreshes: links use it. */
  key: string;
  text: string;
  place: PlanPlace;
  stride: PlanStride;
  boundary: PlanBoundaryId;
  state: PlanThreatState;
  /** What the state rests on, or what is missing for a better one. */
  reason: string;
  origin: "recorded" | "reconstructed";
  retired?: string;
  /** Routes tried, when there are several. */
  checks?: { conclusive: number; total: number };
  path: Record<"attacker" | "entry" | "boundary" | "weakness" | "impact", PlanFact>;
  /** The engine's own reading, from a recorded model. Absent when it was not recorded. */
  attacker?: PlanAttacker;
  why?: string[];
  kb?: { cve: string; kev?: boolean; epss?: number }[];
  weaknesses?: PlanList<PlanWeakness>;
  tree?: PlanTree;
  /** Records that speak against it. */
  counter: PlanFact[];
  gaps: string[];
  cwe: string;
  wstg: string[];
  top10?: string;
  findings: PlanFindingRef[];
  tasks: (PlanTask & { link: "explicit" | "inferred" })[];
  probes: string[];
}
/** A finding that no threat stood for. */
export interface PlanUnanticipated { finding: PlanFindingRef; reason: "no_cwe" | "no_rule" | "ambiguous" | "no_threat"; cwe?: string; top10?: string }

export interface PlanStandard { id: string; name?: string; states: Partial<Record<PlanThreatState, number>>; /** Findings that no threat stood for. */ unanticipated: number }

export interface PlanThreatModel {
  /** `reconstructed`: classified afterwards from findings and coverage. It did not guide the tests. */
  source: "recorded" | "reconstructed";
  revision?: number;
  /** Attack trees recorded, and how many belong to a threat of this model. Absent when none was recorded. */
  trees?: { linked: number; total: number };
  /** Threats the engine found, those over its limit, and entries this version could not read. */
  listed?: number;
  untracked?: number;
  unreadable?: number;
  editions: { wstg: string; top10: string; /** Where the Top 10 names and CWE lists come from, with their licence. */ credit: string };
  /**
   * Every threat by standard, including those over the limit of the list. A row says what is listed under it, and a
   * test's id beside a threat never means that the test was carried out.
   */
  standards: { top10: PlanStandard[]; wstg: PlanStandard[]; /** Threats whose CWE OWASP maps to no category. */ unmapped: number };
  flows: PlanList<PlanFlow>;
  boundaries: PlanBoundary[];
  matrix: PlanList<PlanMatrixRow>;
  /** Holds every threat that the lists above link to. */
  threats: PlanList<PlanThreat>;
  /** All the threats by state, including those over the limit of the list. */
  states: Partial<Record<PlanThreatState, number>>;
  unanticipated: PlanList<PlanUnanticipated>;
  /** Attempts and tasks that fit more than one row, or none. */
  unplaced: { attempts: number; tasks: number };
}

export type PlanWaiting = "recon_gate" | "batch_gate" | "code" | "check" | "allowlist" | "usage_limit";

/** The run read as a pentest plan and its record (GET /api/pentests/<id>/runs/<runId>/plan). Read only and redacted. */
export interface PentestRunPlan {
  schema: 1;
  /** `preview` is a draft made from the form, before anything runs. */
  mode: "preview" | "live" | "finished";
  preset?: "baseline" | "artex_full";
  asOf: string;
  /** Some records could not be read, so counts cover only what was. */
  partial: boolean;
  parts: number;
  overview: { name: PlanFact; target: PlanFact; run?: string; model?: string; startedAt?: string; finishedAt?: string };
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
    /** Lines of the notes that read like an exclusion, found by wording. The proxy does not enforce them. */
    exclusions: string[];
    notes?: string;
    rules: string[];
    accounts: { label: string; role: string }[];
    source?: boolean;
  };
  /** Absent when the run did not record them, as in Baseline and in older runs. */
  objectives?: PlanObjectives;
  inventory?: PlanInventory;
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
  model: PlanThreatModel;
  decisions: PlanList<PlanDecision>;
  guardrailBlocks: number;
  findings: PlanList<PlanFinding>;
  /** Every finding that was not rejected, in the order to fix. */
  fixes: PlanList<PlanFix>;
  /** Absent when the run recorded no change on the target, which does not mean that there was none. */
  changes?: PlanList<PlanChange>;
  /** The layered order that the engine compared with the one in use. Absent when it was not recorded. */
  ranking?: { compared: number; same: number; tasks: PlanList<Omit<TaskRank, "pick"> & { task: PlanTask }> };
  /** Retests of issues that are not among this run's findings. */
  earlier?: PlanList<PlanRetest & { issue?: string }>;
  /** What this run could not see or did not try. Absent in a preview. */
  gaps?: PlanFact[];
  /** Absent while the run works: these are written when it ends. */
  limits?: PlanFact[];
  /** Absent until the run has a report. */
  closeout?: { fixes: PlanFact; retest: PlanFact; cleanup: PlanFact };
  missing: string[];
}

/** How the New pentest form starts the owner's exclusions. They can take several lines of the notes. */
export const OUT_OF_SCOPE_LEAD = "The owner says this is out of scope and must not be tested:";
/** What the form writes after them. */
const NEXT_IN_FORM = /^(?:Out of scope \(imported|(?:Focus areas|Security concerns|Areas to focus on|Additional context): )/;
const EXCLUSION = /\b(?:out[- ]of[- ]scope|exclud\w*|exclusions?|(?:do not|don['’]t|never) (?:test|touch|access|scan)|must not|stay away|off[- ]limits|fora d[eo] escopo|não testar|exclu[ií]\w*)/i;
/** The lines of the notes that read like an exclusion, and the list below a line that opens one. Found by wording, so others may exist. */
export function planExclusions(notes: string): string[] {
  let list: "form" | "typed" | undefined;
  return notes.split("\n").filter(line => {
    if (NEXT_IN_FORM.test(line) || (list === "typed" && !line.trim())) list = undefined;
    if (line.startsWith(OUT_OF_SCOPE_LEAD)) list = "form";
    else if (!list && EXCLUSION.test(line) && line.trimEnd().endsWith(":")) list = "typed";
    return !!line.trim() && (!!list || EXCLUSION.test(line));
  });
}

/** The rules in words. One that was not recorded is left out, never assumed. */
export function planRules(rules: { destructive?: unknown; scanners?: unknown; rate?: number; minutes?: number; usd?: number; poc?: unknown; invalidTls?: unknown }): string[] {
  const { destructive, scanners, rate, minutes, usd, poc } = rules;
  return [
    ...(typeof destructive === "boolean" ? [destructive ? "Destructive tests allowed" : "Non-destructive"] : []),
    ...(typeof scanners === "boolean" ? [scanners ? "Scanners on" : "Scanners off"] : []),
    ...(rate !== undefined ? [`${rate} requests/s`] : []), ...(minutes !== undefined ? [`${Math.round(minutes)} min`] : []), ...(usd !== undefined ? [`$${usd}`] : []),
    ...(poc === "required" ? ["A finding needs a working proof"] : poc === "attach" ? ["Proofs attached when they work"] : poc === "off" ? ["No proofs"] : []),
    ...(rules.invalidTls === true ? ["Invalid TLS certificates accepted"] : []),
  ];
}

/** What no version records yet, whatever the run did. */
export const PLAN_NEVER_RECORDED = [
  "Who confirmed the start and each Resume, and when. The dialog asks every time, but the answer is not saved.",
  "An emergency contact and a testing window. This version has no field for them.",
];

/**
 * The plan as the form describes it, before a run. It reads no record and asks nobody: it holds what was declared, the
 * method, and nothing else. In particular it never says that the authorization was confirmed.
 */
export function previewPlan(input: EngagementSettings, boundaries: Pick<PlanBoundary, "id" | "name" | "invariant">[]): PentestRunPlan {
  const { rules, budget, credentials } = input;
  const declared = (text: string): PlanFact => text ? { text, basis: "declared" } : { basis: "unknown" };
  const none = { items: [], total: 0 };
  const roles = new Set(credentials.map(item => item.role).filter(Boolean)).size;
  const workers = input.workers ?? PENTEST_WORKERS;
  const preset = planPreset(input.experiment), cognition = preset === "artex_full";
  const exists: Partial<Record<PlanBoundaryId, PlanFact>> = {
    ...(credentials.length ? { authentication: declared(`${credentials.length} test ${credentials.length === 1 ? "account" : "accounts"} declared`) } : {}),
    ...(roles > 1 ? { privilege: declared(`${roles} different roles declared`) } : {}),
  };
  const summaries: Partial<Record<PlanPhaseId, string>> = {
    identify: workers === 1 ? "One tester" : `${workers} workers${cognition ? ". A planner chooses tasks from what recon finds" : ""}`,
  };
  return {
    schema: 1, mode: "preview", preset, asOf: "", partial: false, parts: 1,
    overview: { name: declared(input.name), target: declared(input.targetUrl) },
    scope: {
      recorded: false, authorizedBy: declared(input.authorization.authorizedBy), reference: declared(input.authorization.reference),
      hosts: { items: input.scope.slice(0, 50), total: input.scope.length }, hostsRecorded: false, added: [],
      exclusions: planExclusions(rules.notes), ...(rules.notes ? { notes: rules.notes } : {}),
      rules: planRules({ ...rules, ...budget, rate: rules.maxRequestsPerSecond, invalidTls: rules.acceptInvalidTls, poc: input.poc }),
      accounts: credentials.map(({ label, role }) => ({ label, role })), source: !!input.sourcePath,
    },
    counts: { confirmed: 0, unvalidated: 0, unproven: 0, rejected: 0 },
    phases: (Object.keys(PLAN_PHASES) as PlanPhaseId[]).map(id => ({
      id, state: "not_started", summary: declared(summaries[id] ?? ""), entry: { result: "pending" }, exit: { result: "pending" }, facts: [],
    })),
    model: {
      source: "reconstructed", editions: { wstg: "", top10: "", credit: "" }, standards: { top10: [], wstg: [], unmapped: 0 }, flows: none, matrix: none, threats: none, states: {}, unanticipated: none, unplaced: { attempts: 0, tasks: 0 },
      boundaries: boundaries.map(item => ({ ...item, exists: exists[item.id] ?? { basis: "unknown" }, held: "not_tested", threats: 0, crossed: [] })),
    },
    decisions: none, guardrailBlocks: 0, findings: none, fixes: none,
    missing: [...(credentials.length < 2 ? ["A second test account. Without one, access between two accounts cannot be compared."] : []), ...PLAN_NEVER_RECORDED],
  };
}
