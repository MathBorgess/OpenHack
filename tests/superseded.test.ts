import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { redactor } from "../src/harnesses/pentest/activity";
import { buildLiveSnapshot } from "../src/harnesses/pentest/live-audit";
import { buildMastAudit } from "../src/harnesses/pentest/mast";
import { buildOrientAudit } from "../src/harnesses/pentest/orient-audit";
import type { PentestEvent, PentestRun, PentestRunActivity, PentestRunDetail, PentestTraceEntry } from "../src/shared/pentest";
import { investigationsByPriority, matchesInvestigationFilter, plannerTrail } from "../web/src/pages/pentests/cognition";
import { liveSnapshot } from "../web/src/pages/pentests/live-records";
import { AuditPanels } from "../web/src/pages/pentests/OrientAuditPage";
import { Assignments, traceGroups } from "../web/src/pages/pentests/PentestRunPage";
import { NodeDetail, graphFromEvents } from "../web/src/pages/pentests/RunGraph";
import { SecondPlanner } from "../web/src/pages/pentests/SecondPlanner";
import { buildTaskAudit } from "../web/src/pages/pentests/task-audit";
import { matchesTask } from "../web/src/pages/pentests/task-queue";
import TasksPage from "../web/src/pages/pentests/TasksPage";

// The records follow the contract frozen with the engine: one update carries the status, the replacement and the reason.
const at = "2026-12-30T12:30:00Z";
const run: PentestRun = { id: "run", engagementId: "eng", state: "complete", startedAt: at, phase: "Review", findings: 0, model: "example" };
const node = (id: string, label: string, data: object, kind = "intent"): PentestEvent => ({ at, event: "graph", op: "node", kind, id, label, data });
const retired = { status: "superseded", superseded_by: "intent:new-idor", planner_action: "superseded", reason: "Narrower task" };
const events: PentestEvent[] = [
  node("intent:old-idor", "Check accounts", { status: "open", priority: 8, last_error: "worker error" }),
  node("intent:new-idor", "Check invoices", { status: "claimed", worker: "w1", priority: 6 }),
  { at, event: "graph", op: "update", id: "intent:old-idor", data: retired },
  { at, event: "graph", op: "edge", source: "intent:new-idor", target: "intent:old-idor", kind: "supersedes" },
  node("fact:1", "Expired session", { superseded_by: "fact:2" }, "fact"),
];
const snapshot = (rows: PentestEvent[]) => buildLiveSnapshot(run, false, { events: rows }, text => text);
const page = (rows: PentestEvent[]) =>
  renderToStaticMarkup(createElement(TasksPage, { data: snapshot(rows), live: false, stale: false, overviewHref: "#/overview" }));

const planner = (rows: PentestEvent[], selectedId: string) => renderToStaticMarkup(createElement(SecondPlanner,
  { events: rows, live: true, pentestId: "p", runId: "r", selectedId, onSelectNode() {} }));
/** The expanded card of the replaced task, without the planner trail, which repeats its reason. */
const card = (rows: PentestEvent[]) => planner(rows, "intent:old-idor").split('class="rg-inv-expanded"')[1]!.split("</li>")[0]!;
const detail = (rows: PentestEvent[]) => renderToStaticMarkup(createElement(NodeDetail, {
  node: graphFromEvents(rows).nodes.get("intent:old-idor")!, investigation: investigationsByPriority(rows).find(item => item.id === "intent:old-idor"),
  connections: [], onSelect() {}, onClose() {},
})).split("<details")[0]!;

test("Live and Tasks keep the state and link the replacement without publishing raw ids", () => {
  const live = snapshot(events);
  expect(JSON.stringify(live)).not.toMatch(/new-idor|old-idor|fact:2/);
  const tasks = buildTaskAudit(live, liveSnapshot(live).rows);
  const [old, next] = tasks;
  expect(old).toMatchObject({ title: "Check accounts", status: "superseded", summary: "Narrower task",
    supersededBy: { key: next!.storageKey, title: "Check invoices" } });
  expect(next!.supersededBy).toBeUndefined();
  expect(matchesTask(old!, "Closed", "", new Set())).toBe(true);
  expect(matchesTask(old!, "Open", "", new Set())).toBe(false);
  expect(page(events)).toMatch(/Superseded by <button[^>]*>Check invoices/);
});

test("a replacement is named only when the status is superseded, and may be missing", () => {
  const open = events.map(event => event.op === "update" ? { ...event, data: { ...retired, status: "open" } } : event);
  expect(page(open)).not.toContain("Superseded by");
  expect(investigationsByPriority(open)[0]!.supersededBy).toBeUndefined();
  for (const html of [card(open), detail(open)]) expect(html).not.toMatch(/Superseded by|Check invoices/);
  for (const html of [card(events), detail(events)]) expect(html).toMatch(/Superseded by<.*<button[^>]*><span[^>]*>Check invoices.*Narrower task/);
  const missing = events.filter(event => event.id !== "intent:new-idor");
  expect(page(missing)).toContain("Superseded by a task missing from this snapshot");
  for (const html of [card(missing), detail(missing)]) expect(html).toMatch(/A task missing from this record.*Narrower task/);
});

test("the journal's seq changes nothing", () => {
  expect(snapshot(events.map((event, seq) => ({ ...event, seq })))).toEqual(snapshot(events));
});

const ledger = { cycle_id: "reason:cyc-1", round: 1, at, status: "decision", proposed_count: 1 };
const audit = (row: object, transcript: object[] = []) => buildOrientAudit({
  dossiers: [], "graph.jsonl": "{}", "transcript.jsonl": transcript.map(line => JSON.stringify(line)).join("\n") || "{}",
  "planner-audit.jsonl": JSON.stringify({ ...ledger, ...row }),
}, redactor([]));

test("a cycle counts superseded apart from killed, and an older cycle has none", () => {
  const result = audit({ superseded: [{ intent: "intent:old", by: "intent:new" }] });
  expect(result.partial).toBe(false);
  expect(result.cycles[0]).toMatchObject({ killed: [], superseded: [{ intent: "intent:old", by: "intent:new" }] });
  expect(result.diagnostics.find(item => item.id === "empty")!.value).toBe("0 / 1");
  const html = renderToStaticMarkup(createElement(AuditPanels, { audit: result, live: false }));
  for (const text of ["Accepted 1", "Supersede", "Superseded by intent:new"]) expect(html).toContain(text);
  const older = audit({ killed: ["intent:old"] });
  expect(older.partial).toBe(false);
  expect(older.cycles[0]!.superseded).toEqual([]);
  expect(audit({}).partial).toBe(true);
});

test("a damaged superseded entry leaves the cycle partial instead of an accepted action", () => {
  for (const superseded of [[{}], [{ by: "intent:new" }], ["intent:old"]]) {
    const result = audit({ superseded });
    expect(result.partial).toBe(true);
    expect(result.cycles[0]!.superseded).toEqual([]);
  }
  const unnamed = audit({ superseded: [{ intent: "intent:old" }] });
  expect(unnamed.partial).toBe(true);
  expect(unnamed.cycles[0]!.superseded).toEqual([{ intent: "intent:old", by: "" }]);
});

test("the MAST audit keeps the superseded label and does not read the state as completed work", async () => {
  const update = (status: string) => ({ at, event: "graph", op: "update", id: "intent:a", data: { status } });
  const journals: Record<string, object[]> = {
    events: [node("intent:a", "A", { status: "open" }), update("superseded"), update("open")],
    trace: [{ event: "intent_closed", intent: "intent:a", outcome: "superseded" }],
  };
  const report = await buildMastAudit(async file => journals[file]?.map(row => JSON.stringify(row)).join("\n"));
  expect(report.signals.map(signal => signal.mode)).toEqual(["1.1"]);
  expect(report.signals[0]!.refs[0]!.record).toBe("intent_closed · superseded");
});

test("the new refusal rules are known and read as plain English; the others stay as recorded", () => {
  const refusals = { queue_full: 4, task_not_waiting: 3, unknown_replacement: 2, reopen_limit: 1, route_family_saturated: 1, child_limit: 2, depth_limit: 1, out_of_scope: 1 };
  const result = audit({ refused_intents: [{ intent: "intent:a", rule: "queue_full", reason: "16 waiting", op: "create" }] }, [
    { event: "swarm_started", workers: 1, active_seconds: 0, elapsed_seconds: 1 },
    { event: "swarm_refusals", refusals, elapsed_seconds: 2 },
  ]);
  expect(result.swarm![0]!.refusals).toEqual(refusals);
  expect(result.diagnostics.find(item => item.id === "refused")!.detail).toBe("Task queue full × 1");
  const html = renderToStaticMarkup(createElement(AuditPanels, { audit: result, live: false }));
  for (const text of ["Task queue full 4", "Task no longer waiting 3", "Replacement task not available 2", "Reopen limit reached 1",
    "route family saturated 1", "Follow-up limit of a task reached 2", "Follow-ups too deep 1", "Outside the scope 1"]) expect(html).toContain(text);
  expect(html).not.toContain("queue_full");
});

test("Second planner ranks a superseded intent last, never as blocked, and takes no commands for it", () => {
  const [old, next] = investigationsByPriority(events);
  expect(old).toMatchObject({ status: "superseded", supersededBy: { id: "intent:new-idor", label: "Check invoices" } });
  expect(old!.blockReason ?? old!.lastError).toBeUndefined();
  expect(matchesInvestigationFilter(old!, "blocked")).toBe(false);
  expect(matchesInvestigationFilter(old!, "active")).toBe(false);
  expect(matchesInvestigationFilter(next!, "active")).toBe(true);
  expect(plannerTrail(events).at(-1)).toMatchObject({ action: "superseded", intentId: "intent:old-idor", reason: "Narrower task" });
  const html = (selectedId: string) => planner(events, selectedId);
  const steer = (text: string) => /<button[^>]*>Steer/.exec(text)![0];
  expect(html("intent:old-idor")).toContain("Superseded by");
  expect(steer(html("intent:old-idor"))).toContain("disabled");
  expect(steer(html("intent:new-idor"))).not.toContain("disabled");
});

test("Assignments and Trace do not report a superseded task as completed or tested", () => {
  const detail = { ...run, events: events.filter(event => event.id !== "intent:new-idor").concat(
    node("intent:new-idor", "Check invoices", { status: "clean", worker: "w1" })) } as PentestRunDetail;
  const activity = { trace: [], setup: {} } as unknown as PentestRunActivity;
  const html = renderToStaticMarkup(createElement(Assignments, { run: detail, activity }));
  expect(html).toContain("2 assignments · 1 completed");
  expect(html).toMatch(/aria-label="Superseded".*Check accounts<\/span><span[^>]*>Superseded<\/span>/);
  expect(html).toMatch(/Superseded by<\/span><button[^>]*>Check invoices/);
  expect(html.match(/No new findings/g)).toHaveLength(1);
  const entry = { t: 0, kind: "phase", stage: "testing", title: "Started", worker: "w1" } as PentestTraceEntry;
  const testers = traceGroups(detail, [entry], ["testing|w1|Check accounts"]).find(group => group.title === "Testing")!;
  expect(testers.agents[0]!.detail).toBe("w1 · superseded");
});
