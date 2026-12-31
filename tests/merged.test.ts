import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { redactor } from "../src/harnesses/pentest/activity";
import { buildLiveSnapshot } from "../src/harnesses/pentest/live-audit";
import { buildOrientAudit } from "../src/harnesses/pentest/orient-audit";
import type { PentestEvent, PentestRun } from "../src/shared/pentest";
import { controlCycles, plannerTrail } from "../web/src/pages/pentests/cognition";
import { liveSnapshot } from "../web/src/pages/pentests/live-records";
import { AuditPanels } from "../web/src/pages/pentests/OrientAuditPage";
import { buildTaskAudit } from "../web/src/pages/pentests/task-audit";
import TasksPage from "../web/src/pages/pentests/TasksPage";

// The records follow what the engine writes: one update carries the evidence, the counts and the notes.
const at = "2026-12-30T12:30:00Z";
const run: PentestRun = { id: "run", engagementId: "eng", state: "complete", startedAt: at, phase: "Review", findings: 0, model: "example" };
const update = (data: object): PentestEvent => ({ at, event: "graph", op: "update", id: "intent:orders", data });
const events: PentestEvent[] = [
  { at, event: "graph", op: "node", kind: "intent", id: "intent:orders", label: "Check orders", data: { status: "open", priority: 5 } },
  update({ evidence_ids: ["probe:0007"], merge_count: 2, priority: 8,
    merges: [{ n: 2, at, by: "planner", from: "intent:again", cites: ["probe:0007"], note: "target said zz-note" }] }),
  update({ merge_delivered: 1 }),
];
const ledger = { cycle_id: "reason:cyc-1", round: 1, at, status: "decision", proposed_count: 1 };
const merge = { intent: "intent:again", into: "intent:orders", status: "claimed", evidence: ["probe:0007"] };
const audit = (row: object) => buildOrientAudit({ dossiers: [], "graph.jsonl": "{}", "transcript.jsonl": "{}",
  "planner-audit.jsonl": JSON.stringify({ ...ledger, ...row }) }, redactor([]));

test("a merge counts apart from accepted and refused, and an older cycle has none", () => {
  const result = audit({ merged_intents: [merge] });
  expect(result.partial).toBe(false);
  expect(result.cycles[0]).toMatchObject({ acceptedIntents: [], refusedIntents: [], merged: [merge] });
  expect(result.diagnostics.find(item => item.id === "empty")!.value).toBe("0 / 1");
  const html = renderToStaticMarkup(createElement(AuditPanels, { audit: result, live: false }));
  for (const text of ["Accepted 0", "Merged 1", "Refused 0", "Evidence added to intent:orders (claimed): probe:0007"]) expect(html).toContain(text);
  const older = audit({ accepted_intents: ["intent:a"] });
  expect(older.partial).toBe(false);
  expect(older.cycles[0]!.merged).toEqual([]);
  for (const merged_intents of [[{}], ["intent:again"], [{ intent: "intent:again" }]]) expect(audit({ merged_intents }).partial).toBe(true);
});

test("Tasks and Live show how much evidence was added, never the note or an unknown status", () => {
  const cycle = { ...ledger, merged_intents: [{ ...merge, status: "zz-status" }] };
  const live = buildLiveSnapshot(run, false, { events, planner: JSON.stringify(cycle) }, text => text);
  expect(JSON.stringify(live)).not.toMatch(/zz-note|zz-status|merges/);
  const [task] = buildTaskAudit(live, liveSnapshot(live).rows);
  expect(task).toMatchObject({ priority: 8, additions: { count: 2, delivered: 1 } });
  const page = (data: typeof live) => renderToStaticMarkup(createElement(TasksPage, { data, live: false, stale: false, overviewHref: "#/overview" }));
  expect(page(live)).toMatch(/Evidence added 2 times from\s+repeated proposals\. 1 not delivered to a worker\./);
  expect(page(buildLiveSnapshot(run, false, { events: events.slice(0, 1) }, text => text))).not.toContain("Evidence added");
});

test("Tasks says what became of evidence that came too late, and nothing for an unknown outcome", () => {
  const page = (data: object) => {
    const live = buildLiveSnapshot(run, false, { events: [...events, update(data)] }, text => text);
    return renderToStaticMarkup(createElement(TasksPage, { data: live, live: false, stale: false, overviewHref: "#/overview" }));
  };
  expect(page({ merge_settled: 2, merge_outcome: "moved" })).toContain("1 not delivered to a worker: passed to the task that continues this one.");
  expect(page({ merge_settled: 2, merge_outcome: "unread" })).toContain("set aside, its requests are missing from the record.");
  const unknown = page({ merge_settled: 2, merge_outcome: "zz-outcome" });
  expect(unknown).toContain("1 not delivered to a worker.");
  expect(unknown).not.toContain("zz-outcome");
});

test("Second planner names a merge, even one that raised the priority, and nothing for its delivery", () => {
  expect(plannerTrail(events).map(item => item.action)).toEqual(["emitted", "merged"]);
  expect(plannerTrail(events)[1]).toMatchObject({ intentId: "intent:orders", cites: ["probe:0007"] });
  const decision = { at, event: "planner_decision", cycle_id: "reason:cyc-1", status: "decision", proposed_count: 1, accepted_count: 0,
    merged_count: 1, refused_count: 0, refused: [] } as unknown as PentestEvent;
  expect(controlCycles([decision])[0]).toMatchObject({ proposed: 1, accepted: 0, merged: 1, refused: 0 });
});
