import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { PentestEvent, PentestModelTurnAudit, PentestOrientDossierSnapshot, PentestRunOrientAudit } from "../src/shared/pentest";
import { AuditPanels, changedSections, filterTurns } from "../web/src/pages/pentests/OrientAuditPage";
import { controlCycles, plannerTrail } from "../web/src/pages/pentests/cognition";
import { SecondPlanner } from "../web/src/pages/pentests/SecondPlanner";
import { RUN_TABS, pentestHash } from "../web/src/pages/pentests/routes";

const at = "2026-12-30T12:00:00Z";
const cycle = {
  at, event: "planner_cycle", cycle_id: "reason:cyc-1", round: 1, status: "decision",
  proposed_count: 2, accepted_count: 1, refused_count: 1,
  refused: [{ intent: "intent:declined", rule: "duplicate", reason: "duplicate, password=must_hide", op: "create" }],
};
const graph = {
  at, event: "graph", op: "node", id: cycle.cycle_id, kind: "reason", label: "An assessment",
  data: { produced: ["intent:one"], cites: ["fact:a"], ks: "planner" },
};
const decision = { ...cycle, event: "planner_decision" };
const skipped = { at, event: "planner_cycle", cycle_id: "tick-abc", round: 2, status: "throttled", throttled_reason: "min_interval" };

test("graph, cycle and decision form a single record in either order without double counting", () => {
  for (const events of [[graph, cycle, decision], [decision, graph, cycle], [cycle, graph]]) {
    const rows = controlCycles([...events, skipped]);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({
      orientation: "An assessment", produced: ["intent:one"], cites: ["fact:a"], proposed: 2, accepted: 1, refused: 1,
    });
    expect(rows[1]).toMatchObject({ status: "throttled", orientation: "min_interval", round: 2 });
    const trail = plannerTrail(events);
    expect(trail).toHaveLength(1);
    expect(trail[0]).toMatchObject({ action: "refused", intent: "intent:declined", rule: "duplicate", cycleId: "reason:cyc-1" });
    expect(JSON.stringify([...rows, ...trail])).not.toContain("must_hide");
  }
  expect(controlCycles([graph])[0]?.refused).toBeUndefined();
});

test("the planner audit link keeps the run and engagement ids and exposes recorded counts", () => {
  expect(RUN_TABS).toContainEqual(["audit", "Audit"]);
  const events: PentestEvent[] = [graph, cycle, decision, skipped];
  const html = renderToStaticMarkup(createElement(SecondPlanner, { events, pentestId: "a/b", runId: "r 2" }));
  expect(html).toContain(pentestHash("a/b", "runs", "r 2", "audit"));
  for (const label of ["Proposed 2", "Accepted 1", "Refused 1", "duplicate", "min_interval"]) expect(html).toContain(label);
  expect(html).not.toContain("must_hide");
});

const dossier: PentestOrientDossierSnapshot = {
  rev: 2, round: 1, coversUpToRev: 2, uncertainVigency: true, mandate: { goal: "Review", scope: ["example"] },
  activeState: {}, supersedingDeltas: [], pendencies: [], falsifiedPaths: [], saturatedFamilies: [], lastCycleRefusals: [], evoiTop: [],
};
test("diff compares adjacent content, ignoring metadata and object key order but retaining list order", () => {
  const before = { ...dossier, pendencies: ["one", "two"] };
  const next = { ...before, rev: 5, mandate: { scope: ["example"], goal: "Review" } };
  expect(changedSections(before, next)).toEqual([]);
  expect(changedSections(before, { ...next, pendencies: ["two", "one"] })).toEqual([["pendencies", "Open items"]]);
});

test("turn filters distinguish supplied summaries, model text, tool refusals and failing results", () => {
  const turn = { at, turn: 1, worker: "w1", intent: "intent:one", model: "example", toolCalls: [], toolResults: [] };
  const turns: PentestModelTurnAudit[] = [
    { ...turn, rawOutput: "model text" },
    { ...turn, turn: 2, reasoning: "summary" },
    { ...turn, turn: 3, toolCalls: [{ callId: "id", name: "example", arguments: {}, refused: true }] },
    { ...turn, turn: 4, toolResults: [{ callId: "id", name: "example", output: "", exitCode: 1 }] },
    { ...turn, turn: 5, toolResults: [{ callId: "id", name: "example", output: "ok", exitCode: 0 }] },
  ];
  expect(filterTurns(turns, "all")).toEqual(turns);
  expect(filterTurns(turns, "summaries").map((row) => row.turn)).toEqual([2]);
  expect(filterTurns(turns, "replies").map((row) => row.turn)).toEqual([1]);
  expect(filterTurns(turns, "errors").map((row) => row.turn)).toEqual([3, 4]);
  expect(filterTurns(turns, "tools").map((row) => row.turn)).toEqual([3, 4, 5]);
});

test("audit renders a redacted record as inert text, even with an incomplete snapshot and a later skipped tick", () => {
  const record = {
    cycleId: "reason:cyc-1", round: 1, at, status: "decision", orientRev: 2, assessment: "<script>hostile()</script>",
    proposedCount: 5, acceptedIntents: ["intent:a"], refusedIntents: [{ intent: "intent:b", reason: "Duplicate proposal", rule: "duplicate" }],
    steered: ["intent:c"], killed: ["intent:d"], superseded: [], reopened: ["intent:e"], merged: [], turns: [], evoiTop: [],
  };
  const audit: PentestRunOrientAudit = {
    available: true, partial: true, cycles: [record, {
      ...record, cycleId: "tick-abc", round: 2, status: "throttled", assessment: "", throttledReason: "min_interval",
    }], dossiers: [dossier], diagnostics: [{ id: "refused", label: "Refusals", value: "1", detail: "One duplicate", panel: "planner" }],
    intentScorecard: [], toolUsage: [{ name: "example", delivered: 2, invoked: 0 }],
  };
  const html = renderToStaticMarkup(createElement(AuditPanels, { audit, live: false }));
  for (const label of ["Partial records", "Accepted 4", "Duplicate proposal", "Current state uncertain", "Unused", "No worker intents"]) {
    expect(html).toContain(label);
  }
  expect(html).toContain("&lt;script&gt;hostile()&lt;/script&gt;");
  expect(html).not.toContain("<script>");
  expect(html).not.toMatch(/Run again|Resume|Approve|Start testing|Stop pentest/);
});
