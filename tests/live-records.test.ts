import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import LivePage from "../web/src/pages/pentests/LivePage";
import { buildLiveSnapshot } from "../src/harnesses/pentest/live-audit";
import type { PentestRun } from "../src/shared/pentest";
import { frameAt, liveSnapshot, pendingReviews } from "../web/src/pages/pentests/live-records";
import { liveNeighborhood } from "../web/src/pages/pentests/live-graph";

const start = Date.parse("2026-12-30T14:00:00Z");
const at = (seconds: number) => new Date(start + seconds * 1000).toISOString();
const run: PentestRun = { id: "r", engagementId: "p", startedAt: at(0), phase: "Testing", model: "test", state: "running", findings: 0 };
const log = (records: unknown[]) => records.map(r => JSON.stringify(r)).join("\n");

test("the same UTC cursor drives the selected graph, model turns, calls and results", () => {
  const text = "first\n" + "αβ".repeat(12000) + "\nlast";
  const id = "intent:1";
  const input = buildLiveSnapshot(run, false, {
    events: [
      { at: at(1), event: "graph", op: "node", id, kind: "intent", label: "Catalog review" },
      { at: at(6), event: "graph", op: "node", id: "fact:1", kind: "fact", label: "Total" },
      { at: at(7), event: "graph", op: "edge", source: id, target: "fact:1", kind: "supports" },
      { at: at(8), event: "graph", op: "update", id, data: { status: "closed" } },
      { at: "invalid", event: "graph", op: "node", id: "fact:2", kind: "fact" },
    ],
    transcript: log([
      { event: "model_response", worker: "w1", intent: id, at: at(2), turn: 1, output_text: text,
        tool_calls: [{ name: "index", call_id: "a", arguments: { section: "A" } }] },
      { event: "tool_started", worker: "w1", at: at(3), tool: "index", call_id: "a", elapsed_seconds: 3 },
      { event: "tool_finished", worker: "w1", at: at(5), tool: "index", call_id: "a", elapsed_seconds: 5, stdout: text, returncode: 0 },
      { event: "model_response", worker: "w2", intent: id, turn: 2, output_text: "Unknown clock", elapsed_seconds: 1 },
    ]),
  }, text => text);
  const full = liveSnapshot(input);
  expect(full.partial).toBeTrue();
  const early = frameAt(full, start + 4000);
  expect(early.rows.some(row => row.message === "Unknown clock")).toBeFalse();
  expect(early.rows.find(row => row.kind === "model")?.message).toBe(text);
  expect(early.rows.find(row => row.kind === "model")?.calls[0]?.output).toBeUndefined();
  const call = early.rows.find(row => row.kind === "command");
  expect(call?.parentId).toBe("trace-0");
  expect(call?.status).toBe("running");
  expect(call?.observed).toBeUndefined();
  expect(early.graph.length).toBe(1);
  const before = liveNeighborhood(early.graph, id)!;
  expect(before.totalLinks).toBe(0);
  expect(before.focus.status).toBeUndefined();
  const later = frameAt(full, start + 7000);
  expect(later.rows.find(row => row.kind === "model")!.calls[0]!.output).toBe(text);
  expect(liveNeighborhood(later.graph, id)?.totalLinks).toBe(1);
  expect(liveNeighborhood(later.graph, id)?.focus.status).toBeUndefined();
  expect(liveNeighborhood(full.graph, id)?.focus.status).toBe("closed");
  expect(full.rows.find(row => row.undated && row.kind === "model")?.message).toBe("Unknown clock");
});

test("the planner assessment only appears at its decision event and a receipt is distinct from output", () => {
  const data = buildLiveSnapshot(run, false, {
    events: [{ at: at(15), event: "planner_decision", cycle_id: "reason:cyc-1" }],
    planner: log([{ cycle_id: "reason:cyc-1", at: at(1), status: "decision", round: 1, assessment: "Two records",
      turns: [{ turn_index: 1, at: at(5), raw_output_text: "Reading the list",
        tool_calls: [{ name: "index", call_id: "r", arguments: {}, output_preview: "Returned 12 characters" }] }],
    }]),
  }, t => t);
  const full = liveSnapshot(data);
  expect(frameAt(full, start + 3000).rows).toHaveLength(0);
  expect(frameAt(full, start + 7500).rows.map(row => row.message)).toEqual(["Reading the list"]);
  expect(full.rows.at(-1)?.reason).toBe("Two records");
  expect(full.rows[0]?.calls[0]?.output).toBeUndefined();
  expect(full.rows[0]?.calls[0]?.receipt).toBe("Returned 12 characters");
});

test("operator confirmations never prove input delivery or causal influence", () => {
  const id = "h:12345678-aaaa-bbbb-cccc-111122223333";
  const data = buildLiveSnapshot(run, false, {
    events: [
      { at: at(1), event: "soundwave_chat", id, role: "operator", text: "Compare both sources" },
      { at: at(2), event: "hitl", id, ok: true },
    ],
    transcript: log([
      { event: "model_response", worker: "w1", intent: "intent:1", turn: 1, at: at(3), output_text: "Checking sources" },
      { event: "model_response", worker: "w1", intent: "intent:1", turn: 2, at: at(4), output_text: "See fact:operator:" + id },
    ]),
  }, t => t);
  const { rows } = liveSnapshot(data);
  expect(rows[1]?.guidance).toMatchObject({ receipt: "Accepted", included: false, cited: false });
  expect(rows[2]?.guidance).toBeUndefined();
  expect(rows[3]?.guidance).toMatchObject({ id, included: false, cited: true, receipt: "Accepted" });
});

test("current HITL alerts expire independently of the selected historical frame", () => {
  const events = [
    { event: "recon_gate", at: at(1), status: "open" },
    { event: "operator_check_needed", at: at(2), check_id: "review", question: "Confirm the count?" },
    { event: "otp_request", at: at(3), login: "hidden" },
    { event: "batch_gate", at: at(4), state: "waiting" },
    { event: "session_expired", at: at(5), login: "hidden" },
    { event: "operator_check_answered", at: at(6), check_id: "review", answer: "hidden" },
    { event: "batch_gate", at: at(7), state: "finished" },
    { event: "session_established", at: at(8), login: "hidden" },
    { event: "recon_gate", at: at(9), status: "closed" },
  ];
  const projected = buildLiveSnapshot(run, false, { events }, t => t).run.events;
  expect(JSON.stringify(projected)).not.toContain("hidden");
  expect(pendingReviews(projected.slice(0, 5))).toHaveLength(5);
  expect(pendingReviews(projected)).toEqual([]);
});

test("Live links the current assignment, worker explanation and review to the read-only trace", () => {
  const data = buildLiveSnapshot(run, false, {
    events: [
      { event: "graph", at: at(1), op: "node", kind: "intent", id: "intent:1", label: "Compare register" },
      { event: "operator_check_needed", at: at(2), check_id: "c", requested_by: "w1", question: "Which entry is current?" },
    ],
    transcript: log([
      { event: "model_response", at: at(3), turn: 1, worker: "w1", intent: "intent:1",
        output_text: "Checking both labels", reasoning_text: "The two records disagree.",
        tool_calls: [{ name: "index", call_id: "call", arguments: { section: "A" } }] },
      { event: "tool_finished", at: at(4), worker: "w1", tool: "index", call_id: "call", returncode: 0, stdout: "Two labels" },
    ]),
  }, t => t);
  data.journal.goal = "Confirm the current entry";
  const render = (live: boolean, inspect = false) => renderToStaticMarkup(createElement(LivePage, {
    data, live, inspect, stale: false, liveHref: "#/live", overviewHref: "#/overview",
  }));
  const page = render(true);
  for (const field of ["Compare register", "Confirm the current entry", "Worker 01", "The two records disagree.",
    "Which entry is current?", "Review evidence", "Knowledge graph", "Open full turn", "Pause view"]) {
    expect(page).toContain(field);
  }
  expect(render(false)).not.toContain("Review evidence");
  const inspector = render(true, true);
  expect(inspector).toContain("Review evidence");
  expect(inspector).toContain("Two labels");
  expect(inspector).toContain("Back to Live");
});
