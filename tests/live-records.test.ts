import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import LivePage from "../web/src/pages/pentests/LivePage";
import { buildLiveSnapshot } from "../src/harnesses/pentest/live-audit";
import type { PentestRun } from "../src/shared/pentest";
import { frameAt, liveSnapshot, pendingReviews, turnNavigation, type LiveRecord } from "../web/src/pages/pentests/live-records";
import { liveNeighborhood } from "../web/src/pages/pentests/live-graph";

const start = Date.parse("2026-12-30T14:00:00Z");
const at = (seconds: number) => new Date(start + seconds * 1000).toISOString();
const run: PentestRun = { id: "r", engagementId: "p", startedAt: at(0), phase: "Testing", model: "test", state: "running", findings: 0 };
const log = (records: unknown[]) => records.map(r => JSON.stringify(r)).join("\n");

test("turns follow the recorded agent across assignments without conflating aliases or tool events", () => {
  const model = { event: "model_response", worker: "w1", intent: "intent:1", turn: 1 };
  const data = buildLiveSnapshot(run, false, {
    events: [{ at: at(3), event: "soundwave_chat", id: "n", role: "operator", text: "Check both tables" }],
    transcript: log([
      { ...model, at: at(1), tool_calls: [{ name: "compare", call_id: "m" }] },
      { event: "tool_started", worker: "w1", at: at(2), tool: "compare", call_id: "m" },
      { ...model, at: at(4), worker: "w01" },
      { ...model, at: at(5), worker: "w2" },
      { ...model, at: at(6), intent: "intent:2" },
      { ...model, at: at(7), intent: "intent:2", turn: 2 },
    ]),
  }, t => t);
  const full = liveSnapshot(data);
  const steps = turnNavigation(full.rows, "trace-4")!;
  expect(steps.previous?.id).toBe("trace-0");
  expect(steps.next?.id).toBe("trace-5");
  expect(steps.between.map(item => item.id)).toEqual(["trace-1", "event-0", "trace-2", "trace-3"]);
  expect(turnNavigation(full.rows, "trace-1")?.parent?.id).toBe("trace-0");
  expect(turnNavigation(full.rows, "trace-2")?.next).toBeUndefined();
  expect(turnNavigation(full.rows, "event-0")).toBeUndefined();
  expect(turnNavigation(frameAt(full, start + 6000).rows, "trace-4")?.next).toBeUndefined();
});

test("unnumbered legacy models follow transcript order only, without a fabricated clock or inferred identity", () => {
  const model = { event: "model_response", worker: "w2" };
  const { rows } = liveSnapshot(buildLiveSnapshot(run, false, {
    events: [{ event: "operator_check_needed", at: "", check_id: "1", requested_by: "w2" }],
    transcript: log([
      { ...model, elapsed_seconds: 7 },
      { ...model, worker: "w3" },
      { ...model, worker: undefined },
      { ...model, elapsed_seconds: 1 },
      { ...model, at: at(3), turn: 1 },
    ]),
  }, t => t));
  const steps = turnNavigation(rows, "trace-3")!;
  expect(steps.transcriptOrder).toBeTrue();
  expect(steps.previous?.id).toBe("trace-0");
  expect(steps.previous?.turn).toBeUndefined();
  expect(steps.between.map(item => item.id)).toEqual(["trace-1", "trace-2"]);
  expect(steps.next).toBeUndefined();
  expect(turnNavigation(rows, "trace-0")?.next?.id).toBe("trace-3");
  expect(turnNavigation(rows, "trace-2")).toBeUndefined();
  expect(turnNavigation(rows, "event-0")).toBeUndefined();
  expect(turnNavigation(rows, "trace-4")?.previous).toBeUndefined();
});

test("local reviews are absent from replay even when their timestamp precedes the cursor", () => {
  const review: LiveRecord = {
    id: "review-1", kind: "review", agent: "Operator", origin: "local-review", at: start, title: "Note", calls: [],
  };
  const snapshot = { rows: [review, { ...review, origin: undefined, id: "event-1" }], graph: [], end: start, partial: false };
  expect(frameAt(snapshot).rows).toHaveLength(2);
  expect(frameAt(snapshot, start + 500).rows.map(item => item.id)).toEqual(["event-1"]);
});

test("the graph trace distinguishes recorded priority zero from a missing priority", () => {
  const data = buildLiveSnapshot(run, false, { events: [
    { at: at(1), event: "graph", op: "node", id: "intent:1", kind: "intent", data: { priority: 0, reason: "Check sources" } },
    { at: at(2), event: "graph", op: "update", id: "intent:1", data: { status: "closed" } },
    { at: at(3), event: "graph", op: "node", id: "hypothesis:1", kind: "hypothesis", data: { status: "falsified",
      close_reason: "Different sources", reopen_reason: "Older reason" } },
    { at: at(4), event: "graph", op: "update", id: "hypothesis:1", data: { status: "open",
      close_reason: "Different sources", reopen_reason: "New edition" } },
    { at: at(5), event: "graph", op: "update", id: "hypothesis:1", data: { status: "open", close_reason: "Old reason" } },
  ] }, t => t);
  const { rows } = liveSnapshot(data);
  expect(rows[0]).toMatchObject({ observed: "Recorded priority P0", reason: "Check sources" });
  expect(rows[1]?.observed).toBe("closed");
  expect(rows[2]?.reason).toBe("Different sources");
  expect(rows[3]?.reason).toBe("New edition");
  expect(rows[4]?.reason).toBeUndefined();
});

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
