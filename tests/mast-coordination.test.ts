import { expect, test } from "bun:test";
import { coordinationSignals } from "../src/harnesses/pentest/mast/coordination";
import type { Row } from "../src/harnesses/pentest/mast/types";

const row = (line: number, event: string, fields: Record<string, unknown> = {}): Row =>
  ({ line, event, ...fields });
const assignment = (line: number, intent: string, stage: string) =>
  row(line, "intent_claimed", { intent, stage, worker: "reader-private" });

test("FC2 omits unsupported modes instead of diagnosing gaps, retries or isolated receipts", () => {
  expect(coordinationSignals([], [], [])).toEqual([]);
  expect(coordinationSignals([
    row(1, "done", { state: "cancelled" }), row(2, "done", { state: "cancelled" }),
    row(3, "operator_check_answered", { check_id: "a" }), row(4, "operator_check_needed", { check_id: "" }),
    row(5, "hitl", { ok: true }), row(6, "planner_decision", { cycle_id: "other" }),
    row(7, "graph", { op: "node", id: "record", kind: { toString: [] } }),
  ], [
    assignment(1, "article", "read"), assignment(2, "article", "read"), assignment(3, "other", "review"),
    row(4, "planner", { cites: [null, 1, " "], intent: "article" }), row(5, "role_applied"), row(6, "model_response"),
  ], [{ line: 1, cycle_id: "cycle", accepted_intents: ["article"] }])).toEqual([]);
});

test("FC2.1 and 2.2 distinguish segments and explicit requests, matching answers only by ID and file order", () => {
  const events = [
    row(1, "done", { state: "cancelled" }), row(2, "sandbox"), row(3, "sandbox"),
    row(4, "operator_check_answered", { check_id: "b" }), row(5, "operator_check_needed", { check_id: "b" }),
    row(6, "operator_check_needed", { check_id: "a" }), row(7, "operator_check_answered", { check_id: "a" }),
    row(8, "operator_check_answered", { check_id: "a" }), row(9, "done", { state: "complete" }),
  ];
  const found = coordinationSignals(events, [], []);
  expect(found.map(item => [item.mode, item.level, item.refs.map(ref => ref.line)])).toEqual([
    ["2.1", "context", [1, 2, 9]], ["2.2", "context", [6, 8]],
  ]);
  expect(found[1]!.detail).toContain("2 pedidos");
  expect(found[1]!.detail).toContain("uma resposta vinculada");
});

test("FC2.3 through FC2.6 aggregate task IDs, omit free text, and use explicit publication and source links", () => {
  const events = [
    row(9, "graph", { op: "node", kind: "fact", id: "source-private", data: { worker: "reader-private" } }),
    row(20, "planner_decision", { cycle_id: "cycle-private", assessment: "private" }),
  ];
  const trace = [
    assignment(1, "article-private", "read-private"), assignment(2, "article-private", "review-private"),
    assignment(3, "article-private", "edit-private"),
    row(4, "planner", { action: "action-private", intent: "article-private", cites: ["source-private", "source-private"] }),
    row(5, "planner", { cites: [] }),
  ];
  const planned = [{ line: 7, cycle_id: "cycle-private", accepted_intents: ["article-private", "article-private"] }];
  const found = coordinationSignals(events, trace, planned);
  expect(found.map(item => [item.mode, item.level, item.refs.map(ref => ref.line)])).toEqual([
    ["2.3", "context", [1, 2]], ["2.4", "context", [4]], ["2.5", "context", [9, 4]], ["2.6", "context", [7, 20, 1]],
  ]);
  expect(JSON.stringify(found)).not.toContain("private");
  expect(found[0]!.detail).toContain("uma tarefa atribuída");
  expect(found[1]!.detail).toContain("um ID distinto");
  expect(found[3]!.detail).toContain("uma tarefa");
  expect(coordinationSignals([], trace, []).find(s => s.mode === "2.6")!.refs.map(r => r.line)).toEqual([4, 1]);
});

test("FC2.5 rejects human, ambiguous, unassigned and self references", () => {
  const node = row(1, "graph", { op: "node", kind: "fact", id: "x", data: { worker: "reader-private" } });
  const claim = assignment(1, "article", "read");
  const citation = row(2, "planner", { cites: ["x"] });
  for (const [events, trace] of [
    [[node, node], [claim, citation]],
    [[{ ...node, kind: "operator" }], [claim, citation]],
    [[node], [citation]],
    [[node], [claim, { ...citation, worker: "reader-private" }]],
    [[row(1, "hitl", { id: "x", ok: true })], [claim, citation]],
  ] as [Row[], Row[]][]) {
    expect(coordinationSignals(events, trace, []).map(s => s.mode)).toEqual(["2.4"]);
  }
});
