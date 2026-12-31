import { expect, test } from "bun:test";
import { buildLiveSnapshot } from "../src/harnesses/pentest/live-audit";
import type { PentestEvent, PentestRun } from "../src/shared/pentest";
import { frameAt, liveSnapshot, type LiveRecord } from "../web/src/pages/pentests/live-records";
import { buildTaskAudit } from "../web/src/pages/pentests/task-audit";

const at = (seconds: number) => new Date(Date.UTC(2026, 11, 30, 12, 0, seconds)).toISOString();
const run: PentestRun = { id: "run", engagementId: "eng", startedAt: at(0), phase: "Testing", model: "test", state: "complete", findings: 0 };
const node = (n: number, kind: string, id: string, data = {}, label?: string) =>
  ({ at: at(n), event: "graph", op: "node", kind, id, label, data });
const update = (n: number, id: string, data: object) => ({ at: at(n), event: "graph", op: "update", id, data });
const edge = (n: number, source: string, target: string, kind = "derived_from") =>
  ({ at: at(n), event: "graph", op: "edge", kind, source, target });
const snapshot = (events: PentestEvent[], id = "run") => buildLiveSnapshot({ ...run, id }, undefined, { events },
  text => text.replaceAll("sensitive", "[redacted]"));

test("tasks use the latest recorded priority in the visible frame, including zero and cleared workers", () => {
  const live = snapshot([
    node(1, "intent", "intent:1", { priority: 0, status: "claimed", worker: "w1" }, "Compare editions"),
    node(2, "intent", "intent:2", { priority: 10, status: "clean" }),
    node(3, "intent", "intent:3", { priority: "5" }),
    update(4, "intent:1", { priority: 11, status: "open", worker: null, reason: "Review first" }),
    update(5, "intent:1", { priority: -1 }),
    update(6, "intent:2", { priority: 1.5, status: "assisted" }),
  ]);
  const frame = liveSnapshot(live);
  const early = buildTaskAudit(live, frameAt(frame, Date.parse(at(3))).rows);
  expect(early.map(item => item.priority)).toEqual([10, 0, undefined]);
  expect(early[1]).toMatchObject({ title: "Compare editions", agent: "Worker 01", status: "claimed" });
  expect(early[1]?.summary).toBeUndefined();
  expect(early[1]?.records.map(r => r.id)).toEqual(["event-0"]);
  const latest = buildTaskAudit(live, frame.rows);
  expect(latest[0]).toMatchObject({ id: "intent:1", priority: 11, status: "open", summary: "Review first" });
  expect(latest[0]?.agent).toBeUndefined();
  expect(latest[1]).toMatchObject({ priority: 10, status: "assisted" });
  expect(latest[0]?.records.map(r => r.id)).toEqual(["event-0", "event-3", "event-4"]);
});

test("opaque local anchors survive alias changes without copying IDs or hidden graph content", () => {
  const events = [
    node(2, "intent", "intent:private-a", { priority: 9, hypothesis_id: "hypothesis:private-b", focus: "private focus",
      reason: "sensitive words", body: "private body", reviewKey: "private key" }, "https://private.invalid"),
    node(3, "hypothesis", "hypothesis:private-b", { status: "falsified", close_reason: "Bearer private",
      new_evidence: "private text", evidence_ids: ["private-path"] }, "session token"),
  ];
  const before = snapshot(events);
  expect(JSON.stringify(before)).not.toMatch(/private|sensitive|Bearer|session token/);
  const first = buildTaskAudit(before, liveSnapshot(before).rows)[0]!;
  const later = snapshot([node(1, "fact", "private-other"), ...events]);
  const second = buildTaskAudit(later, liveSnapshot(later).rows)[0]!;
  const other = snapshot(events, "different");
  expect(first.id).not.toBe(second.id);
  expect(first.storageKey).toMatch(/^task-[a-f0-9]{64}$/);
  expect(first.storageKey).toBe(second.storageKey);
  expect(first.storageKey).not.toBe(buildTaskAudit(other, liveSnapshot(other).rows)[0]?.storageKey);
  expect(first.hypotheses[0]?.storageKey).toMatch(/^hypothesis-[a-f0-9]{64}$/);
  expect(first.hypotheses[0]?.storageKey).toBe(second.hypotheses[0]?.storageKey);
  expect(first.hypotheses[0]?.reason).toBeUndefined();
  expect(first.hypotheses[0]?.missingEvidence).toBe(1);
  const unsafe = snapshot([node(1, "intent", "intent:sensitive")]);
  expect(buildTaskAudit(unsafe, liveSnapshot(unsafe).rows)[0]?.storageKey).toBeUndefined();
});

test("only direct links and explicit provenance join hypotheses to tasks, with evidence distinct from edges", () => {
  const live = snapshot([
    node(1, "intent", "intent:1", { worker: "w2" }, "Review sample"),
    node(2, "intent", "intent:2", { worker: "w2", cites: ["fact:1"] }, "Review sample"),
    node(3, "fact", "fact:1", {}, "Second edition"),
    edge(4, "fact:1", "intent:1"),
    node(5, "hypothesis", "hypothesis:1", { status: "open" }, "Separate cohorts"),
    edge(6, "hypothesis:1", "fact:1"),
    update(7, "hypothesis:1", { status: "falsified", close_reason: "Same subjects", evidence_ids: ["fact:1", "probe:2"] }),
    update(8, "hypothesis:1", { digested: true }),
    node(9, "hypothesis", "hypothesis:2", { status: "confirmed" }),
    edge(10, "hypothesis:2", "intent:1", "targets"),
    node(11, "debrief", "debrief:1", { intent_id: "intent:1" }),
    update(12, "hypothesis:1", { status: "open", reopen_reason: "New edition" }),
  ]);
  const full = liveSnapshot(live);
  expect(buildTaskAudit(live, frameAt(full, Date.parse(at(5))).rows)[0]?.hypotheses).toHaveLength(0);
  const then = buildTaskAudit(live, frameAt(full, Date.parse(at(11))).rows);
  expect(then[0]?.hypotheses).toHaveLength(1);
  expect(then[0]?.hypotheses[0]).toMatchObject({
    status: "falsified", reason: "Same subjects", recordId: "event-6", evidenceIds: ["event-2"], missingEvidence: 1,
  });
  expect(then[0]?.evidence.map(row => row.id)).toEqual(["event-2", "event-10"]);
  expect(then[0]?.records.map(row => row.id)).toContain("event-5");
  expect(then[1]?.hypotheses).toHaveLength(0);
  expect(buildTaskAudit(live, full.rows)[0]?.hypotheses[0]).toMatchObject({
    status: "open", reason: "New edition", recordId: "event-11",
  });
});

test("task history links only explicit transcript and planner records, excluding local reviews", () => {
  const live = buildLiveSnapshot(run, false, {
    events: [node(1, "intent", "intent:1"), node(2, "intent", "intent:2"),
      { at: at(3), event: "planner_decision", cycle_id: "reason:cyc-1" }],
    planner: JSON.stringify({ at: at(1), cycle_id: "reason:cyc-1", status: "decision", round: 1,
      accepted_intents: ["intent:1"], assessment: "Compare the records" }),
    transcript: [
      { event: "model_response", at: at(4), worker: "w1", intent: "intent:2", turn: 1, output_text: "First" },
      { event: "model_response", at: at(5), worker: "w1", turn: 2, output_text: "Unassigned" },
    ].map(row => JSON.stringify(row)).join("\n"),
  }, text => text);
  const local: LiveRecord = { origin: "local-review", intent: "intent:2", kind: "review", id: "local",
    at: Date.parse(at(6)), agent: "Operator", title: "Note", calls: [] };
  const tasks = buildTaskAudit(live, [...liveSnapshot(live).rows, local]);
  expect(tasks.map(task => task.records.map(row => row.id))).toEqual([["event-0", "cycle-0"], ["event-1", "trace-0"]]);
  expect(buildTaskAudit(live, [])).toEqual([]);
});

test("debrief citations are bounded and later facts derived from a hypothesis do not justify it", () => {
  const live = snapshot([
    node(1, "intent", "intent:1", { hypothesis_id: "hypothesis:1", debrief: "debrief:1" }),
    node(2, "hypothesis", "hypothesis:1", { status: "closed" }),
    node(3, "fact", "fact:1"),
    edge(4, "fact:1", "hypothesis:1", "falsifies"),
    node(5, "fact", "fact:2"),
    edge(6, "fact:2", "hypothesis:1"),
    node(7, "debrief", "debrief:1", { evidence_ids: ["fact:3", "probe:4", "probe:4", "credential:1"] }),
    node(8, "fact", "fact:3", { evidence_ids: ["fact:4"] }),
    node(9, "fact", "fact:4"),
    node(10, "credential", "credential:1"),
  ]);
  const task = buildTaskAudit(live, liveSnapshot(live).rows)[0]!;
  expect(task.evidence.map(row => row.id)).toEqual(["event-2", "event-6", "event-7"]);
  expect(task.hypotheses[0]?.evidenceIds).toEqual(["event-2"]);
  expect(task.hypotheses[0]?.evidenceRoles.get("event-2")).toEqual(new Set(["falsifies"]));
  expect(task.missingEvidence).toBe(2);
});
