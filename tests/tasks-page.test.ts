import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { buildLiveSnapshot, reviewKeyOf } from "../src/harnesses/pentest/live-audit";
import type { PentestEvent, PentestLiveResponse, PentestRun } from "../src/shared/pentest";
import TasksPage from "../web/src/pages/pentests/TasksPage";
import { liveSnapshot } from "../web/src/pages/pentests/live-records";
import { buildTaskAudit } from "../web/src/pages/pentests/task-audit";
import { matchesTask, relatedReviews, reviewQueue } from "../web/src/pages/pentests/task-queue";
import { reviewReceipts, type TaskReview } from "../web/src/pages/pentests/task-reviews";

const at = "2026-12-30T12:30:00Z";
const run: PentestRun = { id: "run", engagementId: "eng", state: "running", startedAt: at, phase: "Review", findings: 0, model: "example" };
const node = (kind: string, id: string, label: string, data: object) => ({ at, event: "graph", op: "node", kind, id, label, data });
const fixture = () => buildLiveSnapshot(run, false, {
  events: [
    node("intent", "intent:1", "Check editions", { worker: "w2", status: "claimed", priority: 8, hypothesis_id: "hypothesis:1" }),
    node("hypothesis", "hypothesis:1", "Independent groups", { status: "falsified", evidence_ids: ["fact:1"] }),
    node("fact", "fact:1", "Second edition", {}),
    node("intent", "intent:2", "Read errata", { status: "open", priority: 4 }),
    node("intent", "intent:3", "Review sample", { worker: "w2", status: "clean" }),
    { at, event: "operator_check_needed", requested_by: "w2", check_id: "check", question: "Which edition is current?" },
  ],
  transcript: JSON.stringify({ event: "model_response", at, worker: "w2", output_text: "Unlinked response" }),
}, t => t);

const render = (data: PentestLiveResponse, live = true, stale = false, targets?: string[]) =>
  renderToStaticMarkup(createElement(TasksPage, { data, live, stale, targets, overviewHref: "#/overview" }));

test("Tasks exposes the selected task, separate agent trace, hypotheses, review and source gaps", () => {
  const data = fixture();
  const html = render(data);
  for (const text of ["Review queue", "P8", "Recorded", "Check editions", "Worker 02", "Agent turns across tasks",
    "Independent groups", "discarded", "Review needed", "Which edition is current?", "Selected task", "Only in this browser",
    "Open Trace Inspector"]) expect(html).toContain(text);
  expect(html).not.toContain("Unlinked response");
  expect(html).not.toMatch(/(?:task|hypothesis)-[0-9a-f]{64}/);
  expect(render(data, false)).not.toContain("Review needed");
  expect(render(data, true, true)).toContain("Out of date");
  const empty = buildLiveSnapshot(run, false, { events: [] }, t => t);
  expect(render(empty)).toContain("Waiting for a task");
  expect(render(empty, false)).toContain("No tasks were recorded");
  expect(render(empty)).not.toContain("Save review");
});

test("annotations apply by scope and review ordering leaves the recorded priorities unchanged", () => {
  const data = fixture();
  const tasks = buildTaskAudit(data, liveSnapshot(data).rows);
  const [first, second, third] = tasks;
  const draft: TaskReview = {
    taskKey: first!.storageKey!, taskTitle: first!.title, id: "a", at: 1, text: "Compare samples", intent: "Note", scope: "task",
  };
  const reviews: TaskReview[] = [
    draft, { ...draft, id: "b", scope: "run" }, { ...draft, id: "c", agent: "Worker 02", scope: "agent" },
    { ...draft, id: "d", intent: "Review priority", before: 8, after: 10 },
    { ...draft, id: "e", intent: "Review priority", before: 10, after: 2 },
  ];
  const queue = reviewQueue(tasks, reviews);
  expect(queue.map(t => t.id)).toEqual([second!.id, first!.id, third!.id]);
  expect(queue[1]).toMatchObject({ priority: 8, reviewPriority: 2 });
  expect(tasks[0]?.priority).toBe(8);
  expect(tasks[0]).not.toHaveProperty("reviewPriority");
  expect(relatedReviews(first!, reviews)).toHaveLength(5);
  expect(relatedReviews(second!, reviews).map(r => r.id)).toEqual(["b"]);
  expect(relatedReviews(third!, reviews).map(r => r.id)).toEqual(["b", "c"]);
  const reviewed = new Set([first!.storageKey!]);
  expect(matchesTask(first!, "Open", "independent", reviewed)).toBe(true);
  expect(matchesTask(first!, "Reviewed", "WORKER 02", reviewed)).toBe(true);
  expect(matchesTask(second!, "Reviewed", "", reviewed)).toBe(false);
  expect(matchesTask(third!, "Closed", "sample", reviewed)).toBe(true);
});

test("sending is offered only while the run can receive reviews, and a new draft starts as a private note", () => {
  const data = fixture();
  expect(render(data)).not.toContain("Send to run");
  expect(render(data, true, true, ["example.com"])).not.toContain("Send to run");
  const html = render(data, true, false, ["example.com"]);
  expect(html).toContain("Send to run");
  expect(html).toContain("Notes stay private");
});

test("a recorded delivery reaches the worker's trace with the review it carried", () => {
  const id = "h:12345678-1234-1234-1234-123456789abc";
  const live = buildLiveSnapshot(run, false, { events: [
    node("intent", "intent:1", "Check editions", { worker: "w2", status: "claimed" }),
    { at, event: "hitl", action: "review", id, status: "queued", intent: "intent:private", text: "Use the second edition" },
    { at, event: "hitl", action: "review", id, ok: false, reason: "private reason" },
    { at, event: "review_delivered", id, fact: "fact:operator:" + id, worker: "w2", intent: "intent:1" },
  ] }, t => t);
  expect(JSON.stringify(live)).not.toMatch(/intent:private|private reason/);
  expect(liveSnapshot(live).rows.find(r => r.status === "Delivered")).toMatchObject({
    agent: "Worker 02", intent: "intent:1", guidance: { id, text: "Use the second edition", included: true, cited: false },
  });
});

test("a link opens its task, and says so when the run has no such task", () => {
  const data = fixture();
  const open = (taskKey: string) => renderToStaticMarkup(createElement(TasksPage, { data, live: false, stale: false, overviewHref: "#/overview", taskKey }));
  expect(render(data)).toContain("<h2>Check editions</h2>");
  const linked = open(reviewKeyOf("run", "intent", "intent:2"));
  expect(linked).toContain("<h2>Read errata</h2>");
  expect(linked).not.toContain("The linked task is not");
  expect(open("task-gone")).toContain("The linked task is not in this run");
});

test("a branch is offered only for a task that ended, and both tasks name each other", () => {
  const id = "h:12345678-1234-1234-1234-123456789abc";
  const page = (props: object, extra: PentestEvent[] = [], task = "intent:3") => {
    const data = buildLiveSnapshot(run, false, { events: [
      node("intent", "intent:1", "Check editions", { status: "open" }),
      node("intent", "intent:3", "Review sample", { status: "clean" }), ...extra,
    ] }, t => t);
    return { data, html: renderToStaticMarkup(createElement(TasksPage, { data, live: true, stale: false, overviewHref: "#/overview",
      taskKey: reviewKeyOf("run", "intent", task), ...props })) };
  };
  const action = "Branch from this task";
  const targets = ["example.com"], resume = { targets, done: () => {} };
  expect(page({ targets }).html).toContain(action);
  expect(page({ live: false, resume }).html).toContain(action);
  expect(page({}).html).not.toContain(action);
  expect(page({ live: false }).html).not.toContain(action);
  expect(page({ targets, stale: true }).html).not.toContain(action);
  expect(page({ targets }, [], "intent:1").html).not.toContain(action);

  const made = (status: string) => [
    node("intent", "intent:private-branch-1", "Review sample branch 1", { status, branch_of: "intent:3", operator_priority: 7 }),
    { at, event: "graph", op: "edge", source: "intent:private-branch-1", target: "intent:3", kind: "derived_from" },
    { at, event: "hitl", action: "branch_from_node", id, ok: true, intent: "intent:private-branch-1", branch_of: "intent:3", text: "Try the second edition" },
  ];
  const { data, html } = page({ targets }, made("open"));
  expect(JSON.stringify(data)).not.toContain("private-branch");
  expect(html).toContain("Branched into");
  expect(html).not.toContain(action);
  expect(page({ targets }, made("clean")).html).toContain(action);
  const branch = buildTaskAudit(data, liveSnapshot(data).rows).find(t => t.branchOf)!;
  expect(branch.branchOf!.title).toBe("Review sample");
  expect(branch.records.find(r => r.title === "Branch from a task")).toMatchObject({ status: "Accepted", guidance: { text: "Try the second edition" } });
  expect(reviewReceipts(data.run.events).get(id)).toBe("Accepted by the run");
  expect(page({ targets }, made("open"), "intent:private-branch-1").html).toContain("Opened by the operator from");
});
