import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { buildLiveSnapshot } from "../src/harnesses/pentest/live-audit";
import type { PentestEvent, PentestRun } from "../src/shared/pentest";
import { liveSnapshot } from "../web/src/pages/pentests/live-records";
import { buildTaskAudit } from "../web/src/pages/pentests/task-audit";
import TasksPage from "../web/src/pages/pentests/TasksPage";

const at = "2026-12-30T12:30:00Z";
const run: PentestRun = { id: "run", engagementId: "eng", state: "complete", startedAt: at, phase: "Review", findings: 0, model: "example" };
const node = (id: string, kind: string, label: string, data: object): PentestEvent => ({ at, event: "graph", op: "node", kind, id, label, data });
const follow = (root: string, kind = "result") => [
  node("intent:orders", "intent", "Check orders", { status: "clean", priority: 5 }),
  node("hypothesis:export", "hypothesis", "Export leaks orders", { status: "falsified" }),
  node("intent:orders-r1", "intent", "Check orders again", { status: "open", priority: 9, reopen_roots: [root], reopen_kind: kind, reopen_cites: ["zz-cite"] }),
];
const live = (events: PentestEvent[]) => buildLiveSnapshot(run, false, { events }, text => text);
const page = (events: PentestEvent[]) => renderToStaticMarkup(createElement(TasksPage, { data: live(events), live: false, stale: false, overviewHref: "#/overview" }));

test("a follow-up links the closed task and gives the recorded reason, without raw ids", () => {
  const data = live(follow("intent:orders"));
  expect(JSON.stringify(data)).not.toMatch(/intent:orders|zz-cite|reopen_roots/);
  const [next, first] = buildTaskAudit(data, liveSnapshot(data).rows);
  expect(next!.followUp).toEqual({ why: "a different result", title: "Check orders", key: first!.storageKey! });
  expect(first!.followUp).toBeUndefined();
  expect(page(follow("intent:orders"))).toMatch(/Follow-up of <button[^>]*>Check orders.*<\/button>, tested again after a different result\./);
});

test("a hypothesis has no task to open, a route family has no title, and an unknown reason shows nothing", () => {
  expect(page(follow("hypothesis:export", "hypothesis"))).toContain("Follow-up of Export leaks orders, tested again after a reopened hypothesis.");
  expect(page(follow("family:/v2/zz-billing:auth", "actor"))).toContain("Follow-up of earlier closed work, tested again after a request from another account type.");
  expect(JSON.stringify(live(follow("family:/v2/zz-billing:auth")))).not.toContain("zz-billing");
  expect(page(follow("intent:orders", "zz-kind"))).not.toMatch(/Follow-up of|zz-kind/);
});
