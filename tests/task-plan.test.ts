import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { buildLiveSnapshot } from "../src/harnesses/pentest/live-audit";
import { treeOf } from "../src/harnesses/pentest/run-risk";
import type { PentestRun } from "../src/shared/pentest";
import { AttackTree } from "../web/src/pages/pentests/PlanRisk";
import { treeSummary } from "../web/src/pages/pentests/plan-parts";
import TasksPage from "../web/src/pages/pentests/TasksPage";
import { treeLayout } from "../web/src/pages/pentests/TreeDiagram";

const at = "2026-12-30T12:00:00.000Z";
const run: PentestRun = { id: "run", engagementId: "eng", startedAt: at, phase: "Testing", model: "test", state: "complete", findings: 0 };
const intent = (id: string, label: string, data = {}) => ({ at, event: "graph", op: "node", kind: "intent", id, label, data: { status: "open", ...data } });
const page = (events: object[]) => renderToStaticMarkup(createElement(TasksPage, { data: buildLiveSnapshot(run, undefined, { events: events as never }, text => text), live: false, stale: false, overviewHref: "#/overview" }));

test("a task's layered score is labelled as a comparison and never changes the queue", () => {
  const plain = [intent("intent:1", "Compare editions", { priority: 9 }), intent("intent:2", "Read an order", { priority: 2, origin: "worker_tactical", enqueued_by: "w3", parent: "intent:1", depth: 1 })];
  const shadow = { at, event: "priority_shadow", claimed: "intent:1", shadow: "intent:2", rows: [{ intent: "intent:2", layer: 2, score: 40, parts: { base: 2, evidence: 3.5 } }, { intent: "intent:1", layer: 3, score: 1, parts: {} }] };
  const queue = (html: string) => [...html.matchAll(/<span class="ta-priority"[^>]*>([^<]+)</g)].map(match => match[1]);
  const html = page([...plain, shadow]);
  expect(queue(html)).toEqual(["P9", "P2"]);
  expect(queue(html)).toEqual(queue(page(plain)));
  for (const text of ["Layered score: 1, layer 3. Comparison only", "It does not decide the order of the tasks yet.", "The layered order would have picked", "Both orders picked the same task in 0 of 1 recorded choice.", "3, score"]) expect(html).toContain(text);
  expect(html).toMatch(/Parts of the score<\/dt><dd>Not recorded/);
  expect(page(plain)).toContain("Layered score, threats and attack tree: not recorded for this task.");
  const added = page([{ ...plain[1], data: { ...plain[1]!.data, priority: 10 } }, plain[0]!]);
  expect(added).toContain("Added by worker w3, not by the planner");
  expect(added).toContain("1 step from the planner&#x27;s task.");
});

const tree = treeOf({ goal: "Read <b>orders</b>", nodes: [
  { id: "r", type: "or", text: "<img src=x>", state: "testing" }, { id: "p", parent: "r", type: "precondition", text: "A session", state: "missing" }, { id: "p2", parent: "r", type: "precondition", text: "A role" },
  { id: "s", parent: "r", type: "step", text: "Guess the id", state: "falsified" }, { id: "s2", parent: "s", type: "step", text: "Again", state: "falsified" }, { id: "e", parent: "s2", type: "evidence", text: "Refused with 403", state: "confirmed", ref: "probe:1" },
  { id: "x", type: "step", text: "Alone", state: "not_tested" },
] }, value => String(value ?? ""), () => undefined, ref => ref);

test("the tree is a table first, with what is missing and what was disproven", () => {
  const { missing, met, open, disproven } = treeSummary(tree);
  expect([missing, met, open].map(rows => rows.map(row => row.number))).toEqual([["1.1"], [], ["1.2"]]);
  expect(disproven.map(({ row, counter }) => [row.number, counter.map(item => item.node.text)])).toEqual([["1.3", ["Refused with 403"]]]);
  const html = renderToStaticMarkup(createElement(AttackTree, { tree, id: "p", runId: "r" }));
  expect(html).toContain("1 &lt;img src=x&gt;</th>");
  expect(html).toContain("1.3.1.1 Refused with 403");
  expect(html).toMatch(/State not recorded <span class="plan-basis plan-basis-unknown">/);
  expect(html).toMatch(/<dt>CAPEC<\/dt><dd><span>Not recorded/);
  expect(html).not.toMatch(/<(?:img|b)\b/);
  expect(renderToStaticMarkup(createElement(AttackTree, { id: "p", runId: "r" }))).toContain("Not recorded");
});

test("the diagram has every step once, in reading order, and no two boxes overlap", () => {
  const { nodes, edges, width, height } = treeLayout(tree, { id: "p", runId: "r" });
  expect(nodes.map(node => node.id)).toEqual(["goal", "1", "1.1", "1.2", "1.3", "1.3.1", "1.3.1.1", "2"]);
  expect(edges.map(edge => [edge.source, edge.target])).toEqual([["goal", "1"], ["1", "1.1"], ["1", "1.2"], ["1", "1.3"], ["1.3", "1.3.1"], ["1.3.1", "1.3.1.1"], ["goal", "2"]]);
  expect(new Set(nodes.map(node => `${node.position.x} ${node.position.y}`)).size).toBe(nodes.length);
  for (const { position: { x, y } } of nodes) { expect(x).toBeGreaterThanOrEqual(0); expect(x + 220).toBeLessThanOrEqual(width); expect(y).toBeGreaterThanOrEqual(0); expect(y + 92).toBeLessThanOrEqual(height); }
  expect(nodes[1]!.position.y).toBe(nodes[2]!.position.y);
  expect(nodes[7]!.position.y).toBeGreaterThan(nodes[6]!.position.y);
});
