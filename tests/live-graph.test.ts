import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { PentestEvent } from "../src/shared/pentest";
import { LiveGraph } from "../web/src/pages/pentests/LiveGraph";
import { liveNeighborhood } from "../web/src/pages/pentests/live-graph";

const at = "2026-12-30T14:05:09Z";
const node = (id: string, kind: string, label: string, data = {}): PentestEvent =>
  ({ event: "graph", op: "node", id, kind, label, data, at });
const edge = (source: string, target: string, kind = "derived_from"): PentestEvent =>
  ({ event: "graph", op: "edge", source, target, kind, at });
const html = (events: PentestEvent[], focusId?: string, following = true) =>
  renderToStaticMarkup(createElement(LiveGraph, { events, focusId, following, at: Date.parse(at), onSelect() {} }));

test("only the supplied prefix contributes records, updates and evidence", () => {
  const events = [
    node("intent:a", "intent", "Account review", { worker: "w2", status: "open" }),
    node("fact:12", "fact", "Register", { intent: "intent:a", evidence_ids: ["probe:003"] }),
    { at, event: "graph", op: "update", id: "intent:a", data: { worker: null, status: "closed" } },
    edge("fact:12", "intent:a"),
  ];
  expect(liveNeighborhood([], "intent:a")).toBeUndefined();
  expect(liveNeighborhood(events.slice(0, 1), "fact:12")).toBeUndefined();
  const before = liveNeighborhood(events.slice(0, 2), "intent:a")!;
  expect(before.focus).toMatchObject({ label: "Account review", owner: "Worker 02", status: "open" });
  expect(before.edges).toEqual([{ source: "fact:12", target: "intent:a", label: "refers to", inferred: true }]);
  const after = liveNeighborhood(events, "intent:a")!;
  expect(after.focus.status).toBe("closed");
  expect(after.focus.owner).toBeUndefined();
  expect(after.edges).toEqual([{ source: "fact:12", target: "intent:a", label: "derived from", inferred: false }]);
  expect(after.rows.flat().find(record => record.id === "fact:12")?.evidence).toEqual(["probe:003", "fact:12"]);
  expect(html(events.slice(0, 2), "intent:a")).toContain("Inferred");
  expect(html(events, "intent:a")).not.toContain("Inferred");
});

test("unresolved references, equal labels, self references and non-graph events never become edges", () => {
  const events = [
    node("a", "fact", "Shared label", { cites: ["a", "missing"] }),
    node("b", "fact", "Shared label"),
    { event: "planner_cycle", at, id: "missing" },
    edge("a", "missing"), edge("a", "a"),
  ];
  expect(liveNeighborhood(events, "a")?.edges).toEqual([]);
  expect(liveNeighborhood(events, "a")?.rows.flat()).toHaveLength(1);
  expect(html([], "unknown")).toContain("No graph records");
});

test("convergent paths preserve direction and remain compact, even with a large fanout", () => {
  const events = [
    node("a", "goal", "Account"), node("b", "asset", "Directory"), node("c", "asset", "Register"),
    node("d", "fact", "Finance"), node("e", "fact", "Analytics"), node("f", "signal", "Owner disputed"),
    edge("a", "b", "has"), edge("a", "c", "has"), edge("b", "d"), edge("c", "e"), edge("d", "f"), edge("e", "f"),
  ];
  const graph = liveNeighborhood(events, "f")!;
  expect(graph.rows.map(row => row.length)).toEqual([1, 2, 2, 1]);
  expect(graph.rows[0]?.[0]?.id).toBe("a");
  expect(graph.edges.length).toBe(6);
  for (let i = 0; i < 120; i++) events.push(node("other" + i, "fact", "Other"), edge("f", "other" + i));
  const fanout = liveNeighborhood(events, "f")!;
  expect(fanout.totalLinks).toBe(122);
  expect(fanout.rows.map(row => row.length)).toEqual([2, 1, 2]);
  expect(fanout.edges.length).toBe(4);
  expect(html(events, "f")).toContain("4 of 122 links");
});

test("renders selectable, sanitized records and timeline state without exposing raw IDs or fields", () => {
  const events = [
    node("credential:private-identity", "credential", "private-name", { owner: "private-owner", value: "private-key" }),
    node("reason:cyc-4", "reason", "Bearer private-reply", { ks: "planner", evidence: "probe:002" }),
    node("intent:a", "intent", "https://private-target", { worker: "w1", evidence_ids: ["private-ref"], status: "private-state" }),
    edge("reason:cyc-4", "credential:private-identity", "private-relation"), edge("reason:cyc-4", "intent:a"),
  ];
  const markup = html(events, "reason:cyc-4", false);
  for (const text of ["Knowledge graph", "Inspect Decision 4", "14:05:09 UTC", "Expand graph",
    "Zoom in", "Zoom out", "Fit graph", "Planner", "probe:002", "Worker 01"]) expect(markup).toContain(text);
  expect(markup).not.toContain("private-");
  expect(html(events)).toContain("Synced");
});
