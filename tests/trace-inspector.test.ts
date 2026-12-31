import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { PentestTraceEntry } from "../src/shared/pentest";
import type { LiveRecord } from "../web/src/pages/pentests/live-records";
import { traceTurnLinks } from "../web/src/pages/pentests/trace-turns";
import { TraceInspector } from "../web/src/pages/pentests/TraceInspector";

const at = Date.parse("2026-12-30T14:32:58.000Z");
const record: LiveRecord = {
  id: "evt-03", title: "Compared two records", kind: "turn", agent: "Worker 02", at,
  turn: 4, input: "Compare the records.", message: "One record differs.", calls: [],
};
const noop = () => {};
function render(row: LiveRecord, previous: LiveRecord[] = [], partial = false) {
  return renderToStaticMarkup(createElement(TraceInspector, {
    rows: [...previous, row], activeId: row.id, onSelect: noop, onClose: noop, onGraph: noop, partial,
  }));
}

test("Trace links exact workers in filtered transcript order, including turns beyond the first page", () => {
  const model: PentestTraceEntry = { t: 0, stage: "testing", kind: "model", worker: "w1", title: "Check sources" };
  const entries: PentestTraceEntry[] = [
    model,
    { ...model, kind: "command" },
    { ...model, worker: undefined },
    { ...model, worker: "worker" },
    { ...model, worker: "w01" },
    ...Array.from({ length: 200 }, () => ({ ...model, worker: "w2" })),
    { ...model, title: "Other step" },
    { ...model, t: 1 },
  ];
  const all = traceTurnLinks(entries);
  expect(all.get(0)?.next).toBe(205);
  expect(all.get(205)).toEqual({ previous: 0, next: 206 });
  expect(all.has(1) || all.has(2) || all.has(3)).toBeFalse();
  expect(all.get(4)?.previous).toBeUndefined();
  const filtered = traceTurnLinks(entries.filter(entry => entry.title === model.title));
  expect(filtered.get(0)?.next).toBe(205);
  expect(filtered.get(205)?.previous).toBe(0);
  expect(filtered.get(205)?.next).toBeUndefined();
});

test("the inspector separates event arrows from agent turns and discloses intervening events by title", () => {
  const html = render(record, [
    { ...record, id: "evt-01", turn: 2, at: at - 2000 },
    { ...record, id: "evt-02", kind: "review", agent: "Operator", origin: "local-review",
      title: "Review sources", message: "Unselected private note", at: at - 1000 },
  ]);
  for (const text of ["Previous event", "Next event", "Previous turn by Worker 02", "Next turn by Worker 02",
    "Turn 02 · evt-01", "1 event since the previous turn by Worker 02", "Local review · Review sources"]) {
    expect(html).toContain(text);
  }
  expect(html).not.toContain("Unselected private note");
});

test("legacy transcript navigation explains order and never invents a model turn number", () => {
  const row = { ...record, kind: "model", at: 0, undated: true, turn: undefined, origin: "transcript" as const, agentId: "w2" };
  const html = render(row, [{ ...row, id: "trace-2" }]);
  expect(html).toContain("Unnumbered turn");
  expect(html).toContain("Transcript order only. UTC time unavailable.");
  expect(html).toContain("Previous turn by Worker 02");
  expect(html).not.toContain("View graph at");
  expect(html).not.toContain("Turn 00");
  const anonymous = render({ ...row, agent: "Assistant", agentId: undefined });
  expect(anonymous).toContain("Same-agent turns unavailable");
  expect(anonymous).not.toContain("Previous turn by Assistant");
});

test("local review details and the return to Tasks are distinct from execution and delivery evidence", () => {
  const row: LiveRecord = {
    id: "r1", title: "Note · Intent 1", agent: "Operator", kind: "review", origin: "local-review", at,
    message: "Note <b>text</b> " + "a".repeat(2000) + " END", reason: "Task · Intent 1\nReview scope · Task", calls: [],
  };
  const html = renderToStaticMarkup(createElement(TraceInspector, {
    rows: [row], activeId: row.id, onSelect: noop, onClose: noop, onGraph: noop, partial: true, backLabel: "Back to Tasks",
  }));
  for (const text of ["Back to Tasks", "Local review", "Note &lt;b&gt;text&lt;/b&gt;", " END", "Review context",
    "Review scope · Task", "It was not sent to the agents."]) expect(html).toContain(text);
  for (const text of ["Your guidance", "View graph at", "Partial run record", "Included in input"]) expect(html).not.toContain(text);
});

test("trace shows the selected event in full, with inert text and previous records confined to the index", () => {
  const message = "A".repeat(21_000) + "END-MESSAGE";
  const output = "B".repeat(30_000) + "END-RESULT";
  const html = render({
    ...record, message, summary: "Provider-provided context.", reason: "Explanation supplied separately.",
    calls: [{ name: "compare", callId: "c01", arguments: { label: "<script>example()</script>" }, output, at, finishedAt: at + 45 }],
  }, [{ ...record, id: "evt-02", title: "Earlier event", message: "UNSELECTED BODY" }]);
  for (const field of [message, output, "compare", "c01", "45 ms", "Provider summary", "Provider-provided context.",
    "Explanation supplied separately.", "1 of 1", "14:32:58 UTC", "Turn 04", "Download turn JSON", "Copy full JSON", "Find in this view"]) {
    expect(html).toContain(field);
  }
  expect(html).toContain("&lt;script&gt;example()&lt;/script&gt;");
  expect(html).not.toContain("<script>");
  expect(html).not.toContain("UNSELECTED BODY");
  expect(html.indexOf(record.title)).toBeLessThan(html.indexOf("Earlier event"));
});

test("a planner receipt never substitutes for a result and delivery alone cannot prove a citation", () => {
  const html = render({
    ...record, agent: "Planner", guidance: { id: "G1", text: "Preserve both versions.", included: true, cited: false },
    calls: [{ name: "overview", callId: "c2", arguments: {}, receipt: "Two entries returned.", withheld: true }],
  });
  for (const field of ["Field withheld", "Planner receipt", "Two entries returned.", "0 of 1", "Included in input",
    "No citation recorded", "No linked receipt", "Not recorded"]) expect(html).toContain(field);
  expect(html).not.toContain("Result recorded");
  expect(html).not.toContain("Cited by Planner");
});

test("undated and cut records disclose gaps and never present a fabricated UTC time or a time jump", () => {
  const html = render({ ...record, at: 0, undated: true, cut: true });
  for (const field of ["Unknown time", "Partial record", "Cut at source", "No operator instruction is linked"]) expect(html).toContain(field);
  expect(html).not.toContain("00:00:00");
  expect(html).not.toContain("View graph at");
});

test("explicit references and receipts are shown without inferring causality", () => {
  const html = render({
    ...record, guidance: { id: "G2", text: "Review needed", included: false, cited: true, receipt: "Review requested." },
  }, [], true);
  for (const field of ["Input link unavailable", "Cited by Worker 02", "Review requested.", "View receipt",
    "Partial run record", "cannot establish what the agent would have done"]) expect(html).toContain(field);
  expect(html).not.toContain("Included in input");
});
