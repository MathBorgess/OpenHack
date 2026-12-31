import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { LiveRecord } from "../web/src/pages/pentests/live-records";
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
