import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { buildRunPlan, type PlanSources } from "../src/harnesses/pentest/run-plan";
import type { PentestRun } from "../src/shared/pentest";
import { PlanPanels } from "../web/src/pages/pentests/PlanPage";
import { RUN_TABS } from "../web/src/pages/pentests/routes";

const at = "2026-12-30T12:00:00Z";
const sources = (preset: "baseline" | "artex_full", more: Partial<PlanSources> = {}): PlanSources => ({
  run: { id: "r", engagementId: "p", state: "complete", startedAt: at, finishedAt: at, model: "m", phase: "Finished", findings: 0 } as unknown as PentestRun,
  active: false, now: at, secrets: [], triage: {}, unmerged: false, unreadable: false,
  engagement: {
    authorization: { authorizedBy: "Jordan Lee", reference: "" }, rules: { destructive: false, scanners: true, acceptInvalidTls: false, maxRequestsPerSecond: 5, notes: "" },
    scope: ["*.example.test"], credentials: [], budget: { minutes: 120, usd: 200 }, workers: 4, poc: "required",
  } as unknown as PlanSources["engagement"],
  setup: { scope: ["*.example.test"], context: { notes: "Out of scope: /billing", sourcePath: "" }, experiment: { preset } }, ...more,
});
const html = (input: PlanSources) => renderToStaticMarkup(createElement(PlanPanels, { plan: buildRunPlan(input), id: "p", runId: "r" }));
const events = [
  { at, event: "phase", text: "starting sandbox" }, { at, event: "hitl", id: "1", action: "approve_allowlist", ok: true, host: "api.other.test" },
  { event: "graph", op: "node", kind: "intent", id: "intent:a", label: "<img src=x onerror=alert(1)>", data: { status: "superseded" } },
];
const report = { stop_reason: "all intents done", findings: [{ id: "F001", title: "Invoice leak", severity: "high", validation: "pending", cvss4: { score: 8.2 } }], unproven: [], rejected: [] };

test("the Plan tab sits beside Audit", () => {
  expect(RUN_TABS.map(([key]) => key).indexOf("plan")).toBe(6);
});

test("both presets render the whole plan, with its cautions and no control over the run", () => {
  for (const preset of ["baseline", "artex_full"] as const) {
    const page = html(sources(preset, { events, report }));
    for (const title of ["Scope and rules", "Outcome", "Phases", "Decisions", "Findings and fixes", "Limits and missing records"]) expect(page).toContain(`>${title}</h2>`);
    expect(page).toContain(preset === "baseline" ? "Baseline does not record planner decisions." : "Open Audit for every planner cycle");
    expect(page).toContain("instructions to the tester, not a block");
    expect(page).toContain("A wildcard covers every subdomain");
    expect(page).toMatch(/Approved on this computer[^<]*declared authorizer: Jordan Lee/);
    expect(page).toContain("Reported without validation");
    expect(page).toContain("Vector origin not recorded");
    expect(page).toContain("Replaced");
    expect(page).toContain("&lt;img src=x");
    expect(page).not.toMatch(/<(?:button|input|form|img)\b/);
    expect(page).not.toMatch(/\b(?:secure|safe|100%|passed)\b/i);
  }
});

test("an empty run never reads as met, and a live one does not read as zero", () => {
  const empty = html(sources("baseline"));
  expect(empty).not.toContain("plan-result-met");
  expect(empty).toContain("This does not mean that nothing is there");
  const live = html(sources("artex_full", { active: true, events: [] }));
  expect(live).not.toContain("plan-result-met");
  expect(live).toContain("available when the run finishes. This is not a zero result.");
});
