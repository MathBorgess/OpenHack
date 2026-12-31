import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { buildRunPlan, type PlanSources } from "../src/harnesses/pentest/run-plan";
import type { PentestRun } from "../src/shared/pentest";
import { PlanPanels } from "../web/src/pages/pentests/PlanPage";
import { ThreatDetail } from "../web/src/pages/pentests/PlanThreats";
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

const threatReport = { findings: [{ id: "F001", title: "<b>Order leak</b>", severity: "high", validation: "validated", cwe: "CWE-639", endpoint: "GET https://www.example.test/orders/7", poc: { status: "unproven" } }],
  unproven: [], rejected: [], coverage: { routes: [{ method: "GET", path: "/search", classes: ["injection"], identities: ["anonymous"] }] } };

test("the threat sections say the model was rebuilt, show every state in words and link to the drawer", () => {
  for (const preset of ["baseline", "artex_full"] as const) {
    const input = sources(preset, { events: [], report: threatReport }), page = html(input);
    for (const text of ["Reconstructed afterwards; it did not guide the tests.", "Data flow and trust boundaries", "Account to another account", "Crossed", "Not established",
      "Not verifiable from here", "Not anticipated by the model", "It does not mean that there is no risk", "OWASP Top 10 2025", "A route that nobody found has no row here"]) expect(page).toContain(text);
    const [threat] = buildRunPlan(input).model.threats.items;
    expect(page).toContain(`#/pentests/p/runs/r/plan/threat/${threat!.key}`);
    expect(page).toContain("&lt;b&gt;Order leak");
    expect(page).not.toMatch(/<(?:button|input|form|img|b)\b/);
    expect(page).not.toMatch(/\b(?:secure|safe|100%|passed|covered)\b/i);
  }
  const live = html(sources("artex_full", { active: true, events: [{ at, event: "asset", url: "https://www.example.test/a", path: "/a", status: 200 }] }));
  expect(live).toContain("an empty cell is not a zero result");
});

test("the threat detail leaves a step without a record empty and links to the stable places", () => {
  const plan = buildRunPlan(sources("artex_full", { report: threatReport, events: [
    { event: "graph", op: "node", kind: "intent", id: "intent:a", label: "Order access", data: { status: "clean", target_cwe: "CWE-89", focus: "GET /search" } }] }));
  const detail = (index: number) => renderToStaticMarkup(createElement(ThreatDetail, { plan, id: "p", runId: "r", threat: plan.model.threats.items[index]! }));
  const confirmed = detail(0), tried = detail(1);
  expect(confirmed).toContain("Incomplete path");
  expect(confirmed).toContain("No record of: attacker.");
  expect(confirmed).toMatch(/data-missing="true"><strong>Attacker<\/strong> <span>Not recorded/);
  expect(confirmed).toContain("#/pentests/p/runs/r/findings/p%3Ar%3AF001");
  expect(confirmed).toContain("No working proof is recorded");
  expect(tried).toContain("<strong>Inconclusive</strong>");
  expect(tried).toContain("Matched by weakness and route");
  expect(tried).toMatch(/#\/pentests\/p\/runs\/r\/tasks\/task-[0-9a-f]{64}/);
  expect(tried).toMatch(/#\/pentests\/p\/runs\/r\/trace\/task-[0-9a-f]{64}/);
  expect(tried).not.toContain("intent:a");
});
