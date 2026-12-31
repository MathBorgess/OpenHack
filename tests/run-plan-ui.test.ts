import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { buildRunPlan, type PlanSources } from "../src/harnesses/pentest/run-plan";
import type { PentestRun } from "../src/shared/pentest";
import type { PlanTree } from "../src/shared/run-plan";
import type { PentestRunActivity } from "../src/shared/pentest";
import { TraceTab } from "../web/src/pages/pentests/PentestRunPage";
import FlowDiagram, { flowDiagram, layout } from "../web/src/pages/pentests/FlowDiagram";
import { PlanContent, PlanPanels } from "../web/src/pages/pentests/PlanPage";
import { planMarkdown } from "../web/src/pages/pentests/plan-markdown";
import { treeSummary } from "../web/src/pages/pentests/plan-parts";
import { ThreatDetail, ThreatDrawer, ThreatSheet } from "../web/src/pages/pentests/PlanThreats";
import { RUN_TABS } from "../web/src/pages/pentests/routes";

const at = "2026-12-30T12:00:00Z";
const sources = (preset: "baseline" | "artex_full", more: Partial<PlanSources> = {}): PlanSources => ({
  run: { id: "r", engagementId: "p", state: "complete", startedAt: at, finishedAt: at, model: "m", phase: "Finished", findings: 0 } as unknown as PentestRun,
  active: false, now: at, secrets: [], triage: {}, unmerged: false, unreadable: false,
  engagement: {
    authorization: { authorizedBy: "Jordan Lee", reference: "" }, rules: { destructive: false, scanners: true, acceptInvalidTls: false, maxRequestsPerSecond: 5, notes: "" },
    scope: ["*.example.test"], credentials: [], budget: { minutes: 120, usd: 200 }, workers: 4, poc: "required",
  } as unknown as PlanSources["engagement"],
  setup: { scope: ["*.example.test"], context: { notes: "Out of scope: /billing", sourcePath: "" }, experiment: { preset, cognition: preset === "artex_full" } }, ...more,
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
    expect(page).toContain("Superseded");
    expect(page).not.toMatch(/\breplaced\b/i);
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

test("long tables show eight rows, fold the rest and say how many were cut", () => {
  const routes = Array.from({ length: 300 }, (_, i) => ({ at, event: "asset", url: `https://www.example.test/r${i}`, path: `/r${i}`, status: 200 }));
  const recorded = { rules: { destructive: false }, scope: ["www.example.test"], credentials: [] };
  const coverage = { routes: Array.from({ length: 300 }, (_, i) => ({ method: "GET", path: `/r${i}`, classes: ["injection"], identities: ["anonymous"] })) };
  const page = html(sources("baseline", { recorded, setup: { scope: ["www.example.test"] }, events: routes, report: { ...threatReport, findings: [], coverage } }));
  expect(page).toContain("<strong>300 threats</strong> · Inconclusive: 300");
  for (const text of ["100 of 300 shown.", "50 of 300 shown.", "200 of 300 shown.", "Show 92 more", "Show 42 more"]) expect(page).toContain(text);
  const first = page.slice(page.indexOf("<caption>STRIDE by route group</caption>"), page.indexOf("Show 42 more"));
  expect(first.match(/<tr>/g)).toHaveLength(9);
  // The one answer for a whole column is said in its header, not in every row.
  expect(first.match(/plan-column-note/g)).toHaveLength(2);
  expect(first).toContain('Denial of service<span class="plan-column-note">Excluded by the rules</span>');
});

test("the Plan tab opens the threat of its address, or says why it cannot", () => {
  const plan = buildRunPlan(sources("baseline", { events: [], report: threatReport })), props = { plan, id: "p", runId: "r" };
  const [threat] = plan.model.threats.items;
  const children = PlanContent({ ...props, threatKey: threat!.key }).props.children as { type: unknown; props: { threatKey?: string } }[];
  expect(children.find((item) => item.type === ThreatDrawer)?.props.threatKey).toBe(threat!.key);
  const sheet = (threatKey: string, input = plan) => renderToStaticMarkup(createElement(ThreatSheet, { ...props, plan: input, threatKey }));
  expect(sheet(threat!.key)).toContain("What speaks against it");
  expect(sheet("th-gone")).toContain("This threat is not in the current plan.");
  expect(sheet("th-gone")).not.toContain("limit");
  const cut = { ...plan, model: { ...plan.model, threats: { ...plan.model.threats, total: 900 } } };
  expect(sheet("th-gone", cut)).toContain("threats over this page&#x27;s limit");
});

test("a task link opens Trace on the agent that worked on it", () => {
  const entry = (assignment: number, taskKey: string, title: string) => ({ at, stage: "testing", kind: "command", title, worker: "w1", assignment, taskKey });
  const activity = { trace: [entry(1, "task-a", "First command"), entry(2, "task-b", "Second command")] } as unknown as PentestRunActivity;
  const run = { id: "r", state: "complete", events: [] } as never;
  const trace = (taskKey?: string) => renderToStaticMarkup(createElement(TraceTab, { run, activity, taskKey }));
  expect(trace("task-b")).toContain("Second command");
  expect(trace("task-b")).not.toContain("First command");
  expect(trace()).toContain("First command");
  expect(trace("task-gone")).toContain("The linked task has no entry in this trace.");
  expect(trace("task-gone")).toContain("First command");
});

/** `hosts` hosts with seven route groups each. The last host has the only confirmed finding, on its last group. */
const manyHosts = (hosts: number) => {
  const names = Array.from({ length: hosts }, (_, i) => `h${String(i).padStart(2, "0")}.example.test`), groups = [..."abcdefg"].map((letter) => `/${letter}`);
  return buildRunPlan(sources("baseline", {
    recorded: { rules: { destructive: false }, scope: ["*.example.test"], credentials: [] },
    events: names.flatMap((host) => groups.map((path) => ({ at, event: "asset", url: `https://${host}${path}`, path, status: 200 }))),
    report: { findings: [{ id: "F001", title: "Order search injection", severity: "high", validation: "validated", cwe: "CWE-89", endpoint: `GET https://${names.at(-1)}/g/7`, poc: { status: "unproven" } }], unproven: [], rejected: [],
      coverage: { routes: [{ method: "GET", path: "/search", classes: ["injection"], identities: ["user"] }] } },
  })).model;
};

test("the diagram holds the same flows and boundaries as the table, and says what it groups", () => {
  for (const hosts of [1, 8, 12]) {
    const model = manyHosts(hosts), { left, middle, right, lines, hiddenHosts } = flowDiagram(model);
    expect(model.flows.items.some((flow) => flow.threat)).toBe(true);
    // Every flow is on one line, whose ends and basis are the flow's own.
    expect(lines.flatMap((line) => line.flows).sort((a, b) => a - b)).toEqual(model.flows.items.map((_, index) => index));
    const boxes = new Map([...left, ...middle, ...right].map((box) => [box.id, box]));
    for (const line of lines) for (const index of line.flows) {
      const flow = model.flows.items[index]!;
      for (const [id, name] of [[line.from, flow.from], [line.to, flow.to]] as const) {
        const box = boxes.get(id)!;
        expect([box.title, ...box.routes.map((route) => route.name), ...box.folded]).toContain(name);
      }
      expect(line.basis).toBe(flow.evidence.basis);
    }
    // A route without a recorded host has a box, but it is not counted as a host.
    expect(middle.at(-1)?.title === "Host not recorded" || middle.at(-2)?.title === "Host not recorded").toBe(true);
    expect(hiddenHosts).toBe(Math.max(0, hosts - 8));

    const page = renderToStaticMarkup(createElement(FlowDiagram, { model, id: "p", runId: "r" }));
    for (const box of boxes.values()) expect(page).toContain(`title="${box.title}"`);
    for (const boundary of model.boundaries) expect(page).toContain(`<strong>${boundary.name.replaceAll("'", "&#x27;")}</strong>`);
    // The confirmed finding is never folded away, and its link keeps the diagram behind the drawer.
    for (const flow of model.flows.items) if (flow.threat) expect(page).toContain(`#/pentests/p/runs/r/plan/threat/${flow.threat}?view=diagram`);
    for (const text of ["solid line", "dashed line", "Observed", "Inferred", "more route group"]) expect(page).toContain(text);
    expect(page.includes("4 more hosts")).toBe(hosts === 12);
    expect(page).not.toMatch(/<(?:button|input|form|img)\b|sandbox|proxy/);
  }
});

test("no two boxes of the diagram overlap", () => {
  for (const hosts of [1, 8, 12, 40]) {
    const boxes = layout(manyHosts(hosts), { id: "p", runId: "r" }).nodes.filter((node) => node.type !== "divider");
    expect(boxes.length).toBeGreaterThan(10);
    boxes.forEach((a, index) => { for (const b of boxes.slice(index + 1)) {
      const apart = a.position.x + a.width! <= b.position.x || b.position.x + b.width! <= a.position.x || a.position.y + a.height! <= b.position.y || b.position.y + b.height! <= a.position.y;
      expect([hosts, a.id, b.id, apart]).toEqual([hosts, a.id, b.id, true]);
    } });
  }
});

test("a diagram made from a cut list says so, and does not state its counts as totals", () => {
  const draw = (hosts: number) => renderToStaticMarkup(createElement(FlowDiagram, { model: manyHosts(hosts), id: "p", runId: "r" }));
  const { items, total } = manyHosts(40).flows, cut = draw(40), whole = draw(8);
  expect(total).toBeGreaterThan(items.length);
  expect(cut).toContain(`Drawn from ${items.length} of ${total} flows.`);
  expect(cut).toContain("every count is a minimum");
  expect(cut).toMatch(/At least \d+ route groups/);
  expect(cut).toMatch(/At least \d+ more hosts/);
  expect(cut).not.toContain("lists every flow");
  expect(whole).toContain("lists every flow");
  expect(whole).not.toMatch(/At least|Drawn from/);
});

test("the diagram never drops a confirmed threat in silence", () => {
  const plan = buildRunPlan(sources("artex_full", { report: threatReport, events: [{ at, event: "asset", url: "https://www.example.test/orders/7", path: "/orders/7", status: 200 }] })), { model } = plan;
  const draw = (more: Partial<typeof model>) => renderToStaticMarkup(createElement(FlowDiagram, { model: { ...model, ...more }, id: "p", runId: "r" }));
  const [threat] = model.threats.items, link = `plan/threat/${threat!.key}?view=diagram`;
  expect(threat!.state).toBe("confirmed");
  // Retired from the model, but proven all the same.
  const alone = { boundaries: [] };
  expect(draw({ ...alone, threats: { items: [{ ...threat!, retired: "Merged" }], total: 1 } })).toContain(link);
  expect(draw({ ...alone, threats: { items: [{ ...threat!, retired: "Merged", state: "lead" }], total: 1 } })).not.toContain(link);
  // Without a flow it has no row, so the text says that it exists.
  expect(draw({})).not.toContain("with no flow drawn here");
  expect(draw({ threats: { items: [...model.threats.items, { ...threat!, key: "th-cart", place: { host: "www.example.test", route: "/cart" } }], total: 2 } })).toContain("1 confirmed threat is on a route with no flow drawn here: see Threats.");
  // A boundary that several threats crossed says how many more there are, also in the name of its link.
  const crossed = [{ key: "a", text: "First" }, { key: "b", text: "Second" }];
  const page = draw({ boundaries: [{ ...model.boundaries[0]!, held: "crossed", crossed }] });
  expect(page).toContain('aria-label="Crossed. First and 1 more"');
  expect(page).toContain('<span class="plan-note"> and 1 more</span>');
});

test("the table is the default, and the view stays in the links", () => {
  const plan = buildRunPlan(sources("baseline", { events: [{ at, event: "asset", url: "https://www.example.test/orders/7", path: "/orders/7", status: 200 }], report: threatReport }));
  const page = (view?: "table" | "diagram") => renderToStaticMarkup(createElement(PlanPanels, { plan, id: "p", runId: "r", view }));
  expect(page()).toBe(page("table"));
  expect(page()).toContain('<a href="#/pentests/p/runs/r/plan" aria-current="true">Table</a><a href="#/pentests/p/runs/r/plan?view=diagram">Diagram</a>');
  expect(page()).toContain("<caption>Data flows</caption>");
  expect(page("diagram")).not.toContain("<caption>Data flows</caption>");
  expect(page("diagram")).toContain(`plan/threat/${plan.model.threats.items[0]!.key}?view=diagram`);
  // Without a flow there is nothing to draw, so the boundaries stay a table and no switch is offered.
  const empty = renderToStaticMarkup(createElement(PlanPanels, { plan: buildRunPlan(sources("baseline")), id: "p", runId: "r", view: "diagram" }));
  expect(empty).toContain("<caption>Trust boundaries</caption>");
  expect(empty).not.toContain("view=diagram\">Diagram");
});

const model = { at, event: "threat_model", revision: 2, catalogue: 1, total: 1, threats: [{ id: "threat:aaaaaa", rule: "sql-injection", host: "www.example.test", route: "/search", attacker: "second_user",
  why: ["<img src=x> takes text"], kb: [{ cve: "CVE-2024-12345", kev: false, epss: 0.0002 }], weaknesses: [{ kind: "dast", ref: "probe:0001", text: "<b>Slow answer</b>" }], weaknesses_total: 9 }] };
const scope = { at, event: "pasta_scope", objectives: { business_goals: [{ text: "<b>Sell</b> books", basis: "inferred", source: "Routes" }], security_requirements: [], compliance_frameworks: [] },
  inventory: { hosts: [{ host: "www.example.test" }], apis: Array.from({ length: 12 }, (_, i) => ({ route: `/r${i}x` })), components: [{ name: "nginx" }], data_classes: [], gaps: [], totals: { apis: 90 } } };

test("objectives, inventory and the engine's reading of a threat show their basis, and a recorded model has no banner", () => {
  const plan = buildRunPlan(sources("artex_full", { events: [scope, model], report: threatReport })), page = renderToStaticMarkup(createElement(PlanPanels, { plan, id: "p", runId: "r" }));
  expect(page).not.toContain("Reconstructed afterwards");
  expect(page).toContain("1 threat recorded by the engine, revision 2.");
  expect(page).toMatch(/<dt>Compliance<\/dt><dd><span>Not recorded<\/span>/);
  expect(page).toMatch(/<dt>Sensitive data<\/dt><dd><span>Not recorded<\/span>/);
  for (const text of ["&lt;b&gt;Sell&lt;/b&gt; books", "version not recorded", "Show 4 more", "12 of 90 shown."]) expect(page).toContain(text);
  expect(page).not.toMatch(/<(?:button|input|form|img|b)\b|\b(?:secure|safe|100%|passed|covered)\b/i);
  const sheet = (threatKey: string) => renderToStaticMarkup(createElement(ThreatSheet, { plan, id: "p", runId: "r", threatKey }));
  const detail = sheet("th-aaaaaa");
  for (const text of ["Another signed-in user", "&lt;img src=x&gt; takes text", "CVE-2024-12345: not in the local copy of KEV, EPSS below 0.001", "Scanner lead: &lt;b&gt;Slow answer&lt;/b&gt;", "1 of 9 shown.", "They do not confirm or exclude the threat."]) expect(detail).toContain(text);
  // A threat that only appeared in the records has no reading from the engine.
  expect(sheet(plan.model.threats.items.find((item) => item.origin === "reconstructed")!.key)).toMatch(/<dt>Attacker profile<\/dt><dd><span>Not recorded/);
});

test("a run without those events says so, once per section", () => {
  expect(html(sources("baseline")).match(/Not recorded\. Baseline does not keep this\./g)).toHaveLength(2);
  expect(html(sources("artex_full", { active: true, events: [] })).match(/Not recorded yet\./g)).toHaveLength(2);
});

const risk = { events: [
  { ...scope, objectives: { ...scope.objectives, security_requirements: [{ text: "A search never leaks an order", basis: "declared" }], compliance_frameworks: [{ text: "LGPD", basis: "declared" }] } }, model,
  { at, event: "attack_tree", total: 1, trees: [{ threat: "threat:aaaaaa", goal: "Read <b>orders</b>", nodes: [{ id: "a", type: "and", text: "<img src=x>", state: "testing" }, { id: "b", parent: "a", type: "precondition", text: "A session", state: "met" }] }] },
  { at, event: "target_change", id: "c", kind: "declared", text: "<b>Made an account</b>", cleanup: "undone_claimed" }, { at, event: "target_change", id: "d", kind: "observed", text: "Order written" },
], report: { findings: [{ id: "F001", title: "Search leaks every order", severity: "high", validation: "validated", cwe: "CWE-89", endpoint: "GET https://www.example.test/search", cvss4: { score: 8.2, origin: "rule" } }], unproven: [], rejected: [],
  retests: [{ issue_id: "old-1", result: "inconclusive", reason: "The target answered 502" }] } };

test("a confirmed finding shows its impact by basis, its place in the order, the changes and what stays open", () => {
  const page = html(sources("artex_full", risk));
  for (const title of ["Order of the fixes", "Changes on the target", "Residual risk"]) expect(page).toContain(`>${title}</h2>`);
  for (const text of ["8.2. Vector worked out by a rule from the finding&#x27;s text", "Security requirements: <span>A search never leaks an order</span> <span class=\"plan-basis plan-basis-declared\">", "Linked by the words search, leak, order", "whether this finding breaks one",
    "All of these: &lt;img src=x&gt; <strong>Being tested</strong>", "Needs: A session <strong>Met</strong>", "First, because no other finding listed here ranks above it.", "Undone, according to the tester", "Cleanup not known", "Seen in a request: Order written",
    "Retest inconclusive, so the risk stays open: The target answered 502", "Open. Nobody has marked it", "Repudiation, on every route group without a threat of its own: Not verifiable from here."]) expect(page).toContain(text);
  expect(page).not.toMatch(/<(?:button|input|form|img|b)\b|\b(?:secure|safe|100%|passed|covered|verified|zero risk|fixed)\b/i);
});

test("a run with no finding still has its residual risk, in both presets, finished or live", () => {
  for (const preset of ["baseline", "artex_full"] as const) for (const active of [false, true]) {
    const page = html(sources(preset, { active, events: [], report: active ? undefined : { findings: [], unproven: [], rejected: [] } })), part = page.slice(page.indexOf('id="plan-residual"'));
    for (const text of ["Open confirmed risk", "Risk not ruled out", "What the run could not see", "The two groups below still apply.", "none was ruled out", "Fewer than two test accounts"]) expect(part).toContain(text);
    expect(page).toContain("No change was recorded. This does not mean that nothing changed.");
    expect(page).not.toMatch(/\b(?:secure|safe|no risk remains|zero risk)\b/i);
  }
});

test("the residual risk keeps an unproven finding beside a confirmed one, and says what it does not list", () => {
  const finding = (id: string, more = {}) => ({ id, title: `Search ${id}`, severity: "high", validation: "validated", cwe: "CWE-89", endpoint: "GET https://www.example.test/search", ...more });
  const loose = Array.from({ length: 203 }, (_, index) => finding(`U${index}`, { cwe: "", validation: "uncertain" }));
  const input = sources("artex_full", { events: [{ ...model, total: 12 }], report: { findings: [finding("F1")], unproven: [finding("F2", { validation: "uncertain" }), ...loose], rejected: [] } });
  const page = html(input), part = page.slice(page.indexOf('id="plan-residual"')), file = planMarkdown(buildRunPlan(input));
  for (const text of ["Search F2. Not proven, under a threat that another finding confirmed.", "3 more findings outside the threat model are not listed here.", "11 recorded threats not listed here"]) {
    expect(part).toContain(text);
    expect(file.slice(file.indexOf("## 16."))).toContain(text);
  }
});

test("empty records are not announced as recorded, and evidence that is still open speaks against nothing", () => {
  const empty = planMarkdown(buildRunPlan(sources("artex_full", { events: [{ event: "pasta_scope", objectives: { business_goals: [] }, inventory: { hosts: [] } }, { event: "attack_tree", total: 0, trees: [] }], report: threatReport })));
  for (const text of ["Objectives: not recorded.", "Inventory: not recorded", "Attack trees: not recorded"]) expect(empty.slice(0, empty.indexOf("# PASTA 1"))).toContain(text);
  const node = (text: string, more: object) => ({ text, children: [], ...more });
  const tree = { nodes: [node("Guess", { type: "step", state: "falsified", children: [node("Open answer", { type: "evidence", state: "inconclusive" }), node("Refused", { type: "evidence", state: "confirmed" })] })], total: 3, capec: [], attack: [] } as PlanTree;
  expect(treeSummary(tree).disproven[0]!.counter.map(({ node }) => node.text)).toEqual(["Refused"]);
});
