import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { buildRunPlan, type PlanSources } from "../src/harnesses/pentest/run-plan";
import { threatCatalogue } from "../src/harnesses/pentest/threat-catalogue";
import { engagementInputSchema } from "../src/shared/pentest";
import { planExclusions, previewPlan } from "../src/shared/run-plan";
import { engagementFrom } from "../web/src/pages/pentests/NewPentest";
import { md, mdBlock, planMarkdown } from "../web/src/pages/pentests/plan-markdown";
import PlanPreview from "../web/src/pages/pentests/PlanPreview";

const at = "2026-12-30T12:00:00Z";
/** Rendered with GitHub's extensions, which link bare addresses and emails. */
const render = (text: string) => renderToStaticMarkup(createElement(Markdown, { remarkPlugins: [remarkGfm] }, text));
const shownText = (html: string) => html.replace(/<[^>]+>/g, "").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&").trim();

const HOSTILE = [
  "[click](https://evil.test/a) ![x](https://evil.test/p.png)", "<img src=x onerror=alert(1)><a href='//evil.test'>go</a>", "https://evil.test/a|b www.evil.test evil.test ana@evil.test mailto:ana@evil.test",
  "a | b | c", "`x` ``https://evil.test`` `", "\\[a\\](https://evil.test) a\\|b", "[ref]: https://evil.test", "[^1] ~~gone~~ **bold** _it_ $x^2$", "&lt;b&gt; &#104;ttps://evil.test", "# Heading", "- item", "1. item", "> quote", "---", "<https://evil.test>", "@team #12 xmpp:a@evil.test", "(https://evil.test).", "http://localhost //evil.test/a", "+www. x www.", "\"www.evil.test\", :smile: 10.0.0.1",
];

test("recorded text stays text: no link, image, HTML, heading, list or extra cell, in a line or a table", () => {
  for (const value of HOSTILE) {
    const inLine = render(`- **Title:** ${md(value)}`), first = render(`- ${md(value)}`), cell = render(`| A | B |\n| --- | --- |\n| ${md(value)} | end |`);
    for (const html of [inLine, first, cell]) expect([value, html.match(/<(?:a|img|h\d|blockquote|del|em|hr|b|ol|input)\b/g)]).toEqual([value, null]);
    expect(first.match(/<li>/g)).toHaveLength(1);
    expect(cell.match(/<td>/g)).toHaveLength(2);
    expect(cell).toContain("<td>end</td>");
    // Nothing is lost: the reader sees the record as it was.
    expect(shownText(first)).toBe(value);
  }
  const lines = md("Title\n\n# Heading\r\n| a | b |\u2028<div>\u202etxt\u200b");
  expect(lines).not.toMatch(/[\n\r\u2028\u202e\u200b]/);
  expect(render(lines)).not.toMatch(/<(?:h1|table|div)/);
});

const sources = (hostile: string, more: Partial<PlanSources> = {}): PlanSources => ({
  run: { id: "run", engagementId: "p", state: "complete", startedAt: at, finishedAt: at, model: `m ${hostile}`, phase: "Finished", findings: 0 } as unknown as PlanSources["run"],
  active: false, now: at, secrets: [], triage: {}, unmerged: false, unreadable: false,
  engagement: {
    name: `Shop ${hostile}`, targetUrl: "https://shop.example.test/", authorization: { authorizedBy: `Jordan Lee ${hostile}`, reference: hostile }, scope: ["shop.example.test"], headers: [],
    rules: { destructive: false, scanners: true, acceptInvalidTls: false, maxRequestsPerSecond: 5, notes: "" }, credentials: [{ label: hostile, role: hostile }], budget: { minutes: 120, usd: 200 }, workers: 4, poc: "required",
  } as unknown as PlanSources["engagement"],
  setup: { scope: ["shop.example.test"], context: { notes: `Out of scope: /billing\nNOTECANARY ${hostile}`, sourcePath: "" }, experiment: { preset: "artex_full", cognition: true } },
  events: [
    { at, event: "phase", text: "starting sandbox" }, { at, event: "asset", url: "https://shop.example.test/orders/7", path: "/orders/7", status: 200, source: "katana" },
    { event: "graph", op: "node", kind: "intent", id: "intent:a", label: `Task ${hostile}`, data: { status: "clean", target_cwe: "CWE-918", focus: "POST /orders" } },
    { event: "graph", op: "node", kind: "reason", id: "reason:1", label: `Why ${hostile}` }, { at, event: "planner_decision", cycle_id: "reason:1", proposed_count: 1, accepted_count: 1 },
  ],
  report: {
    findings: [{ id: "F001", title: `Orders ${hostile}`, severity: "high", validation: "validated", cwe: "CWE-639", cvss4: { score: 8.2 }, endpoint: "GET https://shop.example.test/orders/7", remediation: `Fix ${hostile}`, poc: { status: "proven" } }],
    unproven: [{ id: "F002", title: `Odd ${hostile}`, severity: "low", validation: "uncertain" }], rejected: [],
  }, ...more,
});

test("a hostile run renders with the same structure as a plain one", () => {
  const shape = (hostile: string) => [...render(planMarkdown(buildRunPlan(sources(hostile)), { notes: true })).matchAll(/<(\/?(?!code|strong)\w+)/g)].map((match) => match[1]).join(" ");
  const plainShape = shape("text");
  expect(plainShape).not.toMatch(/\b(?:a|img)\b/);
  for (const hostile of HOSTILE) expect([hostile, shape(hostile) === plainShape]).toEqual([hostile, true]);
});

test("the file has every section, names each basis and makes no claim that the record does not support", () => {
  const plan = buildRunPlan(sources("text")), file = planMarkdown(plan);
  for (const title of ["Engagement overview", "Scope", "Methodology", "Rules of engagement", "Authorization", "Phases", "Data flow and trust boundaries", "Threats (STRIDE)", "OWASP coverage", "Findings", "Remediation and retest", "Cleanup", "Limits and missing records"]) {
    expect(file).toMatch(new RegExp(`^## \\d+\\. ${title.replace(/[()]/g, "\\$&")}$`, "m"));
  }
  for (const text of ["Review this file before sharing it", "Reconstructed afterwards; it did not guide the tests.", "OWASP Top 10 2025", "(Observed)", "(Inferred)", "(Declared)", "(Unknown)", "8.2, vector origin not recorded",
    "Retest: not recorded", "Cleanup: not recorded", "Emergency contact and testing window: Not recorded", "is an instruction to the tester, not a block", "CC BY 3.0"]) expect(file).toContain(text);
  for (const threat of plan.model.threats.items) expect(file).toContain(`. ${threat.text}\n`);
  for (const { id } of threatCatalogue.top10.categories) expect(file).toContain(`| ${id} `);
  const owasp = file.slice(file.indexOf("## 9."), file.indexOf("## 10."));
  expect(owasp).not.toContain("%");
  expect(owasp).toContain("They do not measure how much of a category was tested");
  expect(owasp).toMatch(/A01:2025 Broken Access Control \| Confirmed: 1/);
  expect(owasp).toMatch(/A07:2025 Authentication Failures \| No threat listed/);
  expect(file).not.toMatch(/\b(?:secure|safe|100%|passed|covered)\b/i);
});

test("the notes and the exclusions in them stay out unless the person asks for them", () => {
  const plan = buildRunPlan(sources("text")), without = planMarkdown(plan), chosen = planMarkdown(plan, { notes: true });
  expect(without).not.toMatch(/NOTECANARY|billing/);
  expect(without).toContain("1 line of the notes reads like an exclusion");
  expect(without).toContain("The notes given to the tester are not in this file.");
  expect(chosen).toContain("NOTECANARY");
  expect(chosen).toContain("`/billing`");
});

test("every line of the form's out of scope field is an exclusion, and the notes the tester gets stay as they were", () => {
  const setup = { name: "Shop", targets: [{ address: "https://shop.example.test" }], sourcePath: "", model: null, scoped: true, inScope: "The shop", outScope: "/billing\n\n/admin\npayments.example.test", users: [], headers: [],
    focus: ["Access control"], notes: ["Refunds", "Orders", "Old stack"], importedOutOfScope: ["cdn.example.test"], cognition: false, maxTurns: "", workers: 4, usd: "", minutes: "" };
  const { notes } = engagementFrom(setup as never, { authorizedBy: "", reference: "", confirmed: false } as never).rules!;
  expect(notes).toContain("\nThe owner says this is out of scope and must not be tested: /billing\n\n/admin\npayments.example.test\nOut of scope (imported from Burp;");
  for (const next of [["cdn.example.test"], undefined]) for (const focus of [["Access control"], []]) for (const from of [0, 1, 2, 3]) {
    const typed = setup.notes.map((note, index) => index < from ? "" : note);
    const found = planExclusions(engagementFrom({ ...setup, importedOutOfScope: next, focus, notes: typed } as never, { authorizedBy: "", reference: "" } as never).rules!.notes!);
    expect(found.slice(0, 3)).toEqual(["The owner says this is out of scope and must not be tested: /billing", "/admin", "payments.example.test"]);
    expect(found).toHaveLength(next ? 4 : 3);
  }
});

test("exclusions are found by wording, never cut, and an empty list is not stated as a fact about the notes", () => {
  expect(planExclusions("Never touch /a. Don’t test /b.\nStay away from /c\nExclusions:\n- /d\n- /e\n\nCall Ana first")).toEqual(["Never touch /a. Don’t test /b.", "Stay away from /c", "Exclusions:", "- /d", "- /e"]);
  expect(planExclusions(Array.from({ length: 25 }, (_, i) => `Do not test /p${i}`).join("\n"))).toHaveLength(25);
  const file = (notes: string, include = false) => planMarkdown(buildRunPlan(sources("text", { setup: { scope: ["shop.example.test"], context: { notes, sourcePath: "" } } })), { notes: include });
  expect(file("Leave /pay alone")).toContain("No line of the notes matched the wording checked for. The notes may still hold exclusions. The notes given to the tester are not in this file. Ask for them.");
  expect(file("Leave /pay alone", true)).not.toContain("Ask for them");
  expect(file("Do not test /pay", true)).toContain("The notes in section 4 may hold other exclusions.");
  expect(file("Do not test /pay")).toContain("there may be others");
  expect(file("")).toContain("No notes were recorded, so no other exclusion is known.");
  expect(file("Leave /pay alone")).not.toContain("No exclusion was found");
});

test("a suggested fix keeps its steps and code, stays inert, and says when it is cut", () => {
  const fix = ["1. Load the order.", "2. Compare the owner:", "```python", "if order.owner != user:", "    abort(403)  # see [x](https://evil.test)", "```", "Last step <img src=x>"].join("\n");
  const plan = (remediation: string) => buildRunPlan(sources("text", { report: { findings: [{ id: "F001", title: "Orders", severity: "high", validation: "validated", remediation }], unproven: [], rejected: [] } }));
  const file = planMarkdown(plan(fix));
  expect(file).toContain("```text\nif order.owner != user:\n    abort(403)  # see [x](https://evil.test)\n```");
  const html = render(mdBlock(fix));
  expect(html).toContain("<p>1. Load the order.</p>\n<p>2. Compare the owner:</p>");
  expect(html).not.toMatch(/<(?:a|img|ol)\b/);
  expect(file).not.toContain("Shortened");
  const long = `Start. ${"Step detail. ".repeat(110)}FINALSTEP`;
  expect(planMarkdown(plan(long))).toContain("FINALSTEP");
  for (const words of [400, 900]) expect(planMarkdown(plan("Step detail. ".repeat(words)))).toContain("**Shortened. The full fix is in the run's own report.**");
  // No recorded text closes the block early, and none picks its language.
  for (const hostile of ["````\n```\n[a](https://evil.test)\n````", "```mermaid\nclick A \"https://evil.test\"", "~~~\n```\n<img src=x>\n~~~\n# Heading", "    ```\n    [a](https://evil.test)\n\t<img src=x>", ...HOSTILE, HOSTILE.join("\n")]) {
    const page = render(mdBlock(hostile));
    expect([hostile, page.match(/<(?:a|img|h\d|blockquote|del|em|hr|b|ol|ul|table|input)\b|language-(?!text)/g)]).toEqual([hostile, null]);
  }
});

test("only a saved mark reads as set by hand", () => {
  const status = (triage: PlanSources["triage"]) => planMarkdown(buildRunPlan(sources("text", { triage })));
  expect(status({})).toContain("**Fix status:** Open. Nobody has marked it (Unknown)");
  expect(status({})).not.toContain("Set by hand");
  expect(status({ "run:F001": { status: "open", updatedAt: at } })).toContain("**Fix status:** Open, 2026-12-30 12:00 UTC. Set by hand, not by a retest (Declared)");
  expect(status({ "run:F001": { status: "resolved", updatedAt: at } })).toContain("Marked resolved, 2026-12-30 12:00 UTC. Set by hand, not by a retest (Declared)");
});

test("an empty, a live and a very large run say what is missing instead of a zero", () => {
  const empty = planMarkdown(buildRunPlan(sources("text", { events: undefined, report: undefined })));
  expect(empty).not.toContain("**Met**");
  expect(empty).toContain("This does not mean that nothing is there.");
  const live = planMarkdown(buildRunPlan(sources("text", { active: true, report: undefined })));
  expect(live).toContain("Snapshot of a running test, 2026-12-30 12:00 UTC");
  expect(live).toContain("This is not a zero result.");
  expect(live).not.toContain("Record of a run that ended");
  const many = Array.from({ length: 300 }, (_, i) => ({ method: "GET", path: `/r${i}`, classes: ["injection"], identities: ["anonymous"] }));
  const large = buildRunPlan(sources("text", { report: { findings: [], unproven: [], rejected: [], coverage: { routes: many } } }));
  // The standards count every threat, also the ones over the limit of the list.
  expect(large.model.standards.top10.find(({ id }) => id === "A05:2025")!.states).toEqual({ inconclusive: 300 });
  expect(planMarkdown(large)).toMatch(/200 of 30\d shown\./);
});

const draft = (more: object = {}) => ({
  name: "Shop", targetUrl: "https://shop.example.test", scope: ["shop.example.test"], authorization: { authorizedBy: "", reference: "", confirmed: true as const },
  rules: { notes: "Out of scope: /billing" }, credentials: [{ label: "A", role: "customer", username: "USERCANARY", password: "PASSCANARY" }], headers: [{ name: "X-Key", value: "HEADERCANARY" }], workers: 3, ...more,
});

test("the preview is the plan's own page, marked as a draft, and never says that anything ran or was authorized", () => {
  const page = renderToStaticMarkup(createElement(PlanPreview, { input: draft({ experiment: { preset: "artex_full", cognition: true } }) }));
  for (const text of ["Draft. Nothing has run.", "Scope and rules", "Autonomous recon", "3 workers. A planner chooses tasks", "Unknown until recon maps the target", "1 test account declared", "A second test account", "Non-destructive", "20 requests/s", "/billing", "Not given"]) expect(page).toContain(text);
  expect(page).not.toMatch(/<(?:button|input|form|a|img)\b/);
  expect(page).not.toMatch(/CANARY|Met<|Observed|Outcome|Reconstructed/);
  expect(renderToStaticMarkup(createElement(PlanPreview, { input: draft({ targetUrl: "no" }) }))).toContain("no plan to show");
  const plan = previewPlan(engagementInputSchema.parse(draft()), threatCatalogue.boundaries);
  expect(plan.preset).toBe("baseline");
  expect(plan.phases.every((phase) => phase.state === "not_started" && phase.entry.result === "pending" && phase.exit.result === "pending")).toBe(true);
  expect(planMarkdown(plan)).toContain("**Draft. Nothing has run.**");
});

test("the preview adds no way around the two confirmations of a launch", async () => {
  const source = await Bun.file("web/src/pages/pentests/NewPentest.tsx").text();
  expect(source.match(/<PentestConsentDialog/g)).toHaveLength(1);
  expect(source.match(/void launch\(\)/g)).toHaveLength(1);
  expect(source.match(/onClick=\{\(\) => setAsking\(true\)\}/g)).toHaveLength(1);
  expect(source).toContain("disabled={!canContinue || launching || !authorized}");
  const section = source.slice(source.indexOf("function PlanPreviewSection"), source.indexOf("/** The scope as rows"));
  expect(section).not.toMatch(/request\(|launch\(|setAuthorization|onAuthorization|setAsking/);
  // Enter on the preview's fold opens it. It does not also advance the form.
  expect(source.match(/target\?\.closest\("([^"]+)"\)\) return;/)![1]!.split(", ")).toEqual(expect.arrayContaining(["textarea", "button", "a", "select", "summary"]));
});

test("the export asks for the notes again each time it opens", async () => {
  const source = await Bun.file("web/src/pages/pentests/PlanExport.tsx").text();
  expect(source).toContain("useState(false);\n  const [notes, setNotes] = useState(false);");
  // The only way to open it clears the choice first.
  expect(source.match(/setOpen\(true\)/g)).toHaveLength(1);
  expect(source).toContain("setNotes(false); setOpen(true);");
});

test("the file holds the objectives, the inventory and the engine's reading, inert, and keeps text from the notes out by default", () => {
  const events = (hostile: string) => [
    { event: "pasta_scope", objectives: { business_goals: [{ text: `GOALCANARY ${hostile}`, basis: "declared", source: `SOURCECANARY ${hostile}` }, { text: `Sells ${hostile}`, basis: "inferred", source: hostile }],
      security_requirements: [], compliance_frameworks: [{ text: `LGPD ${hostile}`, basis: "declared", source: "SOURCECANARY" }] },
      inventory: { hosts: [{ host: "shop.example.test" }], apis: [{ route: "/api" }], components: [{ name: `nginx ${hostile}`, version: `1.2 ${hostile}`, source: hostile }], data_classes: [{ name: `Email ${hostile}` }], gaps: [{ text: `Gap ${hostile}` }], totals: { hosts: 7 } } },
    { event: "threat_model", at, revision: 1, catalogue: 1, total: 1, threats: [{ id: "threat:aaaaaa", rule: "ssrf", route: "/import", attacker: "user", why: [`Why ${hostile}`], kb: [{ cve: "CVE-2024-12345", kev: true }], weaknesses: [{ kind: "cve", cve: "CVE-2024-12345", text: `Old ${hostile}` }] }] },
  ];
  const plan = (hostile: string) => buildRunPlan(sources("text", { events: events(hostile) as never }));
  const file = planMarkdown(plan("text")), chosen = planMarkdown(plan("text"), { notes: true });
  for (const text of ["#### Compliance\n\n- LGPD text (Declared)", "#### Security requirements\n\nNot recorded (Unknown)", "1 declared in the notes, not in this file.", "Sells text (Inferred). Source: text", "version 1.2 text (Observed)", "1 of 7 shown.", "Gap text (Observed)",
    "**Attacker profile:** A signed-in user (Inferred)", "**Why it is plausible:** Why text (Inferred)", "listed in KEV, so exploited somewhere, EPSS not recorded", "**Linked weakness, candidate:** Known CVE: Old text · CVE-2024-12345 (Inferred)"]) expect(file).toContain(text);
  expect(file).not.toMatch(/GOALCANARY|SOURCECANARY|Reconstructed afterwards/);
  expect(chosen).toContain("GOALCANARY text (Declared). Source: SOURCECANARY text");
  const shape = (hostile: string) => [...render(planMarkdown(plan(hostile), { notes: true })).matchAll(/<(\/?(?!code|strong)\w+)/g)].map((match) => match[1]).join(" ");
  for (const hostile of HOSTILE) expect([hostile, shape(hostile) === shape("text")]).toEqual([hostile, true]);
  expect(planMarkdown(buildRunPlan(sources("text")))).toContain("### Technical inventory\n\nNot recorded.");
});

test("the file follows the seven stages of PASTA, and holds the impact, the order, the trees, the changes and the residual risk", () => {
  const more = (hostile: string): Partial<PlanSources> => ({ events: [
    { event: "pasta_scope", objectives: { business_goals: [], security_requirements: [{ text: `GOALCANARY orders stay private to customers ${hostile}`, basis: "declared" }], compliance_frameworks: [{ text: `LGPD ${hostile}`, basis: "declared" }] }, inventory: { data_classes: [{ name: `Email ${hostile}`, source: "/orders" }] } },
    { event: "threat_model", at, revision: 1, catalogue: 1, total: 1, threats: [{ id: "threat:aaaaaa", rule: "object-read", host: "shop.example.test", route: "/orders" }] },
    { event: "attack_tree", total: 3, trees: [{ threat: "threat:aaaaaa", goal: `Goal ${hostile}`, nodes: [{ id: "a", type: "or", text: `Root ${hostile}`, state: "testing" }, { id: "b", parent: "a", type: "step", text: `Step ${hostile}`, state: "not_tested" }], capec: [{ id: "CAPEC-1", name: hostile }], attack: [{ id: "T1190", name: hostile }] }] },
    { event: "target_change", at, id: "c", kind: "declared", host: "shop.example.test", route: "/orders", text: `Made ${hostile}`, cleanup: "pending" },
  ] as never, report: { findings: [{ id: "F001", title: `Orders of customers ${hostile}`, severity: "high", validation: "validated", cwe: "CWE-639", cvss4: { score: 8.2 }, endpoint: "GET https://shop.example.test/orders/7", remediation: "Check the owner" }], unproven: [], rejected: [], retests: [{ issue_id: `old ${hostile}`, result: "inconclusive", reason: `502 ${hostile}` }] } });
  const file = (hostile: string, notes = true) => planMarkdown(buildRunPlan(sources("text", more(hostile))), { notes });
  const chosen = file("text"), without = file("text", false);
  expect([...chosen.matchAll(/^# PASTA (\d) of 7: (.+)$/gm)].map((match) => `${match[1]} ${match[2]}`)).toEqual(["1 Objectives", "2 Technical scope", "3 Application decomposition", "4 Threat analysis", "5 Vulnerabilities and weaknesses", "6 Attack modeling", "7 Risk and impact"]);
  expect([...chosen.matchAll(/^## (\d+)\./gm)].map((match) => Number(match[1]))).toEqual(Array.from({ length: 17 }, (_, index) => index + 1));
  for (const text of ["- Any of these: Root text. **Being tested** (Inferred)\n  - Step: Step text. **Not tested** (Inferred)", "CAPEC: CAPEC-1 text", "1 of 3 recorded trees shown.", "**Business consequence:** An account reads another account's object (Inferred). Threat T1", "See T1 in section 11",
    "**Position 1:** Open. Confirmed by the validator. CVSS 4.0 8.2, rated high.", "**Cleanup pending** (Inferred). Stated by the tester: Made text (Inferred)", "### Risk not ruled out", "Retest inconclusive, so the risk stays open: 502 text (Observed)", "**Frameworks that the notes name:** LGPD text (Declared)"]) expect(chosen).toContain(text);
  expect(chosen).toContain("GOALCANARY");
  expect(without).not.toContain("GOALCANARY");
  expect(without).toContain("1 matched by wording, not in this file.");
  expect(chosen).not.toMatch(/\b(?:secure|safe|100%|passed|covered|verified|zero risk)\b/i);
  const shape = (hostile: string) => [...render(file(hostile)).matchAll(/<(\/?(?!code|strong)\w+)/g)].map((match) => match[1]).join(" ");
  for (const hostile of HOSTILE) expect([hostile, shape(hostile) === shape("text")]).toEqual([hostile, true]);
  const empty = planMarkdown(buildRunPlan(sources("text", { events: undefined, report: undefined })));
  for (const text of ["## 11. Attack trees\n\nNot recorded.", "## 16. Residual risk", "The two groups below still apply.", "The run ended without a report"]) expect(empty).toContain(text);
});

test("the file keeps the layered order apart as a comparison, and names what a tree still needs", () => {
  const events = (hostile: string) => [
    { event: "graph", op: "node", kind: "intent", id: "intent:1", label: `Read orders ${hostile}`, data: { status: "open" } },
    { event: "priority_shadow", at, claimed: "intent:1", shadow: "intent:1", rows: [{ intent: "intent:1", layer: 3, score: 7.5, parts: { base: 5, age: 2.5 } }, { intent: "intent:gone", layer: 1 }] },
    { event: "threat_model", at, revision: 1, catalogue: 1, total: 1, threats: [{ id: "threat:aaaaaa", rule: "object-read", host: "shop.example.test", route: "/orders" }] },
    { event: "attack_tree", trees: [{ threat: "threat:aaaaaa", nodes: [{ id: "a", type: "precondition", text: `Session ${hostile}`, state: "missing" }, { id: "b", type: "step", text: `Guess ${hostile}`, state: "falsified" }] }] },
  ] as never;
  const file = (hostile: string) => planMarkdown(buildRunPlan(sources("text", { events: events(hostile) })));
  const chosen = file("text");
  for (const text of ["### Layered order of the tasks, comparison only", "It does not decide the order of the tasks yet. Both orders picked the same task in 1 of 1 recorded choice.", "| Read orders text | 3, score | 7.5 | Base 5, Waiting time 2.5 |",
    "**Preconditions missing:** Session text", "**Disproven branch:** Guess text. No evidence against it is linked in the tree."]) expect(chosen).toContain(text);
  const shape = (hostile: string) => [...render(file(hostile)).matchAll(/<(\/?(?!code|strong)\w+)/g)].map((match) => match[1]).join(" ");
  for (const hostile of HOSTILE) expect([hostile, shape(hostile) === shape("text")]).toEqual([hostile, true]);
  expect(planMarkdown(buildRunPlan(sources("text")))).not.toContain("Layered order");
});
