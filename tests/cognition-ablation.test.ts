import { describe, expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { createElement } from "react";
import { engagementInputSchema } from "../src/shared/pentest";
import { CognitionChoice, CognitionSummary, ExperimentBadge } from "../web/src/pages/pentests/CognitionPanel";
import { DEFAULT_NEW_PENTEST_COGNITION } from "../web/src/pages/pentests/NewPentest";
import { OperatorChatDock } from "../web/src/pages/pentests/OperatorChat";
import { SecondPlanner } from "../web/src/pages/pentests/SecondPlanner";
import { activeSeconds } from "../web/src/pages/pentests/timing";
import { graphFromEvents, provenanceOf } from "../web/src/pages/pentests/RunGraph";
import {
  allowlistProposals, cognitionEnabled, controlCycles, experimentFromToggle, experimentLabel, experimentOf, findingBuckets,
  focusAreas, investigationsByPriority, matchesInvestigationFilter, metacognitiveSignals, plannerTrail,
  sanitizeActivityText, sanitizeActivityValue, sanitizeSetup, soundwaveChatMessages, unexploredSurface,
} from "../web/src/pages/pentests/cognition";

const shown = (node: ReturnType<typeof createElement>) =>
  renderToStaticMarkup(node).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();

describe("ARTEX-FULL dashboard ablation", () => {
  test("the toggle maps cleanly between Baseline and Burst Cognition (artex_full), defaulting to Burst Cognition for new pentests", () => {
    expect(DEFAULT_NEW_PENTEST_COGNITION).toBe(true);
    expect(experimentFromToggle(false)).toEqual({ preset: "baseline", cognition: false });
    expect(experimentFromToggle(true)).toEqual({ preset: "artex_full", cognition: true });
    expect(cognitionEnabled(undefined)).toBe(false);
    expect(cognitionEnabled({ preset: "baseline", cognition: false })).toBe(false);
    expect(cognitionEnabled({ preset: "artex_full", cognition: true })).toBe(true);
    expect(experimentLabel(undefined)).toBe("Baseline");
    expect(experimentLabel({ preset: "artex_full", cognition: true })).toBe("Burst Cognition");
  });

  test("saving without the field still parses, so existing pentests stay baseline", () => {
    const parsed = engagementInputSchema.parse({
      name: "Staging",
      targetUrl: "https://staging.example.com",
      authorization: { confirmed: true },
    });
    expect(parsed.experiment).toBeUndefined();
    expect(engagementInputSchema.parse({
      name: "Staging",
      targetUrl: "https://staging.example.com",
      authorization: { confirmed: true },
      experiment: { preset: "artex_full", cognition: true },
    }).experiment).toEqual({ preset: "artex_full", cognition: true });
  });

  test("the summary stays hidden until the toggle is on, then covers every required topic", () => {
    const off = shown(createElement(CognitionChoice, { checked: false, onChange: () => {} }));
    expect(off).toContain("Burst Cognition");
    expect(off).not.toContain("Intelligent Planner");
    const on = shown(createElement(CognitionChoice, { checked: true, onChange: () => {} }));
    expect(on).toContain("Intelligent Planner");
    expect(on).toContain("never runs commands");
    expect(on).toContain("Zero intents is valid only when coverage is complete");
    expect(on).toContain("traffic_search");
    expect(on).toContain("graph_snapshot");
    expect(on).toContain("intent_debrief");
    expect(on).toContain("top 12");
    expect(on).toContain("ToolRAG hides");
    expect(on).toContain("DEBRIEF");
    expect(on).toContain("ColdGraph");
    expect(on).toContain("Closed-hypothesis lock");
    expect(on).toContain("Fail-loop pause");
    expect(on).toContain("OOB channel");
    expect(on).toContain("verification oracle");
    expect(on).toContain("worker executes on the target");
    expect(on).toContain("planner does not execute on the target");
    expect(shown(createElement(CognitionSummary))).toContain("asset graph");
    const summaryHtml = renderToStaticMarkup(createElement(CognitionSummary));
    expect(summaryHtml).toContain('tabIndex="0"'.toLowerCase());
    expect(summaryHtml).toContain('class="pentest-cognition-tools"');
  });

  test("the run badge and report prefer the experiment block from report.json", () => {
    expect(shown(createElement(ExperimentBadge, { experiment: { preset: "baseline", cognition: false } }))).toBe("Baseline");
    expect(shown(createElement(ExperimentBadge, { experiment: { preset: "artex_full", cognition: true } }))).toBe("Burst Cognition");
    expect(experimentOf({
      report: { experiment: { preset: "artex_full", cognition: true, artex_sha: "abc" } },
      engagement: { experiment: { preset: "baseline", cognition: false } },
    })).toEqual({ preset: "artex_full", cognition: true });
    // While a run is live, report.experiment and setup are not populated yet, so the saved engagement
    // resolves the preset — this is what makes the live badge, Second Planner and operator chat render
    // correctly instead of defaulting to Baseline.
    expect(experimentOf({
      engagement: { experiment: { preset: "artex_full", cognition: true } },
    })).toEqual({ preset: "artex_full", cognition: true });
    // The pentest's settings can change after a run: what the run itself was started with comes first.
    expect(experimentOf({
      listed: { experiment: { preset: "artex_full", cognition: true } },
      engagement: { experiment: { preset: "baseline", cognition: false } },
    })).toEqual({ preset: "artex_full", cognition: true });
    // A genuine baseline engagement still resolves to Baseline (no Second Planner); nothing stays undefined.
    expect(experimentOf({
      engagement: { experiment: { preset: "baseline", cognition: false } },
    })).toEqual({ preset: "baseline", cognition: false });
    expect(experimentOf({})).toBeUndefined();
  });

  test("execution consent still starts unticked and the run starts only from that dialog", async () => {
    const consent = await Bun.file("web/src/pages/pentests/PentestConsent.tsx").text();
    const created = await Bun.file("web/src/pages/pentests/NewPentest.tsx").text();
    const detail = await Bun.file("web/src/pages/pentests/PentestDetail.tsx").text();
    const setupNotice = await Bun.file("web/src/pages/pentests/PentestSetup.tsx").text();
    const run = await Bun.file("web/src/pages/pentests/PentestRunPage.tsx").text();
    expect(consent).toContain("useEffect(() => { if (open) setAgreed(false); }, [open]);");
    expect(consent).toContain("disabled={!agreed || !targets.length}");
    expect(created).toContain("PentestConsentDialog");
    expect(created).toContain("setAsking(true)");
    expect(detail).toContain("PentestConsentDialog");
    expect(detail).toContain("Resume last run");
    expect(detail).toContain("!setup.model.ok");
    expect(setupNotice).toContain("Connect a provider");
    expect(run).toContain("PentestConsentDialog");
    expect(created).not.toContain("launch() : advance()");
  });

  test("ARTEX-FULL graph events keep extended kinds and provenance; baseline replay still rebuilds goal, asset and finding", () => {
    const events = [
      { at: "t0", event: "graph", op: "node", id: "goal:1", kind: "goal", label: "https://staging.example.com", data: {} },
      { at: "t1", event: "graph", op: "node", id: "route:/login", kind: "asset", label: "/login", data: { asset: "route", probes: 0 } },
      { at: "t2", event: "graph", op: "node", id: "finding:1", kind: "finding", label: "IDOR", data: { status: "candidate" } },
      { at: "t3", event: "graph", op: "node", id: "hyp:1", kind: "hypothesis", label: "Login bypass", data: { written_by: "worker", intent: "auth", evidence_ids: ["e1"] } },
      { at: "t4", event: "graph", op: "node", id: "debrief:1", kind: "debrief", label: "Closed auth", data: { adjacent_pivots: ["/admin"] } },
      { at: "t5", event: "graph", op: "node", id: "signal:1", kind: "signal", label: "stagnation", data: { detail: "three identical intents" } },
    ];
    const graph = graphFromEvents(events);
    expect([...graph.nodes.values()].map((node) => node.kind).sort()).toEqual(["asset", "debrief", "finding", "goal", "hypothesis", "signal"]);
    expect(provenanceOf(graph.nodes.get("hyp:1")!)).toEqual({ writer: "worker", intent: "auth", evidence: "e1" });
  });

  test("credential graph nodes and evidence-cited hypotheses replay cleanly with derived_from provenance", () => {
    const events = [
      { at: "t0", event: "graph", op: "node", id: "goal:target", kind: "goal", label: "https://api.example.com", data: {} },
      {
        at: "t1", event: "graph", op: "node", id: "credential:jwt-admin", kind: "credential",
        label: "Admin JWT",
        data: { redacted_value: "eyJh...[REDACTED:120ch]", origin: "jwt_inspect", scope: ["api.example.com"], validity: "valid", timestamp: "2026-12-28T12:00:00Z", written_by: "w1" },
      },
      {
        at: "t2", event: "graph", op: "node", id: "hypothesis:admin-bypass", kind: "hypothesis",
        label: "Admin token grants export access",
        data: { status: "confirmed", written_by: "w1", intent: "intent:auth", evidence_ids: ["credential:jwt-admin", "probe:0007"] },
      },
      { at: "t3", event: "graph", op: "edge", source: "hypothesis:admin-bypass", target: "credential:jwt-admin", kind: "derived_from", data: {} },
    ];
    const graph = graphFromEvents(events);
    expect(graph.nodes.get("credential:jwt-admin")?.kind).toBe("credential");
    expect(provenanceOf(graph.nodes.get("hypothesis:admin-bypass")!)).toEqual({
      writer: "w1",
      intent: "intent:auth",
      evidence: "credential:jwt-admin, probe:0007",
    });
    expect(graph.edges).toContainEqual({ source: "hypothesis:admin-bypass", target: "credential:jwt-admin", kind: "derived_from" });
  });

  test("rate_policy graph nodes replay with per-origin rps and throttled state", () => {
    const events = [
      { at: "t0", event: "graph", op: "node", id: "goal:target", kind: "goal", label: "https://api.example.com", data: {} },
      {
        at: "t1", event: "graph", op: "node", id: "rate_policy:https-api.example.com", kind: "rate_policy",
        label: "https://api.example.com (10 req/s)",
        data: { origin: "https://api.example.com", rps: 10, state: "normal", throttle_events: 0 },
      },
      {
        at: "t2", event: "graph", op: "update", id: "rate_policy:https-api.example.com",
        data: { rps: 5, state: "throttled", throttle_events: 1, last_status: 429 },
      },
    ];
    const graph = graphFromEvents(events);
    const node = graph.nodes.get("rate_policy:https-api.example.com");
    expect(node?.kind).toBe("rate_policy");
    expect(node?.data.rps).toBe(5);
    expect(node?.data.state).toBe("throttled");
    expect(node?.data.throttle_events).toBe(1);
  });

  test("ScopeSentry host/service/route nodes preserve scopesentry provenance and keep only routes in unexplored surface", () => {
    const events = [
      { at: "t0", event: "graph", op: "node", id: "goal:target", kind: "goal", label: "https://app.example.com", data: {} },
      { at: "t1", event: "graph", op: "node", id: "asset:host:app.example.com", kind: "asset", label: "app.example.com", data: { asset: "host", found_by: "scopesentry", ip: "203.0.113.10", probes: 0 } },
      { at: "t2", event: "graph", op: "node", id: "asset:service:app.example.com:8443", kind: "asset", label: "app.example.com:8443 (https)", data: { asset: "service", found_by: "scopesentry", host: "app.example.com", port: 8443, probes: 0 } },
      { at: "t3", event: "graph", op: "node", id: "route:/api/v2/admin", kind: "asset", label: "/api/v2/admin", data: { asset: "route", found_by: "scopesentry", host: "app.example.com", probes: 0 } },
    ];
    const graph = graphFromEvents(events);
    expect(provenanceOf(graph.nodes.get("asset:host:app.example.com")!).writer).toBe("scopesentry");
    expect(provenanceOf(graph.nodes.get("route:/api/v2/admin")!).writer).toBe("scopesentry");
    const surface = unexploredSurface(events);
    expect(surface.routes).toEqual(["/api/v2/admin"]);
  });

  test("the second-planner view draws HITL controls that stay inactive until a live intent is selected", () => {
    const html = renderToStaticMarkup(createElement(SecondPlanner, {
      events: [
        { at: "t1", event: "planner", action: "emitted", intent: "auth", reason: "login untested" },
        { at: "t2", event: "planner", action: "refused", intent: "pay", reason: "closed hypothesis" },
        { at: "t3", event: "graph", op: "node", id: "finding:1", kind: "finding", label: "IDOR", data: { status: "validated" } },
        { at: "t4", event: "graph", op: "node", id: "route:/admin", kind: "asset", label: "/admin", data: { probes: 0 } },
        { at: "t5", event: "signal", label: "fail-loop", text: "three identical failures" },
      ],
      report: {
        findings: [], unproven: [], rejected: [],
        coverage: { classes_never_tried: ["idor"] },
      },
    }));
    const text = html.replace(/<[^>]+>/g, " ");
    expect(text).toContain("HITL controls");
    expect(text).toContain("Planner decision trail");
    expect(text).toContain("emitted");
    expect(text).toContain("refused");
    expect(text).toContain("closed hypothesis");
    expect(text).toContain("Validated");
    expect(text).toContain("Unexplored surface");
    expect(text).toContain("/admin");
    expect(text).toContain("idor");
    expect(text).toContain("fail-loop");
    expect(text).toContain("Steer");
    expect(text).toContain("Kill");
    expect(text).toContain("Resume from this node");
    expect(text).not.toContain("Operator communication");
    expect(html).toMatch(/disabled/);
    expect(html).not.toMatch(/Launch pentest|Resume last run|Run again/);
  });

  test("activity sanitizers keep counts and exchange ids and drop tokens, mail bodies and traffic bodies", () => {
    expect(sanitizeActivityText("mail token ohmb_secretvalue")).toContain("[redacted]");
    expect(sanitizeActivityValue({
      exchange_id: "ex-1", count: 4, token: "ohmb_secret", body: "one-time code 123456",
      request_body: "password=hunter2", response_body: "session=abc",
    })).toEqual({ exchange_id: "ex-1", count: 4 });
    expect(sanitizeSetup({
      target_url: "https://staging.example.com",
      mailbox: { token: "ohmb_secret", addresses: ["a@inbox.example"] },
      mailbox_addresses: ["a@inbox.example"],
      authorization: { authorized_by: "Acme", reference: "SOW-12", confirmed: true, token: "secret" },
    })).toEqual({
      target_url: "https://staging.example.com",
      mailbox_addresses: ["a@inbox.example"],
      authorization: { authorized_by: "Acme", reference: "SOW-12", confirmed: true },
    });
  });

  test("a later finding event moves a live candidate into its settled bucket", () => {
    const buckets = findingBuckets([
      { at: "t1", event: "candidate", title: "Open redirect" },
      { at: "t2", event: "finding", finding: { title: "Open redirect", validation: "validated" } },
    ]);
    expect(buckets.candidate).toEqual([]);
    expect(buckets.validated).toEqual(["Open redirect"]);
  });

  test("planner trail, finding buckets, unexplored surface and signals read the recorded events", () => {
    const events = [
      { at: "t1", event: "planner", action: "steered", intent: "auth", reason: "focus login" },
      { at: "t2", event: "planner", action: "killed", intent: "auth", reason: "fail-loop" },
      { at: "t3", event: "candidate", title: "Open redirect" },
      { at: "t4", event: "graph", op: "node", id: "debrief:1", kind: "debrief", label: "done", data: { adjacent_pivots: ["/admin"] } },
      { at: "t5", event: "metacognition", label: "stagnation", text: "no finding" },
    ];
    expect(plannerTrail(events).map((item) => item.action)).toEqual(["steered", "killed"]);
    expect(findingBuckets(events).candidate).toEqual(["Open redirect"]);
    expect(unexploredSurface(events).debriefPivots).toEqual(["/admin"]);
    expect(metacognitiveSignals(events)[0]?.name).toBe("stagnation");
  });

  test("control cycles surface the planner's reason nodes with cited evidence and produced intents", () => {
    const events = [
      {
        at: "t1", event: "graph", op: "node", id: "reason:cyc-1", kind: "reason",
        label: "deepen the idor lead; stop switching surfaces",
        data: { cites: ["fact:idor", "signal:shallow_switching:1"], produced: ["intent:verify-idor"], ks: "planner", actions: { steered: 1 } },
      },
      // The intent the cycle produced carries its own grounding for the trail.
      {
        at: "t2", event: "graph", op: "node", id: "intent:verify-idor", kind: "intent",
        label: "verify idor", data: { planner_action: "emitted", reason: "grounded in the scanner lead", cites: ["fact:idor"] },
      },
    ];
    const cycles = controlCycles(events);
    expect(cycles).toHaveLength(1);
    expect(cycles[0]?.orientation).toContain("deepen the idor lead");
    expect(cycles[0]?.cites).toEqual(["fact:idor", "signal:shallow_switching:1"]);
    expect(cycles[0]?.produced).toEqual(["intent:verify-idor"]);
    expect(cycles[0]?.actions).toEqual({ steered: 1 });
    // The produced intent's grounding reaches the per-intent trail too.
    const emitted = plannerTrail(events).find((item) => item.intentId === "intent:verify-idor");
    expect(emitted?.reason).toContain("grounded in the scanner lead");
    expect(emitted?.cites).toEqual(["fact:idor"]);
    // The baseline board (no reason nodes) yields no control cycles.
    expect(controlCycles([{ at: "t1", event: "graph", op: "node", id: "intent:x", kind: "intent", label: "x", data: {} }])).toEqual([]);
  });

  test("focus areas surface the operator's interest mapped onto the families, weighted and read-only", () => {
    const events = [
      { at: "t0", event: "graph", op: "node", id: "goal:1", kind: "goal", label: "https://staging.example.com", data: {} },
      {
        at: "t1", event: "graph", op: "node", id: "focus-area:business-logic", kind: "fact",
        label: "interest (business logic): coupon stacking",
        data: { observer: "goals", source: "operator", family: "business logic", focus_area: true, weight: 3, hint: "coupon stacking and checkout totals" },
      },
      {
        at: "t2", event: "graph", op: "node", id: "focus-area:access-control", kind: "fact",
        label: "interest (access control): admin panel",
        data: { observer: "goals", source: "operator", family: "access control", focus_area: true, weight: 1, hint: "admin panel reach" },
      },
    ];
    const areas = focusAreas(events);
    // Sorted by weight descending; carries family + hint + weight.
    expect(areas.map((a) => a.family)).toEqual(["business logic", "access control"]);
    expect(areas[0]?.weight).toBe(3);
    expect(areas[0]?.hint).toContain("coupon stacking");
    // The baseline board (no focus-area facts) surfaces nothing.
    expect(focusAreas([{ at: "t0", event: "graph", op: "node", id: "intent:x", kind: "intent", label: "x", data: {} }])).toEqual([]);
  });

  test("allowlist proposals recover from ok:false, preserve rejectedBy, and stay gated by PentestConsentDialog", async () => {
    const baseEvents = [
      {
        at: "t1", event: "graph", op: "node", id: "capability:allowlist:osint_provider:crt.sh",
        kind: "capability", label: "allowlist osint_provider: crt.sh",
        data: { proposal: "allowlist", host: "crt.sh", allowlist_kind: "osint_provider", status: "pending", reason: "CT lookup", evidence: "root domain" },
      },
      {
        at: "t2", event: "hitl", action: "approve_allowlist", host: "crt.sh",
        allowlist_kind: "osint_provider", proposal_id: "capability:allowlist:osint_provider:crt.sh", status: "queued",
      },
      {
        at: "t3", event: "hitl", action: "approve_allowlist", host: "crt.sh",
        allowlist_kind: "osint_provider", proposal_id: "capability:allowlist:osint_provider:crt.sh", ok: false, reason: "transient error",
      },
    ];
    const afterFailure = allowlistProposals(baseEvents);
    expect(afterFailure).toHaveLength(1);
    expect(afterFailure[0]).toMatchObject({
      host: "crt.sh", kind: "osint_provider", status: "pending", queuedAction: undefined, error: "transient error",
    });

    const afterReject = allowlistProposals([
      ...baseEvents,
      {
        at: "t4", event: "hitl", action: "reject_allowlist", host: "crt.sh",
        allowlist_kind: "osint_provider", proposal_id: "capability:allowlist:osint_provider:crt.sh",
        ok: true, rejected_by: "Dr. Researcher",
      },
    ]);
    expect(afterReject[0]).toMatchObject({ status: "rejected", rejectedBy: "Dr. Researcher", error: undefined });

    const html = renderToStaticMarkup(createElement(SecondPlanner, {
      events: baseEvents,
      live: true,
      pentestId: "11111111-1111-1111-1111-111111111111",
      runId: "22222222-2222-2222-2222-222222222222",
      targets: ["app.example.com"],
    }));
    const text = html.replace(/<[^>]+>/g, " ");
    expect(text).toContain("Allowlist proposals");
    expect(text).toContain("Allow");
    expect(text).toContain("Deny");
    expect(html).toContain('aria-label="Allow crt.sh"');
    expect(html).toContain('aria-label="Deny crt.sh"');
    expect(text).toContain("transient error");

    // Pending proposals stay actionable while the run is stopped: Allow still opens the consent dialog.
    const stoppedHtml = renderToStaticMarkup(createElement(SecondPlanner, {
      events: baseEvents,
      live: false,
      pentestId: "11111111-1111-1111-1111-111111111111",
      runId: "22222222-2222-2222-2222-222222222222",
    }));
    expect(stoppedHtml).toContain('aria-label="Allow crt.sh"');
    expect(stoppedHtml).toContain('aria-label="Deny crt.sh"');
    expect(stoppedHtml).not.toContain('aria-label="Allow crt.sh" disabled');
    expect(stoppedHtml).toContain("without resuming the engine");
    expect(stoppedHtml).not.toContain("Operator communication");

    const source = await Bun.file("web/src/pages/pentests/SecondPlanner.tsx").text();
    expect(source).toContain("setPendingAllowlist(proposal)");
    expect(source.match(/approve_allowlist/g)?.length).toBe(2);
  });

  test("metacognitive signals explain blocked/unpursued causes, blocked intents show reason, and Soundwave renders an interactive chat", async () => {
    const events = [
      {
        at: "t1", event: "graph", op: "node", id: "signal:gate_constant:1", kind: "signal", label: "gate_constant",
        data: { host: "other.example.com", path: "/api", status: "blocked", count: 6 },
      },
      {
        at: "t2", event: "graph", op: "node", id: "signal:unlocked_chains:1", kind: "signal", label: "unlocked_chains",
        data: { unpursued_chains: 4 },
      },
      {
        at: "t3", event: "graph", op: "node", id: "intent:inj", kind: "intent", label: "injection",
        data: { status: "blocked", priority: 8, reason: "fail-loop: repeated curl exit 7" },
      },
      {
        at: "t4", event: "soundwave_chat", id: "h:1", role: "operator", text: "Priorize validar a hipótese de IDOR",
      },
      {
        at: "t5", event: "soundwave_chat", id: "h:1", role: "operator", text: "Priorize validar a hipótese de IDOR", fact: "fact:operator:h:1",
      },
      {
        at: "t6", event: "soundwave_chat", id: "sw:h:1", reply_to: "h:1", role: "soundwave",
        text: "Registrei diretriz prioritária para o planner validar o IDOR com PoC.",
        guidance: [{ id: "fact:soundwave:0", label: "Prioritize IDOR validation + PoC" }],
      },
    ];
    const signals = metacognitiveSignals(events);
    expect(signals).toHaveLength(2);
    expect(signals[0]?.status).toBe("blocked");
    expect(signals[0]?.detail).toContain("egress proxy");
    expect(signals[1]?.detail).toContain("4 unlocked");

    const items = investigationsByPriority(events);
    expect(items[0]?.blockReason).toBe("fail-loop: repeated curl exit 7");

    const messages = soundwaveChatMessages(events);
    expect(messages).toHaveLength(2); // h:1 deduplicated cleanly
    expect(messages[0]).toMatchObject({ role: "operator", text: "Priorize validar a hipótese de IDOR" });
    expect(messages[1]).toMatchObject({ role: "soundwave", kind: "reply" });

    const html = renderToStaticMarkup(createElement(SecondPlanner, {
      events,
      selectedId: "intent:inj",
      live: true,
      pentestId: "11111111-1111-1111-1111-111111111111",
      runId: "22222222-2222-2222-2222-222222222222",
    }));
    const text = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
    expect(text).toContain("egress proxy");
    expect(text).toContain("Blocked reason");
    expect(text).toContain("fail-loop: repeated curl exit 7");
    expect(text).not.toContain("Operator communication");

    const chat = renderToStaticMarkup(createElement(OperatorChatDock, {
      events,
      live: true,
      pentestId: "11111111-1111-1111-1111-111111111111",
      runId: "22222222-2222-2222-2222-222222222222",
    }));
    expect(chat).toContain('aria-label="Open operator conversation"');
    const dock = await Bun.file("web/src/pages/pentests/OperatorChat.tsx").text();
    expect(dock).toContain("onClick=");
    expect(dock).toMatch(/onPointerUp[\s\S]*suppressClick|suppressClick[\s\S]*onClick/);

    const notes = soundwaveChatMessages([
      { at: "t7", event: "graph", op: "node", id: "fact:soundwave:3", kind: "fact", label: "Blocked/holding items: intent:injection", data: { observer: "soundwave" } },
    ]);
    expect(notes[0]).toMatchObject({ role: "soundwave", kind: "guidance", text: "Blocked/holding items: intent:injection" });
  });

  test("testing time leaves out stop/resume gaps and usage-limit holds", () => {
    const seconds = activeSeconds(
      { startedAt: "2026-12-23T13:14:10.000Z", finishedAt: "2026-12-23T17:06:19.000Z" },
      [
        { at: "2026-12-23T13:35:53.000Z", event: "quota_wait", until: "2026-12-23T16:00:30.000Z" },
        { at: "2026-12-23T14:29:21.000Z", event: "done", state: "cancelled" },
        { at: "2026-12-23T14:57:45.000Z", event: "phase", text: "resumed: continuing this run from where it stopped" },
        { at: "2026-12-23T14:58:00.000Z", event: "quota_wait", until: "2026-12-23T16:00:30.000Z" },
        { at: "2026-12-23T16:00:30.000Z", event: "quota_resume", held_seconds: 2254 },
        { at: "2026-12-23T16:14:39.000Z", event: "quota_wait", until: "2026-12-23T21:00:30.000Z" },
        { at: "2026-12-23T17:06:19.000Z", event: "done", state: "cancelled" },
      ],
    );
    // First part tests until the hold, then the resume tests from quota_resume until the next hold.
    expect(seconds).toBeGreaterThan(30 * 60);
    expect(seconds).toBeLessThan(45 * 60);
  });

  test("investigations are ordered by priority and status with linked debrief/chain counts and graph filters", () => {
    const events = [
      { at: "t0", event: "graph", op: "node", id: "goal:target", kind: "goal", label: "https://app.example.com", data: {} },
      { at: "t1", event: "graph", op: "node", id: "intent:info", kind: "intent", label: "information exposure", data: { status: "open", priority: 5, specialist: "analyst" } },
      { at: "t2", event: "graph", op: "node", id: "intent:ac", kind: "intent", label: "access control", data: { status: "clean", priority: 9, specialist: "exploit", worker: "w4" } },
      { at: "t3", event: "graph", op: "node", id: "intent:discover", kind: "intent", label: "discover surface", data: { status: "claimed", priority: 9, specialist: "recon", worker: "w2" } },
      { at: "t4", event: "graph", op: "node", id: "intent:inj", kind: "intent", label: "injection", data: { status: "blocked", priority: 8, last_error: "502 upstream", blocked_by: ["intent:discover"] } },
      { at: "t5", event: "graph", op: "node", id: "debrief:ac", kind: "debrief", label: "intent:ac", data: {} },
      { at: "t6", event: "graph", op: "node", id: "chain:ac:0", kind: "chain", label: "Test cross-tenant BOLA", data: { source: "debrief:ac" } },
      { at: "t7", event: "graph", op: "edge", source: "debrief:ac", target: "intent:ac", kind: "derived_from" },
      { at: "t8", event: "graph", op: "edge", source: "debrief:ac", target: "chain:ac:0", kind: "unlocks" },
      { at: "t9", event: "graph", op: "node", id: "hyp:1", kind: "hypothesis", label: "BOLA on /v1/user/{id}", data: { intent: "intent:ac", status: "closed" } },
    ];
    const items = investigationsByPriority(events);
    expect(items.map((item) => item.id)).toEqual(["intent:discover", "intent:ac", "intent:inj", "intent:info"]);
    const ac = items.find((item) => item.id === "intent:ac")!;
    expect(ac.debriefCount).toBe(1);
    expect(ac.chainCount).toBe(1);
    expect(ac.hypothesisCount).toBe(1);
    expect(ac.linkedIds).toEqual(expect.arrayContaining(["debrief:ac", "chain:ac:0", "hyp:1"]));

    expect(items.filter((item) => matchesInvestigationFilter(item, "active")).map((i) => i.id)).toEqual(["intent:discover", "intent:info"]);
    expect(items.filter((item) => matchesInvestigationFilter(item, "high")).map((i) => i.id)).toEqual(["intent:discover", "intent:ac", "intent:inj"]);
    expect(items.filter((item) => matchesInvestigationFilter(item, "findings")).map((i) => i.id)).toEqual(["intent:ac"]);
    expect(items.filter((item) => matchesInvestigationFilter(item, "blocked")).map((i) => i.id)).toEqual(["intent:inj"]);

    const html = renderToStaticMarkup(createElement(SecondPlanner, { events, selectedId: "intent:ac" }));
    const text = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
    expect(text).toContain("Investigations by priority");
    expect(text).toContain("P9");
    expect(text).toContain("discover surface");
    expect(text).toContain("access control");
    expect(text).toContain("Connected nodes");
    expect(html).toContain("<details");
  });
});
