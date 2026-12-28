import { describe, expect, test } from "bun:test";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { z } from "zod";
import { Bridge, type BridgeTarget } from "../src/providers/bridge";
import { SubscriptionFailure, classifyCliFailure } from "../src/providers/cli-failure";
import {
  ClaudeSourceCorrection,
  ClaudeSourceRequest,
  createClaudeProtocolMonitor,
  inspectEvent,
  normalizeStringifiedArrayArgs,
} from "../src/providers/cli-protocol";
import { ClaudeCodeClient } from "../src/providers/subscription";
import type { CliRequest, CliRunner } from "../src/providers/cli-process";
import { createToolSet } from "../src/harnesses/code-scanning/tools";
import { extractPriorBlackboard, extractRunLearnings, mergeEngagementLearnings, scrubLearningsText } from "../src/harnesses/pentest/learnings";
import { LocalPentests, type PentestModel } from "../src/harnesses/pentest/pentests";
import type { HarnessEngagement, HarnessLauncher, LaunchOptions } from "../src/harnesses/pentest/runner";

const debriefToolSet = createToolSet([
  {
    name: "intent_debrief",
    description: "Record structured debrief.",
    args: z.object({
      intent: z.string(),
      falsified_claims: z.array(z.string()).max(100),
      observed_deltas: z.array(z.string()).max(100),
      adjacent_pivots: z.array(z.string()).max(100),
    }),
  },
  {
    name: "bash",
    description: "Run command.",
    args: z.object({ command: z.string() }),
  },
]);

const isolatedInit = JSON.stringify({
  type: "system",
  subtype: "init",
  session_id: "sess-real-123",
  tools: ["StructuredOutput"],
  mcp_servers: [],
});

describe("Activity 1: intent_debrief stringified array normalization and diagnostics", () => {
  test("parses valid JSON-encoded array strings for declared array parameters without relaxing bounds", () => {
    const raw = {
      intent: "intent:oidc",
      falsified_claims: JSON.stringify(["claim A", "claim B"]),
      observed_deltas: JSON.stringify(["delta 1"]),
      adjacent_pivots: "[]",
    };
    const normalized = normalizeStringifiedArrayArgs("intent_debrief", raw, debriefToolSet) as Record<string, unknown>;
    expect(normalized.falsified_claims).toEqual(["claim A", "claim B"]);
    expect(normalized.observed_deltas).toEqual(["delta 1"]);
    expect(normalized.adjacent_pivots).toEqual([]);

    // Non-array strings remain untouched so strict Zod rejects them.
    const invalid = normalizeStringifiedArrayArgs(
      "intent_debrief",
      { ...raw, falsified_claims: "not-a-json-array" },
      debriefToolSet,
    ) as Record<string, unknown>;
    expect(invalid.falsified_claims).toBe("not-a-json-array");
  });

  test("Claude protocol monitor accepts stringified array args in native intent_debrief and emits typed hint on invalid_type", () => {
    const okMonitor = createClaudeProtocolMonitor(debriefToolSet);
    okMonitor(isolatedInit);
    let caught: unknown;
    try {
      okMonitor(JSON.stringify({
        type: "assistant",
        session_id: "sess-real-123",
        message: {
          usage: { input_tokens: 100, cache_creation_input_tokens: 500, cache_read_input_tokens: 2400, output_tokens: 80 },
          content: [{
            type: "tool_use",
            id: "tu_1",
            name: "intent_debrief",
            input: {
              intent: "intent:auth",
              falsified_claims: '["no unauth bypass on /v1/orgs"]',
              observed_deltas: '["401 on missing Bearer"]',
              adjacent_pivots: '["check /v1/ci/oidc/exchange"]',
            },
          }],
        },
      }));
    } catch (error) { caught = error; }
    expect(caught).toBeInstanceOf(ClaudeSourceRequest);
    const req = caught as ClaudeSourceRequest;
    expect(req.calls[0]?.args).toEqual({
      intent: "intent:auth",
      falsified_claims: ["no unauth bypass on /v1/orgs"],
      observed_deltas: ["401 on missing Bearer"],
      adjacent_pivots: ["check /v1/ci/oidc/exchange"],
    });
    expect(req.meta?.sessionId).toBe("sess-real-123");
    expect(req.meta?.usage).toEqual({ input: 3000, output: 80, cached: 2400 });

    const badMonitor = createClaudeProtocolMonitor(debriefToolSet);
    badMonitor(isolatedInit);
    let bad: unknown;
    try {
      badMonitor(JSON.stringify({
        type: "assistant",
        message: {
          content: [{
            type: "tool_use",
            id: "tu_2",
            name: "intent_debrief",
            input: { intent: "intent:auth", falsified_claims: "plain text", observed_deltas: [], adjacent_pivots: [] },
          }],
        },
      }));
    } catch (error) { bad = error; }
    expect(bad).toBeInstanceOf(ClaudeSourceCorrection);
    expect((bad as ClaudeSourceCorrection).diagnostics).toContain("falsified_claims: invalid_type (expected array of string)");
  });
});

describe("Activity 2 & 3: Opus refusal classification, zero fallback storm, and real usage capture", () => {
  test("classifyCliFailure detects model_refusal_no_fallback, stop_reason refusal, and safeguards text without echoing raw text", () => {
    const sysRefusal = JSON.stringify({ type: "system", subtype: "model_refusal_no_fallback" });
    const msgRefusal = JSON.stringify({
      type: "assistant",
      isApiErrorMessage: true,
      message: {
        stop_reason: "refusal",
        content: [{ type: "text", text: "API Error: Opus 4.8's safeguards flagged this message private-secret-token." }],
      },
    });
    const err = classifyCliFailure("claude", [sysRefusal, msgRefusal]);
    expect(err).toBeInstanceOf(SubscriptionFailure);
    expect((err as SubscriptionFailure).kind).toBe("refusal");
    expect(err!.message).not.toContain("private-secret-token");
    expect(() => inspectEvent("claude", sysRefusal)).toThrow("Claude Code could not complete this request.");
    expect(() => inspectEvent("claude", msgRefusal)).toThrow("Claude Code could not complete this request.");
  });

  test("Bridge returns 400 cyber_policy on Turn 1 refusal and 400 turn_refused mid-intent without single-shot fallback", async () => {
    let cliCalls = 0;
    const bridge = new Bridge({
      createClient: () => ({
        async run() {
          cliCalls++;
          throw new SubscriptionFailure("Claude Code's safety classifier refused this turn.", "refusal");
        },
      }),
    });
    const session = bridge.open({ provider: "claude-code", model: "claude-opus-4-8" });
    try {
      const firstResp = await fetch(`${session.baseUrl}/chat/completions`, {
        method: "POST",
        headers: { authorization: `Bearer ${session.token}`, "content-type": "application/json" },
        body: JSON.stringify({
          messages: [{ role: "system", content: "sys" }, { role: "user", content: "start test" }],
          tools: [{ type: "function", function: { name: "bash", parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } } }],
        }),
      });
      expect(firstResp.status).toBe(400);
      const firstBody = await firstResp.json() as { error: { code?: string } };
      expect(firstBody.error.code).toBe("cyber_policy");
      expect(cliCalls).toBe(1);

      const midResp = await fetch(`${session.baseUrl}/chat/completions`, {
        method: "POST",
        headers: { authorization: `Bearer ${session.token}`, "content-type": "application/json" },
        body: JSON.stringify({
          messages: [
            { role: "system", content: "sys" },
            { role: "user", content: "start test" },
            { role: "assistant", content: null, tool_calls: [{ id: "c1", function: { name: "bash", arguments: '{"command":"ls"}' } }] },
            { role: "tool", tool_call_id: "c1", content: "ok" },
          ],
          tools: [{ type: "function", function: { name: "bash", parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } } }],
        }),
      });
      expect(midResp.status).toBe(400);
      const midBody = await midResp.json() as { error: { code?: string } };
      expect(midBody.error.code).toBe("turn_refused");
      expect(cliCalls).toBe(2);
    } finally {
      session.close();
      await bridge.stop();
    }
  });

  test("ClaudeCodeClient reports real Anthropic cache usage on interrupted ClaudeSourceRequest turns", async () => {
    const usages: number[][] = [];
    const handed: { name: string; args: Record<string, unknown> }[][] = [];
    const runner: CliRunner = async (req: CliRequest) => {
      if (req.args.includes("status")) {
        return { exitCode: 0, stdout: JSON.stringify({ loggedIn: true, authMethod: "claude.ai", apiProvider: "firstParty", subscriptionType: "max" }), stderr: "" };
      }
      const line1 = isolatedInit;
      const line2 = JSON.stringify({
        type: "assistant",
        session_id: "sess-real-123",
        message: {
          usage: { input_tokens: 50, cache_creation_input_tokens: 150, cache_read_input_tokens: 1800, output_tokens: 42 },
          content: [{ type: "tool_use", id: "tu_bash", name: "bash", input: { command: "id" } }],
        },
      });
      req.onStdoutLine?.(line1);
      req.onStdoutLine?.(line2);
      return { exitCode: 0, stdout: `${line1}\n${line2}\n`, stderr: "" };
    };
    const client = new ClaudeCodeClient("claude-opus-4-8", undefined, { runner });
    await client.run({
      name: "pentest",
      system: "system",
      prompt: "run",
      schema: z.object({ text: z.string() }).strict(),
      tools: debriefToolSet,
      steps: 1,
      allowTools: true,
      signal: new AbortController().signal,
      onTool: () => { throw new Error("never"); },
      handOffTools: calls => { handed.push(calls); },
      onUsage: (i, o, c = 0) => { usages.push([i, o, c]); },
      onEvent: () => {},
    });
    expect(handed).toHaveLength(1);
    expect(handed[0]?.[0]).toEqual({ name: "bash", args: { command: "id" } });
    expect(usages).toEqual([[2000, 42, 1800]]);
  });
});

describe("Activity 6: live and resume provider/model switching", () => {
  test("BridgeSession.updateTarget hot-swaps the active target for subsequent turns", async () => {
    const seenTargets: BridgeTarget[] = [];
    const bridge = new Bridge({
      createClient: target => ({
        async run() {
          seenTargets.push(target);
          return { text: `answered by ${target.provider}:${target.model}` } as never;
        },
      }),
    });
    const session = bridge.open({ provider: "claude-code", model: "claude-opus-4-8" });
    try {
      const post = () => fetch(`${session.baseUrl}/chat/completions`, {
        method: "POST",
        headers: { authorization: `Bearer ${session.token}`, "content-type": "application/json" },
        body: JSON.stringify({ messages: [{ role: "user", content: "ping" }] }),
      });
      const r1 = await (await post()).json() as { model: string; choices: { message: { content: string } }[] };
      expect(r1.model).toBe("claude-opus-4-8");
      expect(session.updateTarget?.({ provider: "codex", model: "gpt-5.3-codex" })).toBe(true);
      const r2 = await (await post()).json() as { model: string; choices: { message: { content: string } }[] };
      expect(r2.model).toBe("gpt-5.3-codex");
      expect(seenTargets.map(t => `${t.provider}:${t.model}`)).toEqual([
        "claude-code:claude-opus-4-8",
        "codex:gpt-5.3-codex",
      ]);
    } finally {
      session.close();
      await bridge.stop();
    }
  });

  test("LocalPentests supports live bridge swap, cross-provider checkpoint+resume swap to NotHoly, and resume model swap", async () => {
    const home = await mkdtemp(join(tmpdir(), "openhack-swap-"));
    try {
      const launched: LaunchOptions[] = [];
      let stopResolver: ((code: number) => void) | undefined;
      const updatedTargets: BridgeTarget[] = [];
      const launcher: HarnessLauncher = opts => {
        launched.push(opts);
        const hold = launched.length === 1 || launched.length === 2;
        if (hold) {
          let finish!: (code: number) => void;
          const done = new Promise<number>(resolve => { finish = resolve; stopResolver = resolve; });
          return {
            done,
            stop() {
              void (async () => {
                await mkdir(opts.output, { recursive: true }).catch(() => {});
                await writeFile(join(opts.output, "routes.md"), "| /v1/health | 200 | GET | crawl |\n").catch(() => {});
                await writeFile(join(opts.output, "graph.jsonl"), JSON.stringify({ op: "node", id: "fact:1", kind: "fact", label: "Health check open", data: {} }) + "\n").catch(() => {});
                finish(0);
              })();
            },
          };
        }
        return {
          done: (async () => {
            opts.onEvent({ at: new Date().toISOString(), event: "done", state: "complete" });
            return 0;
          })(),
          stop() {},
        };
      };

      const models: Record<string, PentestModel> = {
        "claude-code:claude-opus-4-8": {
          ok: true, label: "Claude Code", ref: "claude-code", model: "claude-opus-4-8", api: "chat_completions", key: "",
          bridge: { provider: "claude-code", model: "claude-opus-4-8" },
        },
        "codex:gpt-5.3-codex": {
          ok: true, label: "Codex", ref: "codex", model: "gpt-5.3-codex", api: "chat_completions", key: "",
          bridge: { provider: "codex", model: "gpt-5.3-codex" },
        },
        "notholy:notholy-vector": {
          ok: true, label: "NotHoly", ref: "notholy", model: "notholy-vector", api: "chat_completions",
          baseUrl: "https://api.notholy.com/v1", key: "nh-test-key",
        },
      };

      const pentests = new LocalPentests({
        home,
        skipChecks: true,
        launcher,
        model: async choice => models[`${choice?.provider ?? "claude-code"}:${choice?.name ?? "claude-opus-4-8"}`] ?? { ok: false, detail: "unknown" },
        bridge: {
          open: target => ({
            baseUrl: "http://127.0.0.1:43210/v1",
            token: "ohb_test_token",
            updateTarget: next => { updatedTargets.push(next); return true; },
            close: () => {},
          }),
        },
      });

      const created = await pentests.create({
        name: "Swap Test",
        targetUrl: "https://app.example.com",
        scope: ["app.example.com"],
        authorization: { confirmed: true, authorizedBy: "Tester", reference: "REF-1" },
        model: { provider: "claude-code", name: "claude-opus-4-8" },
      });
      const run = await pentests.startRun(created.id);
      // Wait one tick for launcher to attach
      await new Promise(r => setTimeout(r, 20));

      // 1) Live subscription -> subscription hot-swap
      const liveSwapped = await pentests.switchRunModel(created.id, run.id, {
        model: { provider: "codex", name: "gpt-5.3-codex" },
        confirmed: true,
      });
      expect(liveSwapped.mode).toBe("live");
      expect(liveSwapped.run.model).toBe("gpt-5.3-codex");
      expect(updatedTargets).toEqual([{ provider: "codex", model: "gpt-5.3-codex" }]);
      expect(launched).toHaveLength(1);

      // 2) Cross-provider live swap (Codex -> NotHoly): checkpoints and auto-resumes on NotHoly
      const crossSwapped = await pentests.switchRunModel(created.id, run.id, {
        model: { provider: "notholy", name: "notholy-vector" },
        confirmed: true,
      });
      expect(crossSwapped.mode).toBe("checkpoint_resume");
      expect(crossSwapped.run.model).toBe("notholy-vector");
      expect(crossSwapped.run.provider).toBe("NotHoly");
      expect(launched).toHaveLength(2);
      expect(launched[1]?.engagement.model.name).toBe("notholy-vector");
      expect(launched[1]?.engagement.model.base_url).toBe("https://api.notholy.com/v1");
      expect(launched[1]?.engagement.continuation).toBeDefined();

      // 3) Stop and resume with another model swap
      stopResolver?.(0);
      await pentests.cancelRun(created.id, run.id).catch(() => {});
      await new Promise(r => setTimeout(r, 30));
      const resumed = await pentests.resumeRun(created.id, run.id, {
        model: { provider: "claude-code", name: "claude-opus-4-8" },
      });
      expect(resumed.model).toBe("claude-opus-4-8");
      expect(launched).toHaveLength(3);
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  });
});

describe("Activity 7 & 8: cross-run learnings extraction, secret scrubbing, and UI consent contracts", () => {
  test("extractRunLearnings scrubs secrets, captures facts/pivots/js-intel/allowlist candidates, and skips rejected/internal hosts", () => {
    const graphJournal = [
      JSON.stringify({ op: "node", id: "fact:arch", kind: "fact", label: "Uses Bearer superSecretTok999 and password=OwnerPass123!", data: {} }),
      JSON.stringify({ op: "node", id: "hypothesis:h1", kind: "hypothesis", label: "Unauth admin bypass on /v1/admin", data: { status: "closed", close_reason: "401 consistently" } }),
      JSON.stringify({ op: "node", id: "chain:p1", kind: "chain", label: "Test /v1/subscription once OAuth session exists", data: {} }),
      JSON.stringify({ op: "node", id: "capability:allowlist:target_scope:billing.example.com", kind: "capability", label: "allowlist target_scope: billing.example.com", data: { proposal: "allowlist", host: "billing.example.com", allowlist_kind: "target_scope", status: "approved", reason: "Found in JS bundle" } }),
      JSON.stringify({ op: "node", id: "capability:allowlist:target_scope:denied.example.com", kind: "capability", label: "allowlist target_scope: denied.example.com", data: { proposal: "allowlist", host: "denied.example.com", allowlist_kind: "target_scope", status: "rejected" } }),
      JSON.stringify({ op: "node", id: "capability:allowlist:target_scope:internal.localhost", kind: "capability", label: "bad", data: { proposal: "allowlist", host: "internal.localhost", allowlist_kind: "target_scope", status: "pending" } }),
    ].join("\n");

    const learnings = extractRunLearnings({
      runId: "11111111-1111-1111-1111-111111111111",
      targetUrl: "https://api.example.com",
      scope: ["api.example.com"],
      hasCredentials: false,
      ownerSecrets: ["OwnerPass123!"],
      report: { findings: [{ id: "F001", title: "Exposed Sourcemap", endpoint: "/assets/app.js.map", severity: "medium", cwe: "CWE-540" }] },
      graphJournal,
      routesMarkdown: "| path | GET | methods | found by |\n|---|---|---|---|\n| /v1/orgs | 401 | GET | api description |\n",
      jsIntelMarkdown: "### Exposed Sourcemaps (.js.map)\n- https://api.example.com/assets/app.js.map\n### Client-Side DOM / Message / Redirect Sinks\n- postMessage (app.js)\n",
    });

    expect(learnings.authMode).toBe("unauth");
    expect(learnings.confirmedFindings).toHaveLength(1);
    expect(learnings.verifiedFacts[0]).not.toContain("superSecretTok999");
    expect(learnings.verifiedFacts[0]).not.toContain("OwnerPass123!");
    expect(learnings.falsifiedHypotheses).toEqual([
      { claim: "Unauth admin bypass on /v1/admin", authMode: "unauth", reason: "401 consistently" },
    ]);
    expect(learnings.unexploredPivots).toContain("Test /v1/subscription once OAuth session exists");
    expect(learnings.mappedRoutes).toContain("/v1/orgs [401] (GET)");
    expect(learnings.jsIntelHighlights.some(x => x.includes("postMessage"))).toBe(true);
    expect(learnings.suggestedAllowlistHosts).toEqual([
      { host: "billing.example.com", kind: "target_scope", reason: "Found in JS bundle" },
    ]);

    const merged = mergeEngagementLearnings([learnings]);
    expect(merged?.prior_runs).toBe(1);
    expect(scrubLearningsText('Cookie: sid=abc; csrf=xyz {"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc"}')).not.toContain("abc");
  });

  test("LocalPentests persists learnings.json after Run 1 and injects prior_learnings into Run 2 unless carryLearnings=false", async () => {
    const home = await mkdtemp(join(tmpdir(), "openhack-learnings-"));
    try {
      const seenEngagements: HarnessEngagement[] = [];
      const launcher: HarnessLauncher = opts => {
        seenEngagements.push(opts.engagement);
        return {
          done: (async () => {
            await mkdir(opts.output, { recursive: true });
            await writeFile(join(opts.output, "graph.jsonl"), JSON.stringify({ op: "node", id: "fact:r1", kind: "fact", label: "API enforces GitHub OAuth on /v1/orgs", data: {} }) + "\n");
            await writeFile(join(opts.output, "routes.md"), "| path | GET | methods | found by |\n|---|---|---|---|\n| /v1/orgs | 401 | GET | crawl |\n");
            await writeFile(join(opts.output, "report.json"), JSON.stringify({ findings: [], unproven: [], rejected: [] }));
            opts.onEvent({ at: new Date().toISOString(), event: "done", state: "complete" });
            return 0;
          })(),
          stop() {},
        };
      };
      const pentests = new LocalPentests({
        home,
        skipChecks: true,
        launcher,
        model: async () => ({ ok: true, label: "NotHoly", ref: "notholy", model: "notholy-vector", api: "chat_completions", key: "k" }),
      });
      const created = await pentests.create({
        name: "Learnings Test",
        targetUrl: "https://api.example.com",
        scope: ["api.example.com"],
        authorization: { confirmed: true, authorizedBy: "Tester", reference: "REF-2" },
      });

      const run1 = await pentests.startRun(created.id);
      await new Promise(r => setTimeout(r, 40));
      expect(seenEngagements[0]?.prior_learnings).toBeUndefined();
      const savedLearnings = await Bun.file(join(home, "pentests", created.id, "runs", run1.id, "learnings.json")).json() as { verifiedFacts: string[] };
      expect(savedLearnings.verifiedFacts).toContain("API enforces GitHub OAuth on /v1/orgs");

      // Run 2 (default carryLearnings=true) receives consolidated prior_learnings AND full redacted blackboard + routes
      await pentests.startRun(created.id);
      await new Promise(r => setTimeout(r, 40));
      expect(seenEngagements[1]?.prior_learnings).toBeDefined();
      const carried = seenEngagements[1]?.prior_learnings as {
        prior_runs: number;
        verified_facts: string[];
        blackboard_journal?: string;
        blackboard_nodes?: number;
        routes_markdown?: string;
      };
      expect(carried.prior_runs).toBe(1);
      expect(carried.verified_facts).toContain("API enforces GitHub OAuth on /v1/orgs");
      expect(carried.blackboard_nodes).toBeGreaterThanOrEqual(1);
      expect(carried.blackboard_journal).toContain("fact:r1");
      expect(carried.routes_markdown).toContain("/v1/orgs");

      // Run 3 with carryLearnings=false starts clean
      await pentests.startRun(created.id, { carryLearnings: false });
      await new Promise(r => setTimeout(r, 40));
      expect(seenEngagements[2]?.prior_learnings).toBeUndefined();
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  });

  test("extractPriorBlackboard scrubs secrets, drops intents/sessions, resets allowlists to pending, and marks findings prior_confirmed", () => {
    const graphJournal = [
      JSON.stringify({ op: "node", id: "fact:w1:leaked", kind: "fact", label: "Header Bearer superSecret999 and OwnerPass123! on /v2/matches", data: { evidence: "X-Auth-Token: tok_123456" } }),
      JSON.stringify({ op: "node", id: "fact:session:established:customer", kind: "fact", label: "session active", data: {} }),
      JSON.stringify({ op: "node", id: "intent:old-1", kind: "intent", label: "old intent", data: { status: "clean" } }),
      JSON.stringify({ op: "node", id: "finding:f1", kind: "finding", label: "Info leak", data: { status: "confirmed" } }),
      JSON.stringify({ op: "node", id: "capability:allowlist:target_scope:staging.example.com", kind: "capability", label: "allowlist target_scope: staging.example.com", data: { proposal: "allowlist", host: "staging.example.com", allowlist_kind: "target_scope", status: "approved", approved_by: "alice" } }),
      JSON.stringify({ op: "node", id: "capability:allowlist:target_scope:rejected.example.com", kind: "capability", label: "rejected", data: { proposal: "allowlist", host: "rejected.example.com", allowlist_kind: "target_scope", status: "rejected" } }),
      JSON.stringify({ op: "edge", source: "finding:f1", target: "fact:w1:leaked", kind: "derived_from", data: {} }),
    ].join("\n");
    const out = extractPriorBlackboard({
      runs: [{ graphJournal, routesMarkdown: "| path | GET |\n|---|---|\n| /v2/matches | 401 |\n" }],
      ownerSecrets: ["OwnerPass123!"],
    });
    expect(out.blackboard_nodes).toBe(3); // fact:w1:leaked, finding:f1, capability:allowlist:staging.example.com
    expect(out.blackboard_journal).toBeDefined();
    expect(out.blackboard_journal).not.toContain("superSecret999");
    expect(out.blackboard_journal).not.toContain("OwnerPass123!");
    expect(out.blackboard_journal).not.toContain("tok_123456");
    expect(out.blackboard_journal).not.toContain("fact:session:established");
    expect(out.blackboard_journal).not.toContain("intent:old-1");
    expect(out.blackboard_journal).not.toContain("rejected.example.com");
    expect(out.blackboard_journal).toContain('"status":"prior_confirmed"');
    expect(out.blackboard_journal).toContain('"status":"pending"');
    expect(out.blackboard_journal).not.toContain("approved_by");
    expect(out.blackboard_journal).toContain('"op":"edge"');
    expect(out.routes_markdown).toContain("/v2/matches");
  });

  test("hitlCommand (provide_session) works immediately on a fresh live run without ENOENT", async () => {
    const home = await mkdtemp(join(tmpdir(), "openhack-fresh-hitl-"));
    try {
      let releaseRun!: () => void;
      const delivered: string[] = [];
      const launcher: HarnessLauncher = opts => ({
        done: new Promise<number>(resolve => {
          releaseRun = () => {
            opts.onEvent({ at: new Date().toISOString(), event: "done", state: "cancelled" });
            resolve(130);
          };
        }),
        async writeHitl(text) {
          delivered.push(text);
        },
        stop() { releaseRun(); },
      });
      const pentests = new LocalPentests({
        home,
        skipChecks: true,
        launcher,
        model: async () => ({ ok: true, label: "NotHoly", ref: "notholy", model: "notholy-vector", api: "chat_completions", key: "k" }),
      });
      const created = await pentests.create({
        name: "Fresh HITL Test",
        targetUrl: "https://api.example.com",
        scope: ["api.example.com"],
        authorization: { confirmed: true, authorizedBy: "Tester", reference: "REF-3" },
      });
      const run = await pentests.startRun(created.id);
      const res = await pentests.hitlCommand(created.id, run.id, {
        action: "provide_session",
        login: "customer",
        rawRequest: "GET /v2/matches HTTP/2\nHost: api.example.com\nX-Auth-Token: secret-session-val",
        confirmed: true,
      });
      expect(res.ok).toBe(true);
      expect(delivered).toHaveLength(1);
      expect(delivered[0]).toContain('"action":"provide_session"');
      // Never surface raw_request in the run's event stream!
      const detail = await pentests.getRun(created.id, run.id);
      expect(JSON.stringify(detail.events)).not.toContain("secret-session-val");
      releaseRun();
      await new Promise(r => setTimeout(r, 30));
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  });

  test("LocalPentests supports configurable workers (1–16) on engagement creation, startRun, and resumeRun", async () => {
    const home = await mkdtemp(join(tmpdir(), "openhack-workers-"));
    try {
      const seenWorkers: number[] = [];
      const launcher: HarnessLauncher = opts => {
        seenWorkers.push(opts.engagement.workers ?? -1);
        return {
          done: (async () => {
            await mkdir(opts.output, { recursive: true });
            await writeFile(join(opts.output, "report.json"), JSON.stringify({
              findings: [], unproven: [], rejected: [], stop_reason: "time budget reached",
            }));
            opts.onEvent({ at: new Date().toISOString(), event: "done", state: "complete" });
            return 0;
          })(),
          stop() {},
        };
      };
      const pentests = new LocalPentests({
        home,
        skipChecks: true,
        launcher,
        model: async () => ({ ok: true, label: "NotHoly", ref: "notholy", model: "notholy-vector", api: "chat_completions", key: "k" }),
      });
      const created = await pentests.create({
        name: "Workers Test",
        targetUrl: "https://api.example.com",
        scope: ["api.example.com"],
        workers: 6,
        authorization: { confirmed: true, authorizedBy: "Tester", reference: "REF-4" },
      });
      expect(created.workers).toBe(6);

      // Run 1 inherits engagement's configured workers (6)
      await pentests.startRun(created.id);
      await new Promise(r => setTimeout(r, 40));
      expect(seenWorkers[0]).toBe(6);

      // Run 2 overrides workers to 2 for this run
      await pentests.startRun(created.id, { workers: 2 });
      await new Promise(r => setTimeout(r, 40));
      expect(seenWorkers[1]).toBe(2);

      // Engagement patch updates saved workers to 16; out-of-range rejected
      const updated = await pentests.update(created.id, { workers: 16 });
      expect(updated.workers).toBe(16);
      await expect(pentests.update(created.id, { workers: 17 as unknown as number })).rejects.toThrow();
      await expect(pentests.update(created.id, { workers: 0 as unknown as number })).rejects.toThrow();
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  });

  test("UI wires live Switch model, Resume model swap, Carry learnings, and SessionExpiredModal strictly inside PentestConsentDialog", async () => {
    const runPage = await Bun.file("web/src/pages/pentests/PentestRunPage.tsx").text();
    const detailPage = await Bun.file("web/src/pages/pentests/PentestDetail.tsx").text();
    const sessionModal = await Bun.file("web/src/pages/pentests/SessionExpiredModal.tsx").text();
    expect(runPage).toContain("Switch model");
    expect(runPage).toContain("/switch-model");
    expect(runPage).toContain("confirmed: true");
    expect(runPage).toContain("Carry learnings from previous runs");
    expect(runPage).toContain("<ModelSwap");
    expect(runPage).toContain("<SessionExpiredModal");
    expect(detailPage).toContain("<ModelSwap");
    expect(detailPage).toContain("Carry learnings from previous runs");
    // Session renewal modal must always route provide_session through PentestConsentDialog.
    expect(sessionModal).toContain("<PentestConsentDialog");
    expect(sessionModal).toContain('action: "provide_session"');
    expect(sessionModal).toContain("confirmed: true");
    // Live Extend time button must route extend_time strictly through PentestConsentDialog with confirmed: true.
    expect(runPage).toContain("Extend time");
    expect(runPage).toContain('action: "extend_time"');

    const { sessionExpiredAlert } = await import("../web/src/pages/pentests/cognition");
    const expired = sessionExpiredAlert([
      { at: "2026-12-27T14:00:00Z", event: "session_established", login: "customer" },
      { at: "2026-12-27T14:25:00Z", event: "session_expired", login: "customer", host: "api.gotinder.com", status: 401, reason: "Invalid Session" },
    ]);
    expect(expired).toMatchObject({ login: "customer", host: "api.gotinder.com", status: 401 });
    // Cleared automatically once a newer session_established arrives!
    const renewed = sessionExpiredAlert([
      { at: "2026-12-27T14:00:00Z", event: "session_established", login: "customer" },
      { at: "2026-12-27T14:25:00Z", event: "session_expired", login: "customer", host: "api.gotinder.com", status: 401, reason: "Invalid Session" },
      { at: "2026-12-27T14:27:00Z", event: "session_established", login: "customer" },
    ]);
    expect(renewed).toBeNull();
  });

  test("hitlCommand (extend_time) enforces consent, bounds minutes to 5..240, and streams to live run", async () => {
    const home = await mkdtemp(join(tmpdir(), "openhack-extend-time-"));
    const delivered: string[] = [];
    let releaseRun!: () => void;
    try {
      const launcher: HarnessLauncher = opts => ({
        done: new Promise<number>(resolve => {
          releaseRun = () => {
            opts.onEvent({ at: new Date().toISOString(), event: "done", state: "cancelled" });
            resolve(130);
          };
        }),
        async writeHitl(text) {
          delivered.push(text);
        },
        stop() { releaseRun(); },
      });
      const pentests = new LocalPentests({
        home,
        skipChecks: true,
        launcher,
        model: async () => ({ ok: true, label: "NotHoly", ref: "notholy", model: "notholy-vector", api: "chat_completions", key: "k" }),
      });
      const created = await pentests.create({
        name: "Live Extend Time",
        targetUrl: "https://api.example.com",
        scope: ["api.example.com"],
        authorization: { confirmed: true, authorizedBy: "Owner", reference: "REF-EXT" },
      });
      const run = await pentests.startRun(created.id);
      await expect(pentests.hitlCommand(created.id, run.id, {
        action: "extend_time",
        minutes: 60,
        confirmed: false,
      })).rejects.toThrow(/consent/i);
      await expect(pentests.hitlCommand(created.id, run.id, {
        action: "extend_time",
        minutes: 500,
        confirmed: true,
      })).rejects.toThrow(/5 and 240/i);
      const ok = await pentests.hitlCommand(created.id, run.id, {
        action: "extend_time",
        minutes: 60,
        confirmed: true,
      });
      expect(ok.ok).toBe(true);
      expect(delivered.length).toBe(1);
      expect(delivered[0]).toContain('"action":"extend_time"');
      expect(delivered[0]).toContain('"minutes":60');
      releaseRun();
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  });
});
