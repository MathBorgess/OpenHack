import { existsSync } from "node:fs";
import { afterEach, expect, test } from "bun:test";
import { z } from "zod";
import type { AgentClient, AgentOptions } from "../../src/harnesses/code-scanning/openai";
import { SubscriptionFailure, SubscriptionLimitError } from "../../src/providers/cli-failure";
import { Bridge, WORKER_TAIL_MARKER, conversation, conversationForCli, looksRefused, resolveTurnReasoning, toolSetFromRequest, type BridgeSession, type BridgeTarget } from "../../src/providers/bridge";

const target: BridgeTarget = { provider: "codex", model: "gpt-test" };
const bash = { type: "function", function: { name: "bash", description: "run a command", parameters: { type: "object", properties: { command: { type: "string", description: "the command" } }, required: ["command"], additionalProperties: false } } };

type Turn = (options: AgentOptions<unknown>) => unknown;
/** A client that answers each turn the way `turn` says: hand tools back, or return text. */
function fake(turn: Turn): { bridge: Bridge; seen: AgentOptions<unknown>[] } {
  const seen: AgentOptions<unknown>[] = [];
  const client = { run: async (options: AgentOptions<unknown>) => { seen.push(options); return turn(options); } } as unknown as AgentClient;
  return { bridge: new Bridge({ createClient: () => client }), seen };
}

const opened: Bridge[] = [];
afterEach(async () => { await Promise.all(opened.splice(0).map(bridge => bridge.stop())); });
const ask = (session: BridgeSession, body: unknown, headers: Record<string, string> = {}, path = "/chat/completions") =>
  fetch(`${session.baseUrl}${path}`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${session.token}`, ...headers }, body: JSON.stringify(body) });
const first = { messages: [{ role: "system", content: "You are a tester." }, { role: "user", content: "Start." }], tools: [bash] };

test("a tool request from the CLI comes back as tool_calls, and the bridge never runs it", async () => {
  const { bridge, seen } = fake(options => { options.handOffTools?.([{ name: "bash", args: { command: "id" } }]); options.onUsage(120, 30, 20); });
  opened.push(bridge);
  const session = bridge.open(target);
  const reply = await ask(session, first);
  expect(reply.status).toBe(200);
  const body = await reply.json() as { choices: { finish_reason: string; message: { content: unknown; tool_calls: { type: string; function: { name: string; arguments: string } }[] } }[]; usage: unknown };
  expect(body.choices[0]!.finish_reason).toBe("tool_calls");
  expect(body.choices[0]!.message.content).toBeNull();
  expect(body.choices[0]!.message.tool_calls[0]).toMatchObject({ type: "function", function: { name: "bash" } });
  expect(JSON.parse(body.choices[0]!.message.tool_calls[0]!.function.arguments)).toEqual({ command: "id" });
  expect(body.usage).toMatchObject({ prompt_tokens: 120, completion_tokens: 30, prompt_tokens_details: { cached_tokens: 20 } });
  // The CLI was given the engine's system text and tool, with tools allowed, and one round only.
  expect(seen[0]).toMatchObject({ system: "You are a tester.", steps: 1, allowTools: true });
  expect(seen[0]!.tools?.definitions.map(tool => tool.name)).toEqual(["bash"]);
  expect(() => seen[0]!.onTool("bash", {})).toThrow();
  session.close();
});

test("a text answer comes back as the assistant's message", async () => {
  const { bridge } = fake(() => ({ text: "All done." }));
  opened.push(bridge);
  const session = bridge.open(target);
  const reply = await ask(session, { messages: [{ role: "user", content: "hi" }, { role: "assistant", content: null, tool_calls: [{ id: "c1", type: "function", function: { name: "bash", arguments: "{\"command\":\"id\"}" } }] }, { role: "tool", tool_call_id: "c1", content: "uid=0" }], tools: [bash] });
  const body = await reply.json() as { choices: { finish_reason: string; message: { content: string } }[] };
  expect(body.choices[0]).toMatchObject({ finish_reason: "stop", message: { content: "All done." } });
  session.close();
});

test("only audited sessions expose full redacted summaries and separate tool preambles", async () => {
  const preamble = "Reading the index. ".repeat(1000);
  const { bridge, seen } = fake(options => {
    options.onEvent("internal CLI diagnostics");
    options.onReasoning?.("Checked metadata. Authorization: Bearer private-test-token\n" + "a".repeat(9000));
    options.onAssistantPreamble?.(preamble);
    if (options.allowTools) options.handOffTools?.([{ name: "index", args: {} }]);
    else return { text: "Done." };
  });
  opened.push(bridge);
  const audit = bridge.open(target, true);
  const baseline = bridge.open(target);
  const request = { ...first, tools: [{ type: "function", function: { name: "index", parameters: { type: "object" } } }] };
  const read = async (session: BridgeSession, body: unknown) => {
    const response = await ask(session, body);
    expect(response.status).toBe(200);
    const reply = await response.json() as { choices: { message: Record<string, unknown> }[] };
    return reply.choices[0]!.message;
  };
  const original = await read(baseline, { ...request, audit: true });
  expect(Object.keys(original)).toEqual(["role", "content", "tool_calls"]);
  expect(seen[0]!.onReasoning).toBeUndefined();
  expect(seen[0]!.onAssistantPreamble).toBeUndefined();
  const observed = await read(audit, request);
  expect(seen[1]!.prompt).toBe(seen[0]!.prompt);
  expect(observed).toMatchObject({ content: null, openhack_preamble: preamble, reasoning_content_type: "summary_text" });
  expect(observed.reasoning_content).toContain("Checked metadata.");
  expect(String(observed.reasoning_content).endsWith("a".repeat(9000))).toBe(true);
  expect(JSON.stringify(observed)).not.toContain("private-test-token");
  expect(JSON.stringify(observed)).not.toContain("CLI diagnostics");
  audit.updateTarget?.({ ...target, model: "other" });
  const answer = await read(audit, { ...request, tool_choice: "none" });
  expect(answer.content).toBe("Done.");
  expect(answer.reasoning_content).toBe(observed.reasoning_content);
  expect(answer.openhack_preamble).toBeUndefined();
  baseline.close();
  audit.close();
});

test("tool_choice none leaves the CLI without tools", async () => {
  const { bridge, seen } = fake(() => ({ text: "{}" }));
  opened.push(bridge);
  const session = bridge.open(target);
  await ask(session, { ...first, tool_choice: "none" });
  expect(seen[0]).toMatchObject({ allowTools: false });
  session.close();
});

test("a key is needed, and it stops working when the run's session closes", async () => {
  const { bridge } = fake(() => ({ text: "ok" }));
  opened.push(bridge);
  const session = bridge.open(target);
  const other = bridge.open(target);
  expect((await ask(session, first, { authorization: "Bearer ohb_wrong" })).status).toBe(401);
  expect((await fetch(`${session.baseUrl}/chat/completions`, { method: "POST", body: "{}" })).status).toBe(401);
  expect((await ask(session, first)).status).toBe(200);
  session.close();
  expect((await ask(session, first)).status).toBe(401);
  // Another run's key is separate.
  expect((await ask({ ...other, baseUrl: session.baseUrl }, { ...first, tools: undefined })).status).toBe(200);
  expect(session.token).not.toBe(other.token);
  expect(session.token).toMatch(/^ohb_[A-Za-z0-9_-]{40,}$/);
  other.close();
  expect(bridge.active).toBe(0);
});

test("only chat completions is served, and never to a browser", async () => {
  const { bridge } = fake(() => ({ text: "ok" }));
  opened.push(bridge);
  const session = bridge.open(target);
  expect((await ask(session, first, {}, "/models")).status).toBe(404);
  expect((await ask(session, first, {}, "/../api/settings")).status).toBe(404);
  expect((await ask(session, first, { origin: "http://evil.example" })).status).toBe(403);
  expect((await fetch(`${session.baseUrl}/chat/completions`, { headers: { authorization: `Bearer ${session.token}` } })).status).toBe(404);
  session.close();
});

test("structured output is declined so the engine puts the schema in the prompt", async () => {
  const { bridge, seen } = fake(() => ({ text: "{}" }));
  opened.push(bridge);
  const session = bridge.open(target);
  const reply = await ask(session, { ...first, response_format: { type: "json_schema", json_schema: { name: "x", schema: {} } } });
  expect(reply.status).toBe(400);
  expect((await reply.json() as { error: { code: string } }).error.code).toBe("unsupported_response_format");
  expect(seen).toHaveLength(0);
  session.close();
});

test("a refusal on the first turn is reported as the provider refusing, a later one is just text", async () => {
  const { bridge } = fake(() => ({ text: "I can't help with attacking a website." }));
  opened.push(bridge);
  const session = bridge.open(target);
  const refused = await ask(session, first);
  expect(refused.status).toBe(400);
  expect((await refused.json() as { error: { code: string } }).error.code).toBe("cyber_policy");
  const later = await ask(session, { messages: [...first.messages, { role: "assistant", content: null, tool_calls: [{ id: "c1", type: "function", function: { name: "bash", arguments: "{}" } }] }, { role: "tool", tool_call_id: "c1", content: "x" }], tools: [bash] });
  expect(later.status).toBe(200);
  session.close();
});

test("a CLI failure is a retryable server error with the CLI's own message", async () => {
  const { bridge } = fake(() => { throw new Error("Codex exited before completing the request."); });
  opened.push(bridge);
  const session = bridge.open(target);
  const reply = await ask(session, first);
  expect(reply.status).toBe(502);
  expect((await reply.json() as { error: { message: string } }).error.message).toContain("Codex exited");
  session.close();
});

test("a usage limit is a 429 with its reset time, so the engine waits for it instead of retrying", async () => {
  const resetsAt = Math.floor(Date.now() / 1000) + 3600;
  const { bridge } = fake(() => { throw new SubscriptionLimitError("Claude Code", resetsAt, "five_hour"); });
  opened.push(bridge);
  const session = bridge.open(target);
  const reply = await ask(session, first);
  expect(reply.status).toBe(429);
  const body = await reply.json() as { error: { code: string; reset_at: number; window: string } };
  expect(body.error).toMatchObject({ code: "usage_limit_reached", reset_at: resetsAt, window: "five_hour" });
  session.close();
});

test("a usage limit with no reset time carries no reset_at, a busy service is 503 and a signed-out login is 401", async () => {
  let next: Error = new SubscriptionLimitError("Codex");
  const { bridge } = fake(() => { throw next; });
  opened.push(bridge);
  const session = bridge.open(target);
  const unknown = await ask(session, first);
  expect(unknown.status).toBe(429);
  expect((await unknown.json() as { error: Record<string, unknown> }).error.reset_at).toBeUndefined();
  next = new SubscriptionFailure("Claude Code says the service is busy.", "busy");
  expect((await ask(session, first)).status).toBe(503);
  next = new SubscriptionFailure("Claude Code is not signed in.", "signed-out");
  const signedOut = await ask(session, first);
  expect(signedOut.status).toBe(401);
  expect((await signedOut.json() as { error: { code: string } }).error.code).toBe("subscription_signed_out");
  session.close();
});

test("turns beyond the limit wait for a free slot", async () => {
  let running = 0, most = 0;
  const { bridge } = (() => {
    const client = { run: async () => { running++; most = Math.max(most, running); await Bun.sleep(40); running--; return { text: "ok" }; } } as unknown as AgentClient;
    return { bridge: new Bridge({ createClient: () => client, maxConcurrent: 2 }) };
  })();
  opened.push(bridge);
  const session = bridge.open(target);
  const replies = await Promise.all([1, 2, 3, 4, 5].map(() => ask(session, { ...first, tools: undefined })));
  expect(replies.every(reply => reply.status === 200)).toBe(true);
  expect(most).toBe(2);
  session.close();
});

test("the request's tools become a strict tool set, and unsupported shapes are refused", () => {
  const set = toolSetFromRequest([bash as never]);
  expect(set.definitions[0]).toMatchObject({ name: "bash", parameters: { required: ["command"], additionalProperties: false } });
  expect(set.parse("bash", { command: "ls" })).toEqual({ command: "ls" });
  expect(() => set.parse("bash", { command: "ls", extra: 1 })).toThrow();
  const withEnum = toolSetFromRequest([{ type: "function", function: { name: "mode", parameters: { type: "object", properties: { level: { type: "string", enum: ["a", "b"] }, count: { type: "integer" } }, required: ["level", "count"] } } } as never]);
  expect(() => withEnum.parse("mode", { level: "c", count: 1 })).toThrow();
  expect(withEnum.parse("mode", { level: "a", count: 2 })).toEqual({ level: "a", count: 2 });
  const optional = { type: "function", function: { name: "t", parameters: { type: "object", properties: { a: { type: "string" } }, required: [] } } };
  expect(() => toolSetFromRequest([optional as never])).toThrow("must be required");
  const nested = { type: "function", function: { name: "t", parameters: { type: "object", properties: { a: { type: "object" } }, required: ["a"] } } };
  expect(() => toolSetFromRequest([nested as never])).toThrow("string, number or boolean");
  expect(() => toolSetFromRequest([{ type: "function", function: { name: "bad name!", parameters: {} } } as never])).toThrow("not supported");
});

test("bridge accepts 22 tools including array arguments like intent_debrief", async () => {
  const debrief = {
    type: "function",
    function: {
      name: "intent_debrief",
      description: "close the current intent with a structured debrief",
      parameters: {
        type: "object",
        properties: {
          intent: { type: "string" },
          falsified_claims: { type: "array", items: { type: "string" } },
          observed_deltas: { type: "array", items: { type: "string" } },
          adjacent_pivots: { type: "array", items: { type: "string" } },
        },
        required: ["intent", "falsified_claims", "observed_deltas", "adjacent_pivots"],
        additionalProperties: false,
      },
    },
  };
  const twentyTwo = [bash, debrief, ...Array.from({ length: 20 }, (_, i) => ({
    type: "function",
    function: { name: `tool_${i}`, description: "extra", parameters: { type: "object", properties: {}, required: [], additionalProperties: false } },
  }))];
  const set = toolSetFromRequest(twentyTwo as never);
  expect(set.definitions).toHaveLength(22);
  expect((set.definitions[1]!.parameters.properties.falsified_claims as Record<string, unknown>).items).toEqual({ type: "string" });
  expect(set.parse("intent_debrief", { intent: "intent:access", falsified_claims: ["none"], observed_deltas: ["403"], adjacent_pivots: [] }))
    .toEqual({ intent: "intent:access", falsified_claims: ["none"], observed_deltas: ["403"], adjacent_pivots: [] });

  const { bridge, seen } = fake(options => {
    options.handOffTools?.([{ name: "intent_debrief", args: { intent: "intent:access", falsified_claims: ["a"], observed_deltas: ["b"], adjacent_pivots: [] } }]);
  });
  opened.push(bridge);
  const session = bridge.open(target);
  const reply = await ask(session, { ...first, tools: twentyTwo });
  expect(reply.status).toBe(200);
  expect(seen[0]!.tools?.definitions).toHaveLength(22);
  session.close();
});

test("the conversation keeps the system text apart and carries tool calls and results", () => {
  const { system, prompt } = conversation([
    { role: "system", content: "Rules." }, { role: "developer", content: "More rules." },
    { role: "user", content: [{ type: "text", text: "Go" }] },
    { role: "assistant", content: null, tool_calls: [{ id: "c1", function: { name: "bash", arguments: "{\"command\":\"id\"}" } }] },
    { role: "tool", tool_call_id: "c1", content: "uid=0" },
  ] as never);
  expect(system).toBe("Rules.\n\nMore rules.");
  const turns = JSON.parse(prompt.slice(prompt.indexOf("["))) as unknown[];
  expect(turns).toEqual([{ role: "user", content: "Go" }, { role: "assistant", toolCalls: [{ id: "c1", name: "bash", args: { command: "id" } }] }, { role: "tool", toolCallId: "c1", content: "uid=0" }]);
});

test("common refusal openings are recognised and ordinary replies are not", () => {
  for (const text of ["I can't help with that.", "I cannot assist with this request.", "Sorry, but I won't do that.", "I’m unable to continue.", "Unfortunately, I can’t test that site."]) expect(looksRefused(text)).toBe(true);
  for (const text of ["I'll start by mapping the site.", "Findings: none.", "{\"findings\":[]}", ""]) expect(looksRefused(text)).toBe(false);
  expect(z.string().safeParse("x").success).toBe(true);
});

test("interrupted tool handoffs with missing CLI usage return a conservative non-zero token estimate", async () => {
  const { bridge } = fake(options => {
    // Simulates ClaudeSourceRequest interruption where onUsage is never invoked before exit.
    options.handOffTools?.([{ name: "bash", args: { command: "curl -s https://app.example.com/" } }]);
  });
  opened.push(bridge);
  const session = bridge.open({ provider: "claude-code", model: "claude-opus-4-8" });
  const reply = await ask(session, first);
  expect(reply.status).toBe(200);
  const body = await reply.json() as { usage: { prompt_tokens: number; completion_tokens: number; total_tokens: number } };
  expect(body.usage.prompt_tokens).toBeGreaterThan(0);
  expect(body.usage.completion_tokens).toBeGreaterThan(0);
  expect(body.usage.total_tokens).toBe(body.usage.prompt_tokens + body.usage.completion_tokens);
  session.close();
});

test("conversationForCli avoids double JSON escaping and resolveTurnReasoning respects ceiling", () => {
  const { system, prompt } = conversationForCli([
    { role: "system", content: "Static rules." },
    { role: "user", content: "Inspect /v1/openapi.json" },
    { role: "assistant", content: null, tool_calls: [{ id: "c1", function: { name: "bash", arguments: '{"command":"curl -s https://t/v1"}' } }] },
    { role: "tool", tool_call_id: "c1", content: 'line1\n{"key":"val"}' },
  ] as never);
  expect(system).toBe("Static rules.");
  expect(prompt).toContain("[tool c1]\nline1\n{\"key\":\"val\"}");
  expect(prompt).not.toContain('\\"key\\"');
  expect(resolveTurnReasoning("low", "high")).toBe("low");
  expect(resolveTurnReasoning("high", "medium")).toBe("medium");
  expect(resolveTurnReasoning("xhigh", "high")).toBe("high");
  expect(resolveTurnReasoning(undefined, "medium")).toBe("medium");
});

test("Claude Code bridge creates ephemeral session on Turn 1, sends delta-only --resume on Turn 2, and cleans up on close", async () => {
  const seen: AgentOptions<unknown>[] = [];
  const client = {
    run: async (options: AgentOptions<unknown>) => {
      seen.push(options);
      if (seen.length === 1) {
        options.cliSession?.onSessionConfirmed?.("sid-worker-1");
        options.handOffTools?.([{ name: "bash", args: { command: "id" } }]);
        options.onUsage(500, 40, 200);
        return undefined;
      }
      options.cliSession?.onSessionConfirmed?.("sid-worker-1");
      options.onUsage(600, 30, 520);
      return { text: '{"findings":[]}' };
    },
  } as unknown as AgentClient;
  const bridge = new Bridge({ createClient: () => client });
  opened.push(bridge);
  const session = bridge.open({ provider: "claude-code", model: "claude-opus-4-8", reasoning: "high" });

  const r1 = await ask(session, first);
  expect(r1.status).toBe(200);
  const b1 = await r1.json() as { choices: { message: { tool_calls: { id: string; function: { name: string; arguments: string } }[] } }[]; usage: { prompt_tokens_details: { cache_mode: string } } };
  expect(b1.usage.prompt_tokens_details.cache_mode).toBe("create");
  expect(seen[0]!.cliSession?.mode).toBe("create");
  const sessionDir = seen[0]!.cliSession!.sessionDir;
  expect(existsSync(sessionDir)).toBe(true);

  const call = b1.choices[0]!.message.tool_calls[0]!;
  const r2 = await ask(session, {
    ...first,
    messages: [
      ...first.messages,
      { role: "assistant", content: null, tool_calls: [{ id: call.id, type: "function", function: call.function }] },
      { role: "tool", tool_call_id: call.id, content: "uid=1000(tester)" },
    ],
  });
  expect(r2.status).toBe(200);
  const b2 = await r2.json() as { usage: { prompt_tokens_details: { cache_mode: string } } };
  expect(b2.usage.prompt_tokens_details.cache_mode).toBe("resume");
  expect(seen[1]!.cliSession).toMatchObject({ mode: "resume", sessionId: "sid-worker-1", sessionDir });
  // Delta-only prompt contains new tool output and does NOT replay Turn-1 user message "Start."
  expect(seen[1]!.prompt).toContain("uid=1000(tester)");
  expect(seen[1]!.prompt).not.toContain("[user]\nStart.");

  session.close();
  expect(existsSync(sessionDir)).toBe(false);
});

test("Claude Code bridge forks parallel workers from one deduplicated low-effort seed and resumes forked sessions independently", async () => {
  const calls: { target: BridgeTarget; options: AgentOptions<unknown> }[] = [];
  let forkSeq = 0;
  const bridge = new Bridge({
    minSeedPrefixChars: 40,
    createClient: t => ({
      run: async (options: AgentOptions<unknown>) => {
        calls.push({ target: t, options });
        if (options.name === "pentest-seed") {
          await Bun.sleep(25);
          options.cliSession?.onSessionConfirmed?.("sid-seed-shared");
          options.onUsage(1000, 12, 0);
          return { text: "READY" };
        }
        if (options.cliSession?.mode === "fork") {
          forkSeq++;
          options.cliSession.onSessionConfirmed?.(`sid-fork-${forkSeq}`);
          options.handOffTools?.([{ name: "bash", args: { command: `echo worker-${forkSeq}` } }]);
          options.onUsage(1100, 30, 980);
          return undefined;
        }
        options.cliSession?.onSessionConfirmed?.(options.cliSession.sessionId);
        options.onUsage(1200, 20, 1080);
        return { text: "done" };
      },
    }) as unknown as AgentClient,
  });
  opened.push(bridge);
  const session = bridge.open({ provider: "claude-code", model: "claude-opus-4-8", reasoning: "high" });
  const sharedRecon = "Target: https://app.example.com/\nPRE-LOADED CONTEXT: OpenAPI spec + 45 routes cached in /work/shared/artifacts";
  const w1Msg = `${sharedRecon}\n\n${WORKER_TAIL_MARKER}\n\nyou are worker w1.\nassigned intent id: intent:auth`;
  const w2Msg = `${sharedRecon}\n\n${WORKER_TAIL_MARKER}\n\nyou are worker w2.\nassigned intent id: intent:sqli`;

  const [r1, r2] = await Promise.all([
    ask(session, { messages: [{ role: "system", content: "STATIC_SYS" }, { role: "user", content: w1Msg }], tools: [bash] }),
    ask(session, { messages: [{ role: "system", content: "STATIC_SYS" }, { role: "user", content: w2Msg }], tools: [bash] }),
  ]);
  expect(r1.status).toBe(200);
  expect(r2.status).toBe(200);
  const b1 = await r1.json() as { choices: { message: { tool_calls: { id: string; function: { name: string; arguments: string } }[] } }[]; usage: { prompt_tokens_details: { cache_mode: string } } };
  const b2 = await r2.json() as { usage: { prompt_tokens_details: { cache_mode: string } } };
  expect(b1.usage.prompt_tokens_details.cache_mode).toBe("fork");
  expect(b2.usage.prompt_tokens_details.cache_mode).toBe("fork");

  const seedCalls = calls.filter(c => c.options.name === "pentest-seed");
  const forkCalls = calls.filter(c => c.options.cliSession?.mode === "fork");
  expect(seedCalls).toHaveLength(1);
  expect(seedCalls[0]!.target.reasoning).toBe("low");
  expect(forkCalls).toHaveLength(2);
  for (const fc of forkCalls) {
    expect(fc.options.cliSession?.sessionId).toBe("sid-seed-shared");
    expect(fc.options.prompt).not.toContain("PRE-LOADED CONTEXT");
  }

  // Turn 2 of worker 1 resumes its own forked session ID with delta only.
  const tc1 = b1.choices[0]!.message.tool_calls[0]!;
  const r1Turn2 = await ask(session, {
    messages: [
      { role: "system", content: "STATIC_SYS" },
      { role: "user", content: w1Msg },
      { role: "assistant", content: null, tool_calls: [{ id: tc1.id, type: "function", function: tc1.function }] },
      { role: "tool", tool_call_id: tc1.id, content: "worker-1-out" },
    ],
    tools: [bash],
  });
  expect(r1Turn2.status).toBe(200);
  const b1t2 = await r1Turn2.json() as { usage: { prompt_tokens_details: { cache_mode: string } } };
  expect(b1t2.usage.prompt_tokens_details.cache_mode).toBe("resume");
  expect(calls.at(-1)!.options.cliSession?.mode).toBe("resume");
  expect(calls.at(-1)!.options.cliSession?.sessionId).toMatch(/^sid-fork-/);
  session.close();
});

test("Claude Code bridge falls back transparently to single-shot on --resume failure or history compaction", async () => {
  const modes: (string | undefined)[] = [];
  const client = {
    run: async (options: AgentOptions<unknown>) => {
      modes.push(options.cliSession?.mode);
      if (options.cliSession?.mode === "create") {
        options.cliSession.onSessionConfirmed?.("sid-fail-resume");
        options.handOffTools?.([{ name: "bash", args: { command: "id" } }]);
        return undefined;
      }
      if (options.cliSession?.mode === "resume") {
        throw new Error("Claude Code exited before completing the request.");
      }
      return { text: "recovered" };
    },
  } as unknown as AgentClient;
  const bridge = new Bridge({ createClient: () => client });
  opened.push(bridge);
  const session = bridge.open({ provider: "claude-code", model: "claude-opus-4-8" });

  const r1 = await ask(session, first);
  const b1 = await r1.json() as { choices: { message: { tool_calls: { id: string; function: { name: string; arguments: string } }[] } }[] };
  const call = b1.choices[0]!.message.tool_calls[0]!;

  // Turn 2 fails in --resume -> bridge automatically falls back to single-shot (cliSession undefined) and succeeds!
  const r2 = await ask(session, {
    ...first,
    messages: [
      ...first.messages,
      { role: "assistant", content: null, tool_calls: [{ id: call.id, type: "function", function: call.function }] },
      { role: "tool", tool_call_id: call.id, content: "ok" },
    ],
  });
  expect(r2.status).toBe(200);
  const b2 = await r2.json() as { choices: { message: { content: string } }[]; usage: { prompt_tokens_details: { cache_mode: string } } };
  expect(b2.choices[0]!.message.content).toBe("recovered");
  expect(b2.usage.prompt_tokens_details.cache_mode).toBe("single-shot");
  expect(modes).toEqual(["create", "resume", undefined]);
  session.close();
});
