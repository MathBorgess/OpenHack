import { expect, test } from "bun:test";
import { ModelRouter, type RouterSlot } from "../src/providers/model-router";
import { assistModelMap, modelMapSummary, roleForRequest, usesModelMap } from "../src/shared/model-map";
import { engagementInputSchema } from "../src/shared/pentest";

test("model map schema keeps old engagements valid and accepts a permission profile", () => {
  const base = {
    name: "Staging",
    targetUrl: "https://staging.example.com",
    authorization: { authorizedBy: "Jordan Lee", confirmed: true as const },
  };
  expect(engagementInputSchema.parse(base).modelMap).toBeUndefined();
  const mapped = engagementInputSchema.parse({
    ...base,
    modelMap: { profile: "permission", fallback: { provider: "notholy", name: "notholy-vector" } },
    budget: { minutes: 120, usd: 200, usdByProvider: { openai: 40, notholy: 20 } },
  });
  expect(mapped.modelMap?.fallback?.name).toBe("notholy-vector");
  expect(mapped.budget.usdByProvider?.openai).toBe(40);
  expect(usesModelMap(mapped.modelMap, mapped.budget.usdByProvider)).toBe(true);
  expect(usesModelMap(undefined)).toBe(false);
  expect(roleForRequest("worker", "exploit")).toBe("exploit");
  const assisted = assistModelMap("balanced", { provider: "codex", name: "gpt-6.3-astra" }, [
    { ref: "codex", name: "gpt-6.3-astra" },
    { ref: "notholy", name: "notholy-vector" },
  ]);
  expect(assisted?.roles?.recon).toEqual({ provider: "notholy", name: "notholy-vector" });
  expect(assisted?.roles?.exploit).toEqual({ provider: "notholy", name: "notholy-vector" });
  expect(assisted?.roles?.planner).toEqual({ provider: "codex", name: "gpt-6.3-astra" });
  expect(modelMapSummary({ profile: "permission", fallback: { provider: "notholy", name: "notholy-vector" } }, { provider: "codex", name: "gpt-6.3-astra" }))
    .toContain("notholy-vector");
});

test("the router passes the run audit setting only to the local bridge session", async () => {
  const sessions: (boolean | undefined)[] = [], bodies: unknown[] = [];
  const router = new ModelRouter({
    bridge: { open(_target, audit) {
      sessions.push(audit);
      return { baseUrl: "http://127.0.0.1:1/v1", token: "fixture", close() {} };
    } },
    fetch: (async (_url: RequestInfo | URL, init?: RequestInit) => {
      bodies.push(JSON.parse(String(init?.body)));
      return Response.json({ choices: [{ message: { role: "assistant", content: "ok" } }] });
    }) as unknown as typeof fetch,
  });
  const pick = { provider: "codex", name: "fake" };
  const slots: RouterSlot[] = [{ pick, label: "Local", api: "chat_completions", key: "", bridge: { provider: "codex", model: pick.name } }];
  for (const audit of [false, true]) {
    const session = router.open({ defaultPick: pick, roles: {}, usd: 1, audit }, slots);
    try {
      const response = await fetch(`${session.baseUrl}/chat/completions`, {
        method: "POST", headers: { authorization: `Bearer ${session.token}`, "content-type": "application/json" },
        body: JSON.stringify({ messages: [{ role: "user", content: "test" }] }),
      });
      expect(response.ok).toBe(true);
    } finally {
      session.close();
      await router.stop();
    }
  }
  expect(sessions).toEqual([false, true]);
  expect(bodies[0]).toEqual({ messages: [{ role: "user", content: "test" }], model: "fake" });
  expect(bodies[1]).toEqual(bodies[0]);
});

test("the router falls back only the refused role and records spend by provider", async () => {
  const calls: { model: string; role?: string }[] = [];
  const fakeFetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as { model: string };
    calls.push({ model: body.model });
    if (body.model === "strict" && calls.filter(call => call.model === "strict").length === 1) {
      return Response.json({ error: { message: "declined", code: "cyber_policy" } }, { status: 400 });
    }
    return Response.json({
      id: "chatcmpl-1",
      choices: [{ message: { role: "assistant", content: "ok" } }],
      usage: { prompt_tokens: 1000, completion_tokens: 100 },
    });
  }) as unknown as typeof fetch;
  const router = new ModelRouter({ fetch: fakeFetch });
  const slots: RouterSlot[] = [
    { pick: { provider: "openai", name: "strict" }, label: "OpenAI", api: "chat_completions", baseUrl: "https://api.openai.com/v1", key: "k", prices: { input: 1, cachedInput: 0.1, output: 2 } },
    { pick: { provider: "notholy", name: "fallback" }, label: "NotHoly", api: "chat_completions", baseUrl: "https://notholy.example/v1", key: "k", prices: { input: 1, cachedInput: 0.1, output: 2 } },
  ];
  const session = router.open({
    defaultPick: { provider: "openai", name: "strict" },
    roles: { exploit: { provider: "openai", name: "strict" }, recon: { provider: "openai", name: "strict" } },
    fallback: { provider: "notholy", name: "fallback" },
    usd: 200,
    usdByProvider: { openai: 50, notholy: 50 },
  }, slots);
  try {
    const refused = await fetch(`${session.baseUrl}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${session.token}` },
      body: JSON.stringify({ messages: [{ role: "user", content: "test" }], openhack_role: "worker", openhack_specialist: "exploit", openhack_intent: "intent:xss" }),
    });
    expect(refused.ok).toBe(true);
    const recon = await fetch(`${session.baseUrl}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${session.token}` },
      body: JSON.stringify({ messages: [{ role: "user", content: "map" }], openhack_specialist: "recon" }),
    });
    expect(recon.ok).toBe(true);
    expect(calls.map(call => call.model)).toEqual(["strict", "fallback", "strict"]);
    expect(session.ledger().fallbacks).toEqual([{ role: "exploit", from: "openai/strict", to: "notholy/fallback", reason: "cyber_policy" }]);
    expect(session.ledger().spendByProvider.notholy).toBeGreaterThan(0);
    expect(session.revertRole("exploit")).toBe(true);
  } finally {
    session.close();
    await router.stop();
  }
});

test("quota on one provider does not look like a cyber_policy fallback", async () => {
  let hits = 0;
  const fakeFetch = (async () => {
    hits += 1;
    if (hits === 1) return Response.json({ error: { message: "limit", code: "usage_limit_reached", reset_at: Math.floor(Date.now() / 1000) - 40 } }, { status: 429 });
    return Response.json({ id: "chatcmpl-2", choices: [{ message: { role: "assistant", content: "ok" } }], usage: { prompt_tokens: 10, completion_tokens: 2 } });
  }) as unknown as typeof fetch;
  const router = new ModelRouter({ fetch: fakeFetch });
  const session = router.open({
    defaultPick: { provider: "openai", name: "strict" },
    roles: {},
    fallback: { provider: "notholy", name: "fallback" },
    usd: 200,
  }, [
    { pick: { provider: "openai", name: "strict" }, label: "OpenAI", api: "chat_completions", baseUrl: "https://api.openai.com/v1", key: "k", prices: { input: 1, cachedInput: 0.1, output: 2 } },
    { pick: { provider: "notholy", name: "fallback" }, label: "NotHoly", api: "chat_completions", baseUrl: "https://notholy.example/v1", key: "k" },
  ]);
  try {
    const response = await fetch(`${session.baseUrl}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${session.token}` },
      body: JSON.stringify({ messages: [{ role: "user", content: "test" }], openhack_specialist: "exploit" }),
    });
    expect(response.ok).toBe(true);
    expect(session.ledger().fallbacks).toEqual([]);
    expect(hits).toBe(2);
  } finally {
    session.close();
    await router.stop();
  }
});

test("an unknown usage-limit reset pauses the run via the engine instead of polling", async () => {
  let hits = 0;
  const fakeFetch = (async () => {
    hits += 1;
    return Response.json({ error: { message: "limit", code: "usage_limit_reached" } }, { status: 429 });
  }) as unknown as typeof fetch;
  const router = new ModelRouter({ fetch: fakeFetch });
  const session = router.open({
    defaultPick: { provider: "openai", name: "strict" },
    roles: {},
    usd: 200,
  }, [
    { pick: { provider: "openai", name: "strict" }, label: "OpenAI", api: "chat_completions", baseUrl: "https://api.openai.com/v1", key: "k", prices: { input: 1, cachedInput: 0.1, output: 2 } },
  ]);
  try {
    const response = await fetch(`${session.baseUrl}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${session.token}` },
      body: JSON.stringify({ messages: [{ role: "user", content: "test" }], openhack_specialist: "exploit" }),
    });
    // An unknown reset is handed back to the engine's quota gate as a 429, not retried in a loop.
    expect(response.status).toBe(429);
    const body = await response.json() as { error?: { code?: string; reset_at?: number } };
    expect(body.error?.code).toBe("usage_limit_reached");
    expect(body.error?.reset_at).toBeUndefined();
    expect(hits).toBe(1);
  } finally {
    session.close();
    await router.stop();
  }
});

test("a billable 200 refusal still records the tokens it consumed", async () => {
  const fakeFetch = (async () => Response.json({
    error: { message: "declined", code: "cyber_policy" },
    usage: { prompt_tokens: 1000, completion_tokens: 100 },
  }, { status: 200 })) as unknown as typeof fetch;
  const router = new ModelRouter({ fetch: fakeFetch });
  const session = router.open({
    defaultPick: { provider: "openai", name: "strict" },
    roles: {},
    usd: 200,
  }, [
    { pick: { provider: "openai", name: "strict" }, label: "OpenAI", api: "chat_completions", baseUrl: "https://api.openai.com/v1", key: "k", prices: { input: 1, cachedInput: 0.1, output: 2 } },
  ]);
  try {
    const response = await fetch(`${session.baseUrl}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${session.token}` },
      body: JSON.stringify({ messages: [{ role: "user", content: "test" }], openhack_specialist: "exploit" }),
    });
    expect(response.status).toBe(400);
    const body = await response.json() as { error?: { code?: string } };
    expect(body.error?.code).toBe("cyber_policy");
    // No fallback is configured, so the refusal is terminal — but the consumed tokens are still billed.
    expect(session.ledger().spendByProvider.openai).toBeGreaterThan(0);
  } finally {
    session.close();
    await router.stop();
  }
});

test("model router accepts >32 tools and nullish optional fields, and reports schema errors distinctly from invalid JSON", async () => {
  let forwarded: Record<string, unknown> | undefined;
  const fakeFetch = (async (_url: string, init?: RequestInit) => {
    forwarded = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    return Response.json({
      choices: [{ message: { role: "assistant", content: "ok" } }],
      usage: { prompt_tokens: 10, completion_tokens: 5 },
    });
  }) as unknown as typeof fetch;
  const router = new ModelRouter({ fetch: fakeFetch });
  const session = router.open({
    defaultPick: { provider: "openai", name: "gpt" },
    roles: {},
    usd: 200,
  }, [
    { pick: { provider: "openai", name: "gpt" }, label: "OpenAI", api: "chat_completions", baseUrl: "https://api.openai.com/v1", key: "k" },
  ]);
  try {
    const tools = Array.from({ length: 42 }, (_, idx) => ({
      type: "function",
      function: { name: `tool_${idx}`, parameters: { type: "object", properties: {} } },
    }));
    const ok = await fetch(`${session.baseUrl}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${session.token}` },
      body: JSON.stringify({
        messages: [{ role: "user", content: "hi" }],
        tools,
        reasoning_effort: null,
        openhack_intent: "x".repeat(260),
      }),
    });
    expect(ok.status).toBe(200);
    expect(Array.isArray(forwarded?.tools)).toBe(true);
    expect((forwarded?.tools as unknown[]).length).toBe(42);
    expect("reasoning_effort" in (forwarded ?? {})).toBe(false);

    // Schema error returns a distinct field diagnostic instead of claiming invalid JSON.
    const badSchema = await fetch(`${session.baseUrl}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${session.token}` },
      body: JSON.stringify({ messages: [] }),
    });
    expect(badSchema.status).toBe(400);
    const body = await badSchema.json() as { error?: { message?: string } };
    expect(body.error?.message).toContain("Invalid model request:");
    expect(body.error?.message).toContain("messages");
  } finally {
    session.close();
    await router.stop();
  }
});
