import { expect, test } from "bun:test";
import { z } from "zod";
import type { AgentOptions } from "../src/harnesses/code-scanning/openai";
import { ChatCompletionsClient } from "../src/providers/chat-completions";

const valid = JSON.stringify({ answer: "review" });
const reply = (content: string, finish_reason = "stop", tool = false) => Response.json({
  choices: [{ finish_reason, message: { content, ...(tool ? {
    tool_calls: [{ id: "one", function: { name: "read_file", arguments: "{}" } }],
  } : {}) } }],
});

function fixture(...responses: Response[]) {
  const bodies: Record<string, unknown>[] = [];
  const client = new ChatCompletionsClient("unused", "fake", "https://fixture.invalid", "Fixture", async (_, init) => {
    bodies.push(JSON.parse(String(init.body)));
    return responses.shift() ?? new Response(null, { status: 403 });
  });
  let calls = 0;
  const options: AgentOptions<{ answer: string }> = {
    name: "Review", prompt: "Review the counts.", system: "Review summaries.",
    schema: z.object({ answer: z.string() }).strict(), allowTools: false,
    steps: 2, signal: new AbortController().signal, onTool: () => { calls++; },
    onEvent() {}, onUsage() {},
  };
  function check(count: number) {
    expect(calls).toBe(0);
    expect(bodies).toHaveLength(count);
    for (const body of bodies) {
      expect(body).not.toHaveProperty("tools");
      expect(body).not.toHaveProperty("tool_choice");
      expect(body).not.toHaveProperty("parallel_tool_calls");
      expect(JSON.stringify(body.messages)).not.toMatch(/\btools?\b|read_file/i);
    }
  }
  return { client, options, bodies, check };
}

test("no-tools requests omit definitions through format fallback, length retry and answer correction", async () => {
  const { client, options, bodies, check } = fixture(
    new Response(null, { status: 422 }), reply("", "length"), reply("{}"), reply(valid),
  );
  expect(await client.run(options)).toEqual({ answer: "review" });
  expect(bodies[0]?.messages).toContainEqual({ role: "system", content: options.system });
  check(4);
});

test("no-tools requests without a custom system never send the scanner instructions", async () => {
  const { client, options, check } = fixture(reply("review"));
  expect(await client.run({ ...options, system: undefined, steps: 0, textResult: answer => ({ answer }) }))
    .toEqual({ answer: "review" });
  check(1);
});

test("a tool call fails closed before any dispatch or further retry, even on correction", async () => {
  for (const prefix of [[], [reply("{}")], [reply("", "length")]]) {
    const { client, options, check } = fixture(...prefix, reply(valid, "stop", true));
    await expect(client.run(options)).rejects.toThrow("unavailable tool call");
    check(prefix.length + 1);
  }
  const { client, options, check } = fixture(reply("", "length", true));
  await expect(client.run(options)).rejects.toThrow("unavailable tool call");
  check(1);
});

test("a single-use beforeRequest guard prevents every follow-up HTTP request", async () => {
  for (const first of [new Response(null, { status: 400 }), reply("", "length"), reply("{}"), new Response(null, { status: 503 })]) {
    const { client, options, check } = fixture(first, reply(valid));
    let attempts = 0;
    const beforeRequest = async () => {
      if (++attempts > 1) throw new Error("Already attempted");
    };
    await expect(client.run({ ...options, beforeRequest })).rejects.toThrow("Already attempted");
    expect(attempts).toBe(2);
    check(1);
  }
});
