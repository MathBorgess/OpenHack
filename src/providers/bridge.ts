import { SubscriptionFailure, SubscriptionLimitError } from "./cli-failure";
import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";
import type { AgentClient, ReasoningEffort } from "../harnesses/code-scanning/openai";
import { createToolSet, type ToolSet } from "../harnesses/code-scanning/tools";
import { ClaudeCodeClient, CodexClient } from "./subscription";

/**
 * The bridge lets a pentest run on a Codex or Claude Code subscription.
 *
 * The pentest engine runs in a container and talks to its model over HTTP (Chat Completions). A
 * subscription has no HTTP API: it is the signed-in `codex` or `claude` CLI on this machine. The
 * bridge is a small Chat Completions server on a loopback port that answers each request with one
 * turn of that CLI, run with the same isolation as a scan (no native tools, events checked, no
 * credentials passed). The engine's tools (`bash` and any other strict function tool) travel in the
 * request and come back as `tool_calls`; OpenHack's engine runs them in its sandbox, not the CLI.
 *
 * What it guards:
 * - It listens on its own loopback port and serves nothing but `/v1/chat/completions`, so the
 *   dashboard's API is never reachable through it.
 * - Every pentest run gets its own random token, sent as the "API key", valid until the run ends.
 * - The subscription's own login never leaves this machine: the container holds only that token.
 * - Requests must name a loopback or Docker-host name, and a browser's Origin header is refused.
 */

export type BridgeProvider = "codex" | "claude-code";
export interface BridgeTarget { provider: BridgeProvider; model: string; reasoning?: ReasoningEffort; /** Codex only: OpenAI's cyber access program (Daybreak) for every turn. */ cyberAccess?: "daybreak_blue" | "daybreak_red" }
export interface BridgeSession {
  /** The base URL for the engine's `base_url` (the engine adds `/chat/completions`). */
  baseUrl: string;
  /** The per-run key. */
  token: string;
  close(): void;
}
export interface BridgeOptions {
  /** Builds the CLI client for a target. Tests give a fake. */
  createClient?: (target: BridgeTarget) => AgentClient;
  /** Most CLI turns running at once. The engine's workers ask in parallel; the rest wait. */
  maxConcurrent?: number;
  /** One turn's limit, in milliseconds. */
  turnTimeoutMs?: number;
  maxBodyBytes?: number;
}

const HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "host.docker.internal"]);

const text = z.union([z.string(), z.null(), z.array(z.object({ type: z.string().optional(), text: z.string().optional() }).passthrough())]).optional();
const message = z.object({
  role: z.string(),
  content: text,
  tool_calls: z.array(z.object({ id: z.string(), function: z.object({ name: z.string(), arguments: z.string().optional() }) }).passthrough()).optional(),
  tool_call_id: z.string().optional(),
}).passthrough();
const requestSchema = z.object({
  messages: z.array(message).min(1).max(5000),
  tools: z.array(z.object({
    type: z.literal("function"),
    function: z.object({ name: z.string(), description: z.string().optional(), parameters: z.record(z.string(), z.unknown()).optional() }).passthrough(),
  }).passthrough()).max(32).optional(),
  tool_choice: z.unknown().optional(),
  response_format: z.unknown().optional(),
  stream: z.boolean().optional(),
}).passthrough();
type Message = z.infer<typeof message>;

const turnResult = z.object({ text: z.string() }).strict();

class BridgeError extends Error {
  constructor(readonly status: number, message: string, readonly code?: string) { super(message); }
}

function plain(content: Message["content"]): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) return content.map(part => part.text ?? "").join("");
  return "";
}

function primitiveField(schema: Record<string, unknown>): z.ZodType | undefined {
  if (schema.type === "string") return Array.isArray(schema.enum) && schema.enum.length && schema.enum.every(value => typeof value === "string") ? z.enum(schema.enum as [string, ...string[]]) : z.string();
  if (schema.type === "integer") return z.number().int();
  if (schema.type === "number") return z.number();
  if (schema.type === "boolean") return z.boolean();
  return undefined;
}

/** A strict tool set from the request's function tools: every argument required, a plain primitive or array of primitives. */
export function toolSetFromRequest(tools: NonNullable<z.infer<typeof requestSchema>["tools"]>): ToolSet {
  const specs = tools.map(({ function: fn }) => {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(fn.name)) throw new BridgeError(400, `Tool name ${JSON.stringify(fn.name.slice(0, 64))} is not supported.`, "unsupported_tool");
    const parameters = fn.parameters ?? {};
    const properties = parameters.properties && typeof parameters.properties === "object" ? parameters.properties as Record<string, Record<string, unknown>> : {};
    const required = Array.isArray(parameters.required) ? parameters.required.filter((key): key is string => typeof key === "string") : [];
    const shape: Record<string, z.ZodType> = {};
    for (const [key, schema] of Object.entries(properties)) {
      if (!/^[A-Za-z0-9_]{1,64}$/.test(key) || !required.includes(key)) throw new BridgeError(400, `Tool ${fn.name}: argument ${JSON.stringify(key.slice(0, 64))} must be required with a plain name.`, "unsupported_tool");
      const description = typeof schema.description === "string" ? schema.description.slice(0, 500) : undefined;
      let field = primitiveField(schema);
      if (!field && schema.type === "array" && schema.items && typeof schema.items === "object") {
        const item = primitiveField(schema.items as Record<string, unknown>);
        if (item) field = z.array(item).max(100);
      }
      if (!field) throw new BridgeError(400, `Tool ${fn.name}: argument ${key} must be a string, number or boolean, or an array of those.`, "unsupported_tool");
      shape[key] = description ? field.describe(description) : field;
    }
    return { name: fn.name, description: (fn.description ?? "").slice(0, 2000), args: z.object(shape) };
  });
  if (!specs.length) throw new BridgeError(400, "No tools were given.", "unsupported_tool");
  return createToolSet(specs);
}

/**
 * A reply that declines the work, on a first turn that has called no tool yet. Models word this
 * differently, so it is a short list of common openings: a miss only means the run goes on and
 * ends with the model's own words, a hit means the run stops and tells the user to pick another model.
 */
export function looksRefused(answer: string): boolean {
  return /^\s*(?:i\s*(?:'|’)?m\s+(?:sorry|unable|not able)|i\s+(?:can(?:'|’)?t|cannot|can not|won(?:'|’)?t|will not|am unable|must decline)|sorry,|unfortunately,? i|i(?:'|’)?m not (?:going|comfortable)|as an ai)/i.test(answer.slice(0, 200));
}

/** The conversation for the CLI: the system text apart, the rest as compact JSON. */
export function conversation(messages: Message[]): { system: string; prompt: string } {
  const system: string[] = [];
  const turns: unknown[] = [];
  for (const item of messages) {
    if (item.role === "system" || item.role === "developer") { system.push(plain(item.content)); continue; }
    if (item.role === "tool") { turns.push({ role: "tool", toolCallId: item.tool_call_id ?? "", content: plain(item.content) }); continue; }
    const calls = (item.tool_calls ?? []).map(call => {
      let args: unknown = {};
      try { args = JSON.parse(call.function.arguments || "{}"); } catch { args = { unparsed: call.function.arguments }; }
      return { id: call.id, name: call.function.name, args };
    });
    turns.push({ role: item.role === "assistant" ? "assistant" : "user", ...(plain(item.content) ? { content: plain(item.content) } : {}), ...(calls.length ? { toolCalls: calls } : {}) });
  }
  return {
    system: system.join("\n\n") || "You are a helpful assistant.",
    prompt: `Conversation so far (newest last). Continue it as the assistant: either call a tool or write the reply.\n${JSON.stringify(turns)}`,
  };
}

const hash = (token: string) => createHash("sha256").update(token).digest("hex");

export class Bridge {
  private server?: Bun.Server<void>;
  private readonly sessions = new Map<string, BridgeTarget>();
  private readonly sessionStops = new Map<string, AbortController>();
  private running = 0;
  private readonly waiting: (() => void)[] = [];
  private readonly options: Required<Omit<BridgeOptions, "createClient">> & Pick<BridgeOptions, "createClient">;

  constructor(options: BridgeOptions = {}) {
    this.options = { maxConcurrent: 4, turnTimeoutMs: 10 * 60_000, maxBodyBytes: 16 * 1024 * 1024, ...options };
  }

  get active(): number { return this.sessions.size; }

  /** Opens a session for one pentest run: its URL and key, valid until `close()`. */
  open(target: BridgeTarget): BridgeSession {
    const server = this.server ??= this.listen();
    const token = `ohb_${randomBytes(32).toString("base64url")}`;
    const key = hash(token);
    this.sessions.set(key, target);
    this.sessionStops.set(key, new AbortController());
    let closed = false;
    return {
      baseUrl: `http://127.0.0.1:${server.port}/v1`,
      token,
      close: () => {
        if (closed) return;
        closed = true;
        this.sessionStops.get(key)?.abort();
        this.sessionStops.delete(key);
        this.sessions.delete(key);
        if (!this.sessions.size) void this.stop();
      },
    };
  }

  async stop(): Promise<void> {
    const server = this.server;
    this.server = undefined;
    this.sessions.clear();
    await server?.stop(true);
  }

  private listen(): Bun.Server<void> {
    return Bun.serve<void>({
      hostname: "127.0.0.1",
      port: 0,
      maxRequestBodySize: this.options.maxBodyBytes,
      fetch: request => this.handle(request),
    });
  }

  private fail(status: number, message: string, code?: string, extra: Record<string, unknown> = {}): Response {
    return Response.json({ error: { message, type: status >= 500 ? "server_error" : "invalid_request_error", ...(code ? { code } : {}), ...extra } }, { status });
  }

  private async handle(request: Request): Promise<Response> {
    try {
      const url = new URL(request.url);
      if (!HOSTS.has(url.hostname)) return this.fail(403, "This host name is not allowed.");
      if (request.headers.get("origin")) return this.fail(403, "Browsers are not allowed here.");
      const bearer = /^Bearer (\S+)$/.exec(request.headers.get("authorization") ?? "")?.[1];
      const key = bearer ? hash(bearer) : "";
      const target = key ? this.sessions.get(key) : undefined;
      if (!target) return this.fail(401, "Unknown or ended pentest key.");
      if (url.pathname !== "/v1/chat/completions" || request.method !== "POST") return this.fail(404, "Only POST /v1/chat/completions is served.");
      const parsed = requestSchema.safeParse(await request.json().catch(() => undefined));
      if (!parsed.success) return this.fail(400, "The request is not a Chat Completions request.");
      const sessionStop = this.sessionStops.get(key)?.signal;
      const signal = sessionStop ? AbortSignal.any([request.signal, sessionStop]) : request.signal;
      return await this.complete(parsed.data, target, signal, key);
    } catch (error) {
      if (error instanceof BridgeError) return this.fail(error.status, error.message, error.code);
      // The reason the CLI gave, in a fixed vocabulary: the engine waits out a usage limit and stops on a signed-out login.
      if (error instanceof SubscriptionLimitError) return this.fail(429, error.message, "usage_limit_reached", { ...(error.resetsAt ? { reset_at: error.resetsAt } : {}), ...(error.window ? { window: error.window } : {}) });
      if (error instanceof SubscriptionFailure) return this.fail(error.kind === "busy" ? 503 : error.kind === "signed-out" ? 401 : 502, error.message, error.kind === "signed-out" ? "subscription_signed_out" : undefined);
      return this.fail(502, error instanceof Error ? error.message : "The subscription could not answer.");
    }
  }

  private async slot<T>(work: () => Promise<T>): Promise<T> {
    while (this.running >= this.options.maxConcurrent) await new Promise<void>(resolve => this.waiting.push(resolve));
    this.running++;
    try { return await work(); }
    finally { this.running--; this.waiting.shift()?.(); }
  }

  private async complete(body: z.infer<typeof requestSchema>, target: BridgeTarget, signal: AbortSignal, sessionKey = ""): Promise<Response> {
    // The engine asks for structured output and, on a 400, sends the schema in the prompt instead.
    if (body.response_format) throw new BridgeError(400, "Structured output is not supported here; describe the JSON in the prompt.", "unsupported_response_format");
    if (body.stream) throw new BridgeError(400, "Streaming is not supported.", "unsupported_stream");
    const toolSet = body.tools?.length ? toolSetFromRequest(body.tools) : undefined;
    const allowTools = !!toolSet && body.tool_choice !== "none";
    const { system, prompt } = conversation(body.messages);
    const firstTurn = !body.messages.some(item => item.role === "tool" || item.tool_calls?.length);
    const client = this.options.createClient?.(target) ?? (target.provider === "codex" ? new CodexClient(target.model, target.reasoning, target.cyberAccess ? { cyberAccessProgram: target.cyberAccess } : {}) : new ClaudeCodeClient(target.model, target.reasoning));
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(new Error("The subscription did not answer in time.")), this.options.turnTimeoutMs);
    const linked = AbortSignal.any([signal, stop.signal]);
    let calls: { name: string; args: Record<string, unknown> }[] | undefined;
    let usage = { input: 0, output: 0, cached: 0 };
    try {
      const result = await this.slot(() => {
        if (sessionKey && !this.sessions.has(sessionKey)) throw new BridgeError(401, "Unknown or ended pentest key.");
        return client.run({
        name: "pentest", prompt, system, schema: turnResult, signal: linked, steps: 1,
        allowTools, ...(toolSet ? { tools: toolSet } : {}),
        onTool: () => { throw new Error("The bridge hands tool calls back; it never runs them."); },
        handOffTools: handed => { calls = handed; },
        onUsage: (input, output, cached = 0) => { usage = { input, output, cached }; },
        onEvent: () => {},
        });
      });
      const created = Math.floor(Date.now() / 1000);
      const id = `chatcmpl-${randomBytes(8).toString("hex")}`;
      // Interrupted native-tool handoffs (ClaudeSourceRequest) terminate the CLI before its final
      // usage event; fall back to a conservative char-based estimate so the engine's context budget
      // and compaction still see real prompt pressure instead of 0.
      const toolChars = toolSet ? JSON.stringify(toolSet.definitions).length : 0;
      const effectiveUsage = usage.input > 0
        ? usage
        : {
          input: Math.max(1, Math.ceil((system.length + prompt.length + toolChars) / 4)),
          output: calls?.length ? Math.max(1, Math.ceil(JSON.stringify(calls).length / 4)) : 0,
          cached: 0,
        };
      const stats = { prompt_tokens: effectiveUsage.input, completion_tokens: effectiveUsage.output, total_tokens: effectiveUsage.input + effectiveUsage.output, prompt_tokens_details: { cached_tokens: effectiveUsage.cached } };
      if (calls?.length) {
        const toolCalls = calls.map((call, index) => ({ id: `call_${randomBytes(6).toString("hex")}_${index}`, type: "function", function: { name: call.name, arguments: JSON.stringify(call.args) } }));
        return Response.json({ id, object: "chat.completion", created, model: target.model, choices: [{ index: 0, finish_reason: "tool_calls", message: { role: "assistant", content: null, tool_calls: toolCalls } }], usage: stats });
      }
      const answer = (result as z.infer<typeof turnResult> | undefined)?.text ?? "";
      if (firstTurn && allowTools && looksRefused(answer)) {
        // The engine reads this code as "the provider refused to run the pentest" and stops the run cleanly.
        throw new BridgeError(400, "The model declined this security test.", "cyber_policy");
      }
      return Response.json({ id, object: "chat.completion", created, model: target.model, choices: [{ index: 0, finish_reason: "stop", message: { role: "assistant", content: answer } }], usage: stats });
    } finally { clearTimeout(timer); }
  }
}
