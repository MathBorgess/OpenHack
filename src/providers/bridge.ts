import { SubscriptionFailure, SubscriptionLimitError } from "./cli-failure";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, join } from "node:path";
import { z } from "zod";
import type { AgentClient, CliSessionControl, ReasoningEffort } from "../harnesses/code-scanning/openai";
import { createToolSet, type ToolSet } from "../harnesses/code-scanning/tools";
import { ClaudeCodeClient, CodexClient } from "./subscription";
import { scrubAuditText } from "../shared/audit-redaction";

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
  /** Live hot-swap to another subscription provider/model for subsequent turns on this same run. */
  updateTarget?(next: BridgeTarget): boolean;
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
  /** Enable ephemeral incremental `--resume` / `--fork-session` for Claude Code CLI runs (default true). */
  enableClaudeSessions?: boolean;
  /** Minimum shared-prefix length before warming a cross-worker fork seed session (default 1000 chars). */
  minSeedPrefixChars?: number;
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
  }).passthrough()).max(128).optional(),
  tool_choice: z.unknown().optional(),
  response_format: z.unknown().optional(),
  stream: z.boolean().optional(),
  reasoning_effort: z.string().optional(),
  reasoning: z.object({ effort: z.string().optional() }).passthrough().optional(),
  prompt_cache_key: z.string().max(256).optional(),
}).passthrough();
type Message = z.infer<typeof message>;

const REASONING_RANK: Record<ReasoningEffort, number> = { none: 0, minimal: 0, low: 1, medium: 2, high: 3, xhigh: 4 };

/** Resolve per-request reasoning effort, never exceeding the user's configured run ceiling. */
export function resolveTurnReasoning(
  requested: string | undefined,
  ceiling: ReasoningEffort | undefined,
): ReasoningEffort | undefined {
  if (!requested) return ceiling;
  const raw = requested.trim().toLowerCase();
  const normalized: ReasoningEffort | undefined =
    raw === "none" || raw === "minimal" || raw === "low" ? "low"
      : raw === "medium" ? "medium"
      : raw === "high" ? "high"
      : raw === "xhigh" || raw === "max" ? "xhigh"
      : undefined;
  if (!normalized) return ceiling;
  if (!ceiling) return normalized;
  return REASONING_RANK[normalized] <= REASONING_RANK[ceiling] ? normalized : ceiling;
}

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
  specs.sort((a, b) => a.name.localeCompare(b.name));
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

export const WORKER_TAIL_MARKER = "<!-- openhack:worker-tail -->";

function formatCliBlocks(messages: Message[]): string[] {
  const blocks: string[] = [];
  for (const item of messages) {
    if (item.role === "system" || item.role === "developer") continue;
    if (item.role === "tool") {
      const id = item.tool_call_id ?? "";
      blocks.push(`[tool ${id}]\n${plain(item.content)}`);
      continue;
    }
    const role = item.role === "assistant" ? "assistant" : "user";
    const parts: string[] = [];
    const text = plain(item.content);
    if (text) parts.push(text);
    const calls = (item.tool_calls ?? []).map(call => {
      let args: unknown = {};
      try { args = JSON.parse(call.function.arguments || "{}"); } catch { args = { unparsed: call.function.arguments }; }
      return { id: call.id, name: call.function.name, args };
    });
    if (calls.length) parts.push(`tool_calls: ${JSON.stringify(calls)}`);
    blocks.push(`[${role}]\n${parts.join("\n")}`);
  }
  return blocks;
}

/**
 * Plain-text delimited conversation format for CLI subscription runs.
 * Avoids double JSON.stringify escaping of bash/HTTP/JSON tool outputs (~2x fewer BPE tokens)
 * while keeping the prefix of earlier turns byte-for-byte identical for prompt caching.
 */
export function conversationForCli(messages: Message[]): { system: string; prompt: string } {
  const system: string[] = [];
  for (const item of messages) {
    if (item.role === "system" || item.role === "developer") {
      const text = plain(item.content);
      if (text) system.push(text);
    }
  }
  const blocks = formatCliBlocks(messages);
  return {
    system: system.join("\n\n") || "You are a helpful assistant.",
    prompt: `Conversation so far (newest last). Continue as the assistant: call a tool or write the reply.\n\n${blocks.join("\n\n---\n\n")}`,
  };
}

/** Format only the newly appended tool/user messages for an incremental `--resume` CLI turn. */
export function conversationDeltaForCli(messages: Message[]): string {
  const blocks = formatCliBlocks(messages);
  return `New turn updates (continue the ongoing session as the assistant: call a tool or write the reply).\n\n${blocks.join("\n\n---\n\n")}`;
}

/** Split a Turn-1 worker message into its shared cross-worker prefix and worker-specific tail for `--fork-session`. */
export function splitSharedWorkerPrompt(
  nonSystem: Message[],
  minPrefixChars = 1000,
): { sharedPrefix: string; workerTail: string } | null {
  if (nonSystem.length !== 1 || nonSystem[0]?.role !== "user") return null;
  const full = plain(nonSystem[0].content);
  const idx = full.indexOf(WORKER_TAIL_MARKER);
  if (idx < 0) return null;
  const sharedPrefix = full.slice(0, idx).trim();
  const workerTail = full.slice(idx + WORKER_TAIL_MARKER.length).trim();
  if (sharedPrefix.length < minPrefixChars || !workerTail) return null;
  return { sharedPrefix, workerTail };
}

function messageFingerprint(item: Message): string {
  return hash(JSON.stringify({
    role: item.role,
    content: plain(item.content),
    tool_call_id: item.tool_call_id ?? "",
    tool_calls: (item.tool_calls ?? []).map(call => ({
      id: call.id,
      name: call.function.name,
      arguments: call.function.arguments ?? "{}",
    })),
  }));
}

function toolSignature(toolSet: ToolSet | undefined, allowTools: boolean): string {
  return hash(JSON.stringify({ allowTools, definitions: toolSet?.definitions ?? [] }));
}

function cleanupClaudeSessionDir(sessionDir: string): void {
  const base = basename(sessionDir);
  try { rmSync(sessionDir, { recursive: true, force: true }); } catch { /* Best-effort ephemeral cleanup. */ }
  // Also prune the ephemeral project folder Claude Code wrote under ~/.claude/projects/
  // strictly scoped to our random `openhack-bridge-*` token so user projects are never touched.
  if (!/^openhack-bridge-[A-Za-z0-9_-]+$/.test(base)) return;
  try {
    const projectsDir = join(process.env.CLAUDE_CONFIG_DIR || join(homedir(), ".claude"), "projects");
    for (const entry of readdirSync(projectsDir)) {
      if (entry.endsWith(base)) {
        rmSync(join(projectsDir, entry), { recursive: true, force: true });
      }
    }
  } catch { /* No persisted session folder to prune. */ }
}

interface TrackedClaudeSession {
  sessionId: string;
  prefixHash: string;
  sentMessageHashes: string[];
  busy: boolean;
  lastUsedAt: number;
}

interface ClaudeSessionPool {
  sessionDir: string;
  tracked: Map<string, TrackedClaudeSession>;
  seeds: Map<string, Promise<string | null>>;
}

const MAX_TRACKED_SESSIONS = 64;
type CacheMode = "resume" | "fork" | "create" | "single-shot";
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
  private readonly sessions = new Map<string, { target: BridgeTarget; audit: boolean }>();
  private readonly sessionStops = new Map<string, AbortController>();
  private readonly claudePools = new Map<string, ClaudeSessionPool>();
  private claudeSessionsSupported = true;
  private running = 0;
  private readonly waiting: (() => void)[] = [];
  private readonly options: Required<Omit<BridgeOptions, "createClient">> & Pick<BridgeOptions, "createClient">;

  constructor(options: BridgeOptions = {}) {
    this.options = {
      maxConcurrent: 4,
      turnTimeoutMs: 10 * 60_000,
      maxBodyBytes: 16 * 1024 * 1024,
      enableClaudeSessions: true,
      minSeedPrefixChars: 1000,
      ...options,
    };
  }

  get active(): number { return this.sessions.size; }

  private ensureClaudePool(sessionKey: string): ClaudeSessionPool {
    let pool = this.claudePools.get(sessionKey);
    if (!pool) {
      pool = {
        sessionDir: mkdtempSync(join(tmpdir(), "openhack-bridge-")),
        tracked: new Map(),
        seeds: new Map(),
      };
      this.claudePools.set(sessionKey, pool);
    }
    return pool;
  }

  private destroyClaudePool(sessionKey: string): void {
    const pool = this.claudePools.get(sessionKey);
    if (!pool) return;
    this.claudePools.delete(sessionKey);
    pool.tracked.clear();
    pool.seeds.clear();
    cleanupClaudeSessionDir(pool.sessionDir);
  }

  private rememberTrackedSession(pool: ClaudeSessionPool, sessionId: string, prefixHash: string, sentMessageHashes: string[]): void {
    pool.tracked.set(sessionId, { sessionId, prefixHash, sentMessageHashes, busy: false, lastUsedAt: Date.now() });
    while (pool.tracked.size > MAX_TRACKED_SESSIONS) {
      let oldestKey: string | undefined;
      let oldestAt = Infinity;
      for (const [key, item] of pool.tracked) {
        if (!item.busy && item.lastUsedAt < oldestAt) {
          oldestAt = item.lastUsedAt;
          oldestKey = key;
        }
      }
      if (!oldestKey) break;
      pool.tracked.delete(oldestKey);
    }
  }

  private findResumeMatch(
    pool: ClaudeSessionPool,
    prefixHash: string,
    nonSystem: Message[],
    fingerprints: string[],
  ): { tracked: TrackedClaudeSession; delta: Message[] } | null {
    let best: { tracked: TrackedClaudeSession; delta: Message[] } | null = null;
    for (const candidate of pool.tracked.values()) {
      if (candidate.busy || candidate.prefixHash !== prefixHash) continue;
      const n = candidate.sentMessageHashes.length;
      if (n === 0 || nonSystem.length <= n + 1) continue;
      if (nonSystem[n]?.role !== "assistant") continue;
      let matches = true;
      for (let i = 0; i < n; i++) {
        if (fingerprints[i] !== candidate.sentMessageHashes[i]) { matches = false; break; }
      }
      if (!matches) continue;
      const delta = nonSystem.slice(n + 1);
      if (!delta.length) continue;
      if (!best || n > best.tracked.sentMessageHashes.length) {
        best = { tracked: candidate, delta };
      }
    }
    return best;
  }

  private isNonFallbackError(error: unknown, signal: AbortSignal): boolean {
    if (signal.aborted) return true;
    if (error instanceof SubscriptionLimitError) return true;
    if (error instanceof SubscriptionFailure && (error.kind === "signed-out" || error.kind === "refusal")) return true;
    if (error instanceof BridgeError) return true;
    return false;
  }

  private makeClient(effectiveTarget: BridgeTarget): AgentClient {
    return this.options.createClient?.(effectiveTarget)
      ?? (effectiveTarget.provider === "codex"
        ? new CodexClient(effectiveTarget.model, effectiveTarget.reasoning, effectiveTarget.cyberAccess ? { cyberAccessProgram: effectiveTarget.cyberAccess } : {})
        : new ClaudeCodeClient(effectiveTarget.model, effectiveTarget.reasoning));
  }

  private async ensureSeedSession(
    pool: ClaudeSessionPool,
    effectiveTarget: BridgeTarget,
    system: string,
    toolSet: ToolSet | undefined,
    allowTools: boolean,
    prefixHash: string,
    sharedPrefix: string,
    signal: AbortSignal,
    sessionKey: string,
  ): Promise<string | null> {
    const seedKey = hash(`${prefixHash}\0${sharedPrefix}`);
    const existing = pool.seeds.get(seedKey);
    if (existing) return existing;
    const promise = (async (): Promise<string | null> => {
      const seedId = randomUUID();
      let confirmedSeedId: string | undefined;
      let handedTools = false;
      // Warm with low effort using the exact same system + tools so Anthropic caches [tools -> system -> sharedPrefix].
      const seedReasoning = resolveTurnReasoning("low", effectiveTarget.reasoning);
      const seedTarget: BridgeTarget = seedReasoning ? { ...effectiveTarget, reasoning: seedReasoning } : effectiveTarget;
      const client = this.makeClient(seedTarget);
      const seedPrompt = `${sharedPrefix}\n\n[coordinator]\nShared engagement context loaded. Acknowledge immediately with StructuredOutput response.kind="result" and {"text":"READY"}. Do not call any tools yet; your worker assignment arrives in the next turn.`;
      try {
        await this.slot(() => {
          if (sessionKey && !this.sessions.has(sessionKey)) throw new BridgeError(401, "Unknown or ended pentest key.");
          return client.run({
            name: "pentest-seed",
            prompt: seedPrompt,
            system,
            schema: turnResult,
            signal,
            steps: 1,
            allowTools,
            ...(toolSet ? { tools: toolSet } : {}),
            cliSession: {
              sessionDir: pool.sessionDir,
              mode: "create",
              sessionId: seedId,
              onSessionConfirmed: id => { confirmedSeedId = id; },
            },
            onTool: () => { throw new Error("The bridge hands tool calls back; it never runs them."); },
            handOffTools: () => { handedTools = true; },
            onUsage: () => {},
            onEvent: () => {},
          });
        });
      } catch (error) {
        if (error instanceof Error && /unsupported|unrecognized option|unknown option/i.test(error.message)) {
          this.claudeSessionsSupported = false;
        }
        pool.seeds.delete(seedKey);
        return null;
      }
      if (handedTools || !confirmedSeedId) {
        pool.seeds.delete(seedKey);
        return null;
      }
      return confirmedSeedId;
    })();
    pool.seeds.set(seedKey, promise);
    return promise;
  }

  /** Opens a session for one pentest run: its URL and key, valid until `close()`. */
  open(target: BridgeTarget, audit = false): BridgeSession {
    const server = this.server ??= this.listen();
    const token = `ohb_${randomBytes(32).toString("base64url")}`;
    const key = hash(token);
    this.sessions.set(key, { target, audit });
    this.sessionStops.set(key, new AbortController());
    let closed = false;
    return {
      baseUrl: `http://127.0.0.1:${server.port}/v1`,
      token,
      updateTarget: (next: BridgeTarget): boolean => {
        if (closed || !this.sessions.has(key)) return false;
        const prev = this.sessions.get(key)?.target;
        this.sessions.set(key, { target: next, audit });
        if (!prev || prev.provider !== next.provider || prev.model !== next.model) {
          this.destroyClaudePool(key);
        }
        return true;
      },
      close: () => {
        if (closed) return;
        closed = true;
        this.sessionStops.get(key)?.abort();
        this.sessionStops.delete(key);
        this.sessions.delete(key);
        this.destroyClaudePool(key);
        if (!this.sessions.size) void this.stop();
      },
    };
  }

  async stop(): Promise<void> {
    const server = this.server;
    this.server = undefined;
    this.sessions.clear();
    for (const key of Array.from(this.claudePools.keys())) {
      this.destroyClaudePool(key);
    }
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
      const session = key ? this.sessions.get(key) : undefined;
      if (!session) return this.fail(401, "Unknown or ended pentest key.");
      if (url.pathname !== "/v1/chat/completions" || request.method !== "POST") return this.fail(404, "Only POST /v1/chat/completions is served.");
      const parsed = requestSchema.safeParse(await request.json().catch(() => undefined));
      if (!parsed.success) return this.fail(400, "The request is not a Chat Completions request.");
      const sessionStop = this.sessionStops.get(key)?.signal;
      const signal = sessionStop ? AbortSignal.any([request.signal, sessionStop]) : request.signal;
      return await this.complete(parsed.data, session.target, signal, key, session.audit);
    } catch (error) {
      if (error instanceof BridgeError) return this.fail(error.status, error.message, error.code);
      // The reason the CLI gave, in a fixed vocabulary: the engine waits out a usage limit and stops on a signed-out login.
      if (error instanceof SubscriptionLimitError) return this.fail(429, error.message, "usage_limit_reached", { ...(error.resetsAt ? { reset_at: error.resetsAt } : {}), ...(error.window ? { window: error.window } : {}) });
      if (error instanceof SubscriptionFailure) {
        const status = error.kind === "busy" ? 503 : error.kind === "signed-out" ? 401 : error.kind === "refusal" ? 400 : 502;
        const code = error.kind === "signed-out" ? "subscription_signed_out" : error.kind === "refusal" ? "turn_refused" : undefined;
        return this.fail(status, error.message, code);
      }
      return this.fail(502, error instanceof Error ? error.message : "The subscription could not answer.");
    }
  }

  private async slot<T>(work: () => Promise<T>): Promise<T> {
    while (this.running >= this.options.maxConcurrent) await new Promise<void>(resolve => this.waiting.push(resolve));
    this.running++;
    try { return await work(); }
    finally { this.running--; this.waiting.shift()?.(); }
  }

  private async complete(body: z.infer<typeof requestSchema>, target: BridgeTarget, signal: AbortSignal, sessionKey: string, audit: boolean): Promise<Response> {
    // The engine asks for structured output and, on a 400, sends the schema in the prompt instead.
    if (body.response_format) throw new BridgeError(400, "Structured output is not supported here; describe the JSON in the prompt.", "unsupported_response_format");
    if (body.stream) throw new BridgeError(400, "Streaming is not supported.", "unsupported_stream");
    const toolSet = body.tools?.length ? toolSetFromRequest(body.tools) : undefined;
    const allowTools = !!toolSet && body.tool_choice !== "none";
    const { system, prompt } = conversationForCli(body.messages);
    const firstTurn = !body.messages.some(item => item.role === "tool" || item.tool_calls?.length);
    const requestedReasoning = body.reasoning_effort ?? body.reasoning?.effort;
    const turnReasoning = resolveTurnReasoning(requestedReasoning, target.reasoning);
    const effectiveTarget: BridgeTarget = turnReasoning ? { ...target, reasoning: turnReasoning } : target;
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(new Error("The subscription did not answer in time.")), this.options.turnTimeoutMs);
    const linked = AbortSignal.any([signal, stop.signal]);
    const useClaudeSessions = effectiveTarget.provider === "claude-code" && this.options.enableClaudeSessions && this.claudeSessionsSupported && !!sessionKey;
    const nonSystem = body.messages.filter(item => item.role !== "system" && item.role !== "developer");
    const fingerprints = useClaudeSessions ? nonSystem.map(messageFingerprint) : [];
    const prefixHash = useClaudeSessions ? hash(`${system}\0${toolSignature(toolSet, allowTools)}`) : "";

    const executeTurn = async (turnPrompt: string, cliSession?: CliSessionControl) => {
      const client = this.makeClient(effectiveTarget);
      let calls: { name: string; args: Record<string, unknown> }[] | undefined;
      let usage = { input: 0, output: 0, cached: 0 };
      // Keep observations scoped to this attempt; discarded CLI attempts must leave no trace here.
      let summary = "", preamble = "";
      const result = await this.slot(() => {
        if (sessionKey && !this.sessions.has(sessionKey)) throw new BridgeError(401, "Unknown or ended pentest key.");
        return client.run({
          name: "pentest", prompt: turnPrompt, system, schema: turnResult, signal: linked, steps: 1,
          allowTools, ...(toolSet ? { tools: toolSet } : {}),
          ...(cliSession ? { cliSession } : {}),
          onTool: () => { throw new Error("The bridge hands tool calls back; it never runs them."); },
          handOffTools: handed => { calls = handed; },
          onUsage: (input, output, cached = 0) => { usage = { input, output, cached }; },
          ...(audit ? {
            onReasoning: (text: string) => { summary = scrubAuditText(text).slice(0, 8000); },
            onAssistantPreamble: (text: string) => { preamble = scrubAuditText(text).slice(0, 16384); },
          } : {}),
          onEvent: () => {},
        });
      });
      // Separate metadata keeps the preamble out of the router's refusal check and subsequent prompts.
      const observations = {
        ...(summary ? { reasoning_content: summary, reasoning_content_type: "summary_text" } : {}),
        ...(calls?.length && preamble ? { openhack_preamble: preamble } : {}),
      };
      return { result, calls, usage, observations };
    };

    let cacheMode: CacheMode = "single-shot";
    try {
      let turnOut: Awaited<ReturnType<typeof executeTurn>> | undefined;
      if (useClaudeSessions) {
        const pool = this.ensureClaudePool(sessionKey);
        const resumeMatch = this.findResumeMatch(pool, prefixHash, nonSystem, fingerprints);
        if (resumeMatch) {
          resumeMatch.tracked.busy = true;
          let confirmedId: string | undefined;
          try {
            turnOut = await executeTurn(conversationDeltaForCli(resumeMatch.delta), {
              sessionDir: pool.sessionDir,
              mode: "resume",
              sessionId: resumeMatch.tracked.sessionId,
              onSessionConfirmed: id => { confirmedId = id; },
            });
            if (confirmedId) {
              if (confirmedId !== resumeMatch.tracked.sessionId) {
                pool.tracked.delete(resumeMatch.tracked.sessionId);
              }
              this.rememberTrackedSession(pool, confirmedId, prefixHash, fingerprints);
              cacheMode = "resume";
            } else {
              // Interrupted turn (e.g., ClaudeSourceRequest) — evict stale session; turn still succeeds.
              pool.tracked.delete(resumeMatch.tracked.sessionId);
              cacheMode = "single-shot";
            }
          } catch (error) {
            pool.tracked.delete(resumeMatch.tracked.sessionId);
            if (this.isNonFallbackError(error, linked)) throw error;
            // Transparent single-shot fallback if `--resume` fails.
            turnOut = undefined;
          }
        } else {
          const split = firstTurn && allowTools ? splitSharedWorkerPrompt(nonSystem, this.options.minSeedPrefixChars) : null;
          let seeded = false;
          if (split) {
            const seedId = await this.ensureSeedSession(
              pool, effectiveTarget, system, toolSet, allowTools, prefixHash, split.sharedPrefix, linked, sessionKey,
            );
            if (seedId) {
              let confirmedForkId: string | undefined;
              const forkPrompt = `Worker assignment for this forked session (continue as the assistant: call a tool or write the reply).\n\n[user]\n${split.workerTail}`;
              try {
                turnOut = await executeTurn(forkPrompt, {
                  sessionDir: pool.sessionDir,
                  mode: "fork",
                  sessionId: seedId,
                  onSessionConfirmed: id => { confirmedForkId = id; },
                });
                seeded = true;
                if (confirmedForkId && confirmedForkId !== seedId) {
                  this.rememberTrackedSession(pool, confirmedForkId, prefixHash, fingerprints);
                  cacheMode = "fork";
                } else {
                  cacheMode = confirmedForkId ? "fork" : "single-shot";
                }
              } catch (error) {
                pool.seeds.delete(hash(`${prefixHash}\0${split.sharedPrefix}`));
                if (this.isNonFallbackError(error, linked)) throw error;
                turnOut = undefined;
              }
            }
          }
          if (!seeded && !turnOut && this.claudeSessionsSupported) {
            const createdId = randomUUID();
            let confirmedCreateId: string | undefined;
            try {
              turnOut = await executeTurn(prompt, {
                sessionDir: pool.sessionDir,
                mode: "create",
                sessionId: createdId,
                onSessionConfirmed: id => { confirmedCreateId = id; },
              });
              if (confirmedCreateId) {
                this.rememberTrackedSession(pool, confirmedCreateId, prefixHash, fingerprints);
                cacheMode = "create";
              }
            } catch (error) {
              if (this.isNonFallbackError(error, linked)) throw error;
              if (error instanceof Error && /unsupported|unrecognized option|unknown option/i.test(error.message)) {
                this.claudeSessionsSupported = false;
              }
              turnOut = undefined;
            }
          }
        }
      }
      if (!turnOut) {
        cacheMode = "single-shot";
        turnOut = await executeTurn(prompt);
      }
      const { result, calls, usage, observations } = turnOut;
      const created = Math.floor(Date.now() / 1000);
      const id = `chatcmpl-${randomBytes(8).toString("hex")}`;
      // Interrupted native-tool handoffs (ClaudeSourceRequest) terminate the CLI before its final
      // usage event; calibrate the fallback estimate conservatively (3.2 chars/token for code/HTTP
      // + CLI schema/framing overhead) so the engine's ContextBudget sees real prompt pressure.
      const toolChars = toolSet ? JSON.stringify(toolSet.definitions).length : 0;
      const cliFramingTokens = effectiveTarget.provider === "claude-code" ? 3500 : 800;
      const effectiveUsage = usage.input > 0
        ? usage
        : {
          input: Math.max(1, cliFramingTokens + Math.ceil((system.length + prompt.length + toolChars) / 3.2)),
          output: calls?.length ? Math.max(1, Math.ceil(JSON.stringify(calls).length / 3.2)) : 0,
          cached: 0,
        };
      const stats = {
        prompt_tokens: effectiveUsage.input,
        completion_tokens: effectiveUsage.output,
        total_tokens: effectiveUsage.input + effectiveUsage.output,
        prompt_tokens_details: { cached_tokens: effectiveUsage.cached, cache_mode: cacheMode },
      };
      if (calls?.length) {
        const toolCalls = calls.map((call, index) => ({ id: `call_${randomBytes(6).toString("hex")}_${index}`, type: "function", function: { name: call.name, arguments: JSON.stringify(call.args) } }));
        return Response.json({ id, object: "chat.completion", created, model: target.model, choices: [{ index: 0, finish_reason: "tool_calls", message: { role: "assistant", content: null, tool_calls: toolCalls, ...observations } }], usage: stats });
      }
      const answer = (result as z.infer<typeof turnResult> | undefined)?.text ?? "";
      if (firstTurn && allowTools && looksRefused(answer)) {
        // The engine reads this code as "the provider refused to run the pentest" and stops the run cleanly.
        throw new BridgeError(400, "The model declined this security test.", "cyber_policy");
      }
      return Response.json({ id, object: "chat.completion", created, model: target.model, choices: [{ index: 0, finish_reason: "stop", message: { role: "assistant", content: answer, ...observations } }], usage: stats });
    } catch (error) {
      if (error instanceof SubscriptionFailure && error.kind === "refusal") {
        throw new BridgeError(400, error.message, firstTurn && allowTools ? "cyber_policy" : "turn_refused");
      }
      throw error;
    } finally { clearTimeout(timer); }
  }
}
