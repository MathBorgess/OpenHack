import { randomBytes } from "node:crypto";
import { z } from "zod";
import { looksRefused, type BridgeSession, type BridgeTarget } from "./bridge";
import { roleForRequest } from "../shared/model-map";
import type { ModelMapRole, ModelPick } from "../shared/pentest";

/**
 * Host-side model router for a mapped pentest run.
 *
 * The engine talks only to this loopback Chat Completions server, with a per-run key.
 * Provider keys and subscription logins stay on the host. Each request names a role;
 * the router picks that role's model, falls back on the first cyber_policy when a
 * generalist fallback is configured, waits out one provider's usage limit without
 * freezing the others, and keeps a spend ledger per provider.
 */

export interface RouterSlot {
  pick: ModelPick;
  label: string;
  api: "responses" | "chat_completions";
  baseUrl?: string;
  key: string;
  authHeader?: string;
  noAuth?: boolean;
  accessProgram?: string;
  prices?: { input: number; cachedInput: number; output: number };
  bridge?: BridgeTarget;
  subscription?: boolean;
}

export interface RouterMap {
  defaultPick: ModelPick;
  /** Set by the local run only, never forwarded to models. */
  audit?: boolean;
  roles: Partial<Record<ModelMapRole, ModelPick>>;
  fallback?: ModelPick;
  usd: number;
  usdByProvider?: Record<string, number>;
}

export interface RouterEvent {
  event: "model_fallback" | "model_map_applied";
  role?: string;
  intent?: string;
  from?: string;
  to?: string;
  reason?: string;
  text: string;
}

export interface RouterLedger {
  spendByProvider: Record<string, number>;
  fallbacks: { role: string; from: string; to: string; reason: string }[];
  estimatedCostUsd: number;
  costUnknown: boolean;
}

export interface ModelRouterSession {
  baseUrl: string;
  token: string;
  ledger(): RouterLedger;
  revertRole(role: string): boolean;
  close(): void;
}

export interface ModelRouterOptions {
  bridge?: { open(target: BridgeTarget, audit?: boolean): BridgeSession };
  fetch?: typeof fetch;
  onEvent?: (event: RouterEvent) => void;
}

const HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "host.docker.internal"]);
const requestSchema = z.object({
  messages: z.array(z.unknown()).min(1).max(5000),
  tools: z.array(z.unknown()).max(128).nullish(),
  tool_choice: z.unknown().optional(),
  response_format: z.unknown().optional(),
  stream: z.boolean().nullish(),
  reasoning_effort: z.string().nullish(),
  reasoning: z.unknown().optional(),
  prompt_cache_key: z.string().max(256).nullish(),
  openhack_role: z.string().max(120).nullish(),
  openhack_specialist: z.string().max(120).nullish(),
  openhack_intent: z.string().max(500).nullish(),
  model: z.string().nullish(),
}).passthrough();

function slotKey(pick: ModelPick): string {
  return `${pick.provider}\0${pick.name}`;
}

function estimateUsd(usage: { input: number; output: number; cached: number }, prices?: RouterSlot["prices"]): number | undefined {
  if (!prices) return undefined;
  const cached = Math.min(usage.cached, usage.input);
  return ((usage.input - cached) * prices.input + cached * prices.cachedInput + usage.output * prices.output) / 1_000_000;
}

function readUsage(body: unknown): { input: number; output: number; cached: number } {
  const usage = body && typeof body === "object" ? (body as { usage?: Record<string, unknown> }).usage : undefined;
  const input = Number(usage?.prompt_tokens ?? usage?.input_tokens ?? 0) || 0;
  const output = Number(usage?.completion_tokens ?? usage?.output_tokens ?? 0) || 0;
  const details = usage?.prompt_tokens_details as { cached_tokens?: number } | undefined;
  const cached = Number(details?.cached_tokens ?? usage?.cached_tokens ?? 0) || 0;
  return { input, output, cached };
}

function errorCode(body: unknown, status: number): string | undefined {
  if (!body || typeof body !== "object") return status === 429 ? "usage_limit_reached" : undefined;
  const error = (body as { error?: { code?: unknown; type?: unknown } }).error;
  const code = typeof error?.code === "string" ? error.code : typeof error?.type === "string" ? error.type : undefined;
  if (code) return code;
  return status === 429 ? "usage_limit_reached" : undefined;
}

export class ModelRouter {
  private server?: ReturnType<typeof Bun.serve>;
  private readonly sessions = new Map<string, Session>();
  constructor(private readonly options: ModelRouterOptions = {}) {}

  open(map: RouterMap, slots: RouterSlot[], onEvent?: (event: RouterEvent) => void): ModelRouterSession {
    const server = this.server ??= this.listen();
    const token = `ohr_${randomBytes(32).toString("base64url")}`;
    const session = new Session(map, slots, { ...this.options, onEvent: onEvent ?? this.options.onEvent });
    this.sessions.set(token, session);
    let closed = false;
    return {
      baseUrl: `http://127.0.0.1:${server.port}/v1`,
      token,
      ledger: () => session.ledger(),
      revertRole: role => session.revertRole(role),
      close: () => {
        if (closed) return;
        closed = true;
        session.close();
        this.sessions.delete(token);
        if (!this.sessions.size) void this.stop();
      },
    };
  }

  async stop(): Promise<void> {
    const server = this.server;
    this.server = undefined;
    if (server) await server.stop(true);
  }

  private listen() {
    return Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      maxRequestBodySize: 16 * 1024 * 1024,
      idleTimeout: 255,
      fetch: (request) => this.handle(request),
    });
  }

  private async handle(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== "/v1/chat/completions") {
      return Response.json({ error: { message: "Not found." } }, { status: 404 });
    }
    const host = request.headers.get("host")?.split(":")[0] ?? "";
    if (!HOSTS.has(host) || request.headers.get("origin")) {
      return Response.json({ error: { message: "The model router accepts only the local pentest engine." } }, { status: 403 });
    }
    const token = request.headers.get("authorization")?.replace(/^Bearer\s+/i, "") ?? "";
    const session = this.sessions.get(token);
    if (!session) return Response.json({ error: { message: "Unknown or ended pentest key." } }, { status: 401 });
    let rawJson: unknown;
    try { rawJson = await request.json(); }
    catch { return Response.json({ error: { message: "The model request was not valid JSON." } }, { status: 400 }); }
    const parsed = requestSchema.safeParse(rawJson);
    if (!parsed.success) {
      const summary = parsed.error.issues
        .slice(0, 4)
        .map(issue => `${issue.path.join(".") || "body"} (${issue.code})`)
        .join("; ");
      return Response.json({ error: { message: `Invalid model request: ${summary}` } }, { status: 400 });
    }
    const body = parsed.data;
    if (body.stream) return Response.json({ error: { message: "Streaming is not supported." } }, { status: 400 });
    try {
      return await session.complete(body, request.signal);
    } catch (error) {
      const code = error && typeof error === "object" && "code" in error ? String((error as { code?: unknown }).code ?? "") : "";
      const status = error && typeof error === "object" && "status_code" in error ? Number((error as { status_code?: unknown }).status_code) || 400 : 400;
      const reset = error && typeof error === "object" && "reset_at" in error ? (error as { reset_at?: number }).reset_at : undefined;
      return Response.json({
        error: {
          message: error instanceof Error ? error.message : "The model router could not answer.",
          ...(code ? { code } : {}),
          ...(reset !== undefined ? { reset_at: reset } : {}),
        },
      }, { status });
    }
  }
}

class Session {
  private readonly slots = new Map<string, RouterSlot>();
  private readonly bridges = new Map<string, BridgeSession>();
  private readonly pinned = new Map<string, ModelPick>();
  private readonly spend = new Map<string, number>();
  private readonly holds = new Map<string, Promise<void>>();
  private readonly fallbacks: RouterLedger["fallbacks"] = [];
  private costUnknown = false;
  private closed = false;

  constructor(
    private readonly map: RouterMap,
    slots: RouterSlot[],
    private readonly options: ModelRouterOptions,
  ) {
    for (const slot of slots) this.slots.set(slotKey(slot.pick), slot);
    this.options.onEvent?.({
      event: "model_map_applied",
      text: map.fallback
        ? `Model map ready, with fallback ${map.fallback.name}`
        : "Model map ready",
    });
  }

  ledger(): RouterLedger {
    const spendByProvider = Object.fromEntries(this.spend);
    const estimatedCostUsd = [...this.spend.values()].reduce((sum, value) => sum + value, 0);
    return { spendByProvider, fallbacks: [...this.fallbacks], estimatedCostUsd, costUnknown: this.costUnknown };
  }

  revertRole(role: string): boolean {
    return this.pinned.delete(role);
  }

  close(): void {
    this.closed = true;
    for (const bridge of this.bridges.values()) bridge.close();
    this.bridges.clear();
  }

  async complete(body: z.infer<typeof requestSchema>, signal: AbortSignal): Promise<Response> {
    const role = roleForRequest(body.openhack_role ?? undefined, body.openhack_specialist ?? undefined);
    const intent = body.openhack_intent ?? undefined;
    const primary = this.pinned.get(role) ?? this.map.roles[role] ?? this.map.defaultPick;
    try {
      return await this.ask(primary, body, signal, role, intent, false);
    } catch (error) {
      if (!(error instanceof RouterRefusal) || !this.map.fallback || this.pinned.get(role)) throw error;
      const from = `${primary.provider}/${primary.name}`;
      const to = `${this.map.fallback.provider}/${this.map.fallback.name}`;
      this.pinned.set(role, this.map.fallback);
      this.fallbacks.push({ role, from, to, reason: "cyber_policy" });
      this.options.onEvent?.({
        event: "model_fallback",
        role, intent, from, to, reason: "cyber_policy",
        text: `${role} hit a model refusal and switched to the fallback ${this.map.fallback.name}`,
      });
      return await this.ask(this.map.fallback, body, signal, role, intent, true);
    }
  }

  private async ask(pick: ModelPick, body: z.infer<typeof requestSchema>, signal: AbortSignal, role: string, intent: string | undefined, fallbackAttempt: boolean): Promise<Response> {
    const slot = this.slots.get(slotKey(pick));
    if (!slot) return Response.json({ error: { message: `No connected model for ${pick.provider}/${pick.name}.`, code: "model_unavailable" } }, { status: 400 });
    this.assertSpend(slot);
    await this.holds.get(slot.pick.provider);
    const forwarded = this.forwardBody(body, slot);
    const response = slot.bridge ? await this.askBridge(slot, forwarded, signal) : await this.askApi(slot, forwarded, signal);
    const payload = await response.json().catch(() => undefined);
    const code = errorCode(payload, response.status);
    if (code === "usage_limit_reached" || response.status === 429 && code !== "cyber_policy") {
      const reset = Number((payload as { error?: { reset_at?: number } } | undefined)?.error?.reset_at);
      await this.hold(slot.pick.provider, Number.isFinite(reset) ? reset : undefined);
      return this.ask(pick, body, signal, role, intent, fallbackAttempt);
    }
    if (code === "cyber_policy" || code === "turn_refused" || this.looksLikeRefusal(payload)) {
      // A priced API that returns HTTP 200 with a refusal still billed the tokens it consumed:
      // record them before the terminal refusal, so the ledger and the spend caps stay accurate.
      if (response.ok) this.recordSpend(slot, payload);
      if (!fallbackAttempt && this.map.fallback && !this.pinned.has(role)) throw new RouterRefusal();
      return Response.json({ error: { message: "The model declined this security test.", code: "cyber_policy" } }, { status: 400 });
    }
    if (!response.ok) {
      return Response.json(payload ?? { error: { message: "The model provider could not answer." } }, { status: response.status });
    }
    this.recordSpend(slot, payload);
    return Response.json(payload);
  }

  private looksLikeRefusal(payload: unknown): boolean {
    const text = payload && typeof payload === "object"
      ? String(((payload as { choices?: { message?: { content?: unknown } }[] }).choices?.[0]?.message?.content) ?? "")
      : "";
    return !!text && looksRefused(text);
  }

  private forwardBody(body: z.infer<typeof requestSchema>, slot: RouterSlot): Record<string, unknown> {
    const { openhack_role: _role, openhack_specialist: _specialist, openhack_intent: _intent, ...rest } = body;
    const cleaned = Object.fromEntries(Object.entries(rest).filter(([, value]) => value !== null));
    return {
      ...cleaned,
      model: slot.pick.name,
      ...(slot.accessProgram ? { access_programs: { cyber: slot.accessProgram } } : {}),
    };
  }

  private async askBridge(slot: RouterSlot, body: Record<string, unknown>, signal: AbortSignal): Promise<Response> {
    if (!this.options.bridge || !slot.bridge) {
      return Response.json({ error: { message: "The subscription bridge is not available." } }, { status: 503 });
    }
    const key = slotKey(slot.pick);
    let session = this.bridges.get(key);
    if (!session) {
      session = this.options.bridge.open(slot.bridge, this.map.audit);
      this.bridges.set(key, session);
    }
    return (this.options.fetch ?? fetch)(`${session.baseUrl}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${session.token}` },
      body: JSON.stringify(body),
      signal,
    });
  }

  private async askApi(slot: RouterSlot, body: Record<string, unknown>, signal: AbortSignal): Promise<Response> {
    const base = (slot.baseUrl ?? "https://api.openai.com/v1").replace(/\/$/, "");
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (!slot.noAuth) {
      if (slot.authHeader) headers[slot.authHeader] = slot.key;
      else headers.authorization = `Bearer ${slot.key}`;
    }
    return (this.options.fetch ?? fetch)(`${base}/chat/completions`, {
      method: "POST", headers, body: JSON.stringify(body), signal,
    });
  }

  private assertSpend(slot: RouterSlot): void {
    const providerSpend = this.spend.get(slot.pick.provider) ?? 0;
    const total = [...this.spend.values()].reduce((sum, value) => sum + value, 0);
    const cap = this.map.usdByProvider?.[slot.pick.provider];
    if ((cap !== undefined && providerSpend >= cap) || total >= this.map.usd) {
      throw Object.assign(new Error("the spend limit was reached"), { status_code: 400, code: "spend_limit_reached" });
    }
  }

  private recordSpend(slot: RouterSlot, payload: unknown): void {
    if (slot.subscription || !slot.prices) {
      this.costUnknown = true;
      return;
    }
    const usd = estimateUsd(readUsage(payload), slot.prices) ?? 0;
    this.spend.set(slot.pick.provider, (this.spend.get(slot.pick.provider) ?? 0) + usd);
  }

  private async hold(provider: string, resetAt?: number): Promise<void> {
    const existing = this.holds.get(provider);
    if (existing) return existing;
    // An unknown or far-off reset pauses the whole run through the engine's quota gate, as the
    // subscription quota contract requires: the engine holds the run, sends no traffic, and does not
    // spend its clock. We wait here only for a known, soon reset, so other providers keep working.
    if (resetAt === undefined || resetAt * 1000 - Date.now() > 6 * 3600_000) {
      throw Object.assign(new Error("the model's usage limit is reached"),
        { status_code: 429, code: "usage_limit_reached", ...(resetAt !== undefined ? { reset_at: resetAt } : {}) });
    }
    const waitMs = Math.max(0, resetAt * 1000 - Date.now() + 30_000);
    const pending = new Promise<void>(resolve => setTimeout(resolve, waitMs));
    this.holds.set(provider, pending);
    try { await pending; }
    finally { this.holds.delete(provider); }
  }
}

class RouterRefusal extends Error {
  constructor() { super("cyber_policy"); }
}
