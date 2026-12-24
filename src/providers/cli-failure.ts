/**
 * Why a subscription CLI failed, from what it printed. The CLIs end a failed turn with one generic error
 * whose real cause (a usage limit, a busy service, a signed-out login) is in the events before it. Only
 * a fixed vocabulary and numbers leave this file: the CLI's own text is matched, never kept or repeated,
 * because provider errors can carry source or secrets.
 */

/** The account's usage limit is reached. `resetsAt` is when it clears, in epoch seconds, when the CLI said. */
export class SubscriptionLimitError extends Error {
  constructor(label: string, readonly resetsAt?: number, readonly window?: string) {
    super(`${label} usage limit reached${resetsAt ? `; it resets at ${new Date(resetsAt * 1000).toISOString()}` : ""}.`);
    this.name = "SubscriptionLimitError";
  }
}

export type FailureKind = "busy" | "signed-out" | "refusal" | "other";
export class SubscriptionFailure extends Error {
  constructor(message: string, readonly kind: FailureKind) { super(message); this.name = "SubscriptionFailure"; }
}

const WINDOWS = new Set(["five_hour", "seven_day", "seven_day_opus", "seven_day_sonnet", "overage"]);
const LIMIT = /usage limit|hit your (?:\w+ )?limit|limit reached|out of (?:usage|credits)|quota (?:exceeded|exhausted)|insufficient_quota/i;
const BUSY = /overloaded|service unavailable|temporarily unavailable/i;
const SIGNED_OUT = /not logged in|please run \/login|log ?in again|invalid (?:api )?key|authentication_error|unauthorized/i;
const REFUSAL = /safeguards flagged|safety classifier|model_refusal|content(?: filtering)? policy|usage policy|refused to (?:answer|complete|assist)/i;
/** The longest wait read from a message: a bad or far-off reset is treated as unknown rather than slept on. */
const MAX_RESET_SECONDS = 30 * 24 * 3600;

const record = (value: unknown): Record<string, unknown> | undefined => value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
const number = (value: unknown): number | undefined => typeof value === "number" && Number.isFinite(value) ? value : undefined;

/** "try again in 3 days 4 hours 5 minutes", as Codex words it: seconds from now, or undefined. */
function relativeReset(text: string): number | undefined {
  const match = /(?:try again|resets?)\s+in\s+((?:\d+\s*(?:days?|d|hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)\b[\s,and]*)+)/i.exec(text);
  if (!match) return undefined;
  let seconds = 0;
  for (const part of match[1]!.matchAll(/(\d+)\s*(days?|d|hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)\b/gi)) {
    const unit = part[2]!.toLowerCase()[0]!;
    seconds += Number(part[1]) * ({ d: 86400, h: 3600, m: 60, s: 1 } as Record<string, number>)[unit]!;
  }
  return seconds > 0 ? seconds : undefined;
}

/**
 * Classifies a failed CLI turn from its JSON event lines and stderr; undefined when nothing in them says
 * why, so the caller keeps its own error. `now` is epoch seconds, for relative reset times.
 */
export function classifyCliFailure(provider: "codex" | "claude", lines: readonly string[], stderr = "", now = Math.floor(Date.now() / 1000)): SubscriptionLimitError | SubscriptionFailure | undefined {
  const label = provider === "codex" ? "Codex" : "Claude Code";
  let rejected: { resetsAt?: number; window?: string } | undefined;
  let status: number | undefined;
  const texts: string[] = [stderr];
  let failed = false;
  let refused = false;
  for (const line of lines) {
    let event: Record<string, unknown> | undefined;
    try { event = record(JSON.parse(line)); } catch { continue; }
    if (!event) continue;
    if (event.type === "rate_limit_event") {
      const info = record(event.rate_limit_info);
      if (info?.status === "rejected") {
        const resetsAt = number(info.resetsAt);
        rejected = { ...(resetsAt !== undefined ? { resetsAt } : {}), ...(typeof info.rateLimitType === "string" && WINDOWS.has(info.rateLimitType) ? { window: info.rateLimitType } : {}) };
      }
    } else if (event.type === "system" && typeof event.subtype === "string" && /refusal/i.test(event.subtype)) {
      refused = true;
      failed = true;
    } else if (event.type === "assistant") {
      const message = record(event.message);
      const isApiError = event.isApiErrorMessage === true || event.isApiError === true;
      if (message?.stop_reason === "refusal") {
        refused = true;
        failed = true;
      }
      if (isApiError || message?.stop_reason === "refusal") {
        failed = true;
        if (Array.isArray(message?.content)) {
          for (const part of message.content) {
            const block = record(part);
            if (typeof block?.text === "string") texts.push(block.text);
          }
        }
      }
    } else if (event.type === "result" && (event.is_error === true || event.subtype !== "success")) {
      failed = true;
      status = number(event.api_error_status) ?? status;
      if (typeof event.result === "string") texts.push(event.result);
    } else if (event.type === "error" || event.type === "turn.failed") {
      failed = true;
      const nested = record(event.error);
      for (const value of [event.message, nested?.message]) if (typeof value === "string") texts.push(value);
    }
  }
  const text = texts.join("\n").slice(0, 8000);
  if (!failed && !rejected && !text.trim()) return undefined;
  if (rejected || status === 429 || LIMIT.test(text)) {
    // A reset time: the CLI's own rate-limit event, then the "|<epoch>" older Claude builds append, then Codex's "try again in ...".
    const stamp = /\|(\d{10})\b/.exec(text)?.[1];
    const relative = relativeReset(text);
    let resetsAt = rejected?.resetsAt ?? (stamp ? Number(stamp) : relative !== undefined ? now + relative : undefined);
    if (resetsAt !== undefined && (resetsAt <= now - 60 || resetsAt - now > MAX_RESET_SECONDS)) resetsAt = undefined;
    return new SubscriptionLimitError(label, resetsAt, rejected?.window);
  }
  if (status === 529 || status === 503 || BUSY.test(text)) return new SubscriptionFailure(`${label} says the service is busy${status ? ` (HTTP ${status})` : ""}.`, "busy");
  if (status === 401 || status === 403 || SIGNED_OUT.test(text)) return new SubscriptionFailure(`${label} is not signed in, or its login was rejected. Sign in again with ${provider === "codex" ? "codex login" : "claude /login"}.`, "signed-out");
  if (refused || REFUSAL.test(text)) return new SubscriptionFailure(`${label}'s safety classifier refused this turn.`, "refusal");
  return failed ? new SubscriptionFailure(`${label} could not complete this request${status ? ` (HTTP ${status})` : ""}.`, "other") : undefined;
}
