import { expect, test } from "bun:test";
import { SubscriptionFailure, SubscriptionLimitError, classifyCliFailure } from "../../src/providers/cli-failure";

const now = 1_800_000_000;
const line = (event: unknown) => JSON.stringify(event);
const rejected = (resetsAt: number, rateLimitType = "five_hour") => line({ type: "rate_limit_event", rate_limit_info: { status: "rejected", resetsAt, rateLimitType } });
const failedResult = (extra: Record<string, unknown> = {}) => line({ type: "result", subtype: "success", is_error: true, ...extra });

test("a rejected rate-limit event before a failed result is a usage limit with its reset time and window", () => {
  const error = classifyCliFailure("claude", [rejected(now + 7200), failedResult({ api_error_status: 429, result: "limit" })], "", now);
  expect(error).toBeInstanceOf(SubscriptionLimitError);
  expect((error as SubscriptionLimitError).resetsAt).toBe(now + 7200);
  expect((error as SubscriptionLimitError).window).toBe("five_hour");
});

test("an allowed warning is not a failure, and a failed turn with no limit keeps its status code only", () => {
  const warning = line({ type: "rate_limit_event", rate_limit_info: { status: "allowed_warning", resetsAt: now + 100 } });
  expect(classifyCliFailure("claude", [warning], "", now)).toBeUndefined();
  const other = classifyCliFailure("claude", [failedResult({ api_error_status: 500, result: "secret source text" })], "", now);
  expect(other).toBeInstanceOf(SubscriptionFailure);
  expect((other as SubscriptionFailure).kind).toBe("other");
  // The CLI's own text is matched, never repeated.
  expect(other!.message).toBe("Claude Code could not complete this request (HTTP 500).");
});

test("the limit is read from the result text too: the older '|epoch' form, and Codex's 'try again in'", () => {
  const stamp = classifyCliFailure("claude", [failedResult({ result: `Claude AI usage limit reached|${now + 3600}` })], "", now) as SubscriptionLimitError;
  expect(stamp.resetsAt).toBe(now + 3600);
  const codex = classifyCliFailure("codex", [line({ type: "error", message: "You've hit your usage limit. Try again in 2 hours 30 minutes." })], "", now) as SubscriptionLimitError;
  expect(codex).toBeInstanceOf(SubscriptionLimitError);
  expect(codex.resetsAt).toBe(now + 2 * 3600 + 30 * 60);
  const days = classifyCliFailure("codex", [line({ type: "turn.failed", error: { message: "usage limit reached, try again in 3 days 4 hours" } })], "", now) as SubscriptionLimitError;
  expect(days.resetsAt).toBe(now + 3 * 86400 + 4 * 3600);
});

test("a limit with no reset time, a past one, or one absurdly far away has an unknown reset", () => {
  expect((classifyCliFailure("claude", [failedResult({ result: "You've hit your limit" })], "", now) as SubscriptionLimitError).resetsAt).toBeUndefined();
  expect((classifyCliFailure("claude", [rejected(now - 3600), failedResult()], "", now) as SubscriptionLimitError).resetsAt).toBeUndefined();
  expect((classifyCliFailure("claude", [rejected(now + 90 * 86400), failedResult()], "", now) as SubscriptionLimitError).resetsAt).toBeUndefined();
  // An unknown window name is dropped rather than passed along.
  expect((classifyCliFailure("claude", [rejected(now + 60, "made_up"), failedResult()], "", now) as SubscriptionLimitError).window).toBeUndefined();
});

test("a busy service and a signed-out login are told apart", () => {
  const busy = classifyCliFailure("claude", [failedResult({ api_error_status: 529, result: "Overloaded" })], "", now) as SubscriptionFailure;
  expect(busy.kind).toBe("busy");
  const out = classifyCliFailure("claude", [failedResult({ api_error_status: 401, result: "Invalid API key" })], "", now) as SubscriptionFailure;
  expect(out.kind).toBe("signed-out");
  expect(out.message).toContain("claude /login");
  const codex = classifyCliFailure("codex", [], "Not logged in. Run codex login.", now) as SubscriptionFailure;
  expect(codex.kind).toBe("signed-out");
});

test("nothing in the output means nothing is classified", () => {
  expect(classifyCliFailure("claude", [], "", now)).toBeUndefined();
  expect(classifyCliFailure("claude", ["not json", line({ type: "assistant" })], "", now)).toBeUndefined();
});
