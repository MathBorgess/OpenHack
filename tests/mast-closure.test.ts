import { expect, test } from "bun:test";
import { closureSignals } from "../src/harnesses/pentest/mast/closure";
import type { Row } from "../src/harnesses/pentest/mast/types";

const row = (event: string, line: number, rest: Record<string, unknown> = {}): Row =>
  ({ event, line, ...rest });
const terminal = (state: string, n = 1) => row("done", n, { state });
const report = (fields: Record<string, unknown>): Row => ({ line: 1, ...fields });
const early = (line: number, turns: unknown, worker = "a") =>
  row("intent_early_stop", line, { turns, max_turns: 10, worker, intent: "task" });
const ended = (line: number, worker = "a") => row("intent_closed", line, { worker, intent: "task" });

test("empty or malformed metadata is not evidence of a successful review", () => {
  expect(closureSignals([], [], undefined)).toEqual([]);
  expect(closureSignals([terminal("unknown")], [ended(3)], report({ verification: [] }))).toEqual([]);
  expect(closureSignals([], [], report({ state: "complete", verification: { status: "complete" } }))).toEqual([]);
});

test("pressure counts preserve file provenance without asserting lost history", () => {
  const result = closureSignals([], [
    row("context_pressure", 4, { ratio: 0.552, text: "sensitive" }),
    row("context_pressure", 8, { window_tokens: 10000, prompt_tokens: 6466 }),
    row("context_pressure", 11, { ratio: Infinity }),
  ], undefined);
  expect(result[0]).toMatchObject({ mode: "1.4", level: "context" });
  expect(result[0]?.detail).toContain("64,66%");
  expect(result[0]?.refs.map(r => r.line)).toEqual([4, 11]);
  expect(JSON.stringify(result)).not.toContain("sensitive");
});

test("early markers are context even above a limit, after cancellation and without a matching close", () => {
  const output = closureSignals([terminal("cancelled"), terminal("complete", 8)], [
    early(1, 4), ended(2), early(3, 10), ended(4, "b"), early(5, 11), early(6, null),
    row("intent_claimed", 7, { worker: "a", intent: "another" }), ended(8),
  ], report({ state: "complete" }));
  expect(output.map(s => [s.mode, s.level])).toEqual([["1.5", "context"], ["3.1", "context"]]);
  expect(output[1]?.detail).toContain("1 abaixo do limite, 1 no limite, 1 acima e 1 sem contadores");
  expect(output[1]?.detail).toContain("somam 1.");
  expect(output[1]?.refs.map(r => r.line)).toEqual([1, 6, 2]);
});

test("a new assignment breaks the previous agent-to-task match", () => {
  const result = closureSignals([], [
    early(1, 5), row("intent_claimed", 2, { worker: "b", intent: "task" }), ended(3),
  ], undefined);
  expect(result[0]?.detail).toContain("somam 0.");
});

test("only a comparable, explicit termination rule yields a signal", () => {
  const termination = { required: true, criterionMet: false, voluntary: true };
  const post = (state: string) => report({ state, termination });
  for (const state of ["failed", "cancelled"]) {
    expect(closureSignals([terminal(state)], [], post(state)).some(s => s.level === "signal")).toBe(false);
    expect(closureSignals([terminal(state)], [], post("complete")).some(s => s.level === "signal")).toBe(false);
  }
  expect(closureSignals([terminal("complete")], [], post("complete"))[0]).toMatchObject({ mode: "3.1", level: "signal" });
  const exceeded = report({ state: "complete", termination: { required: true, criterionMet: true, continuedAfterMet: true } });
  expect(closureSignals([], [], exceeded)[0]).toMatchObject({ mode: "1.5", level: "signal" });
});

test("partial verification describes coverage separately from execution state or agent attribution", () => {
  for (const status of ["partial_verification", "incomplete"]) {
    const result = closureSignals([], [], report({ state: "complete", verification: { status } }));
    expect(result[0]).toMatchObject({ mode: "3.2", level: "signal" });
    expect(result[0]?.refs[0]?.field).toBe("verification.status");
    expect(result.some(s => s.mode === "3.3")).toBe(false);
  }
});

test("incorrect verification requires an independent reference for the same subject, version and conditions", () => {
  const observed = { subjectId: "sensitive", version: "v1", conditionsId: "baseline", verdict: "pass" };
  const source = { ...observed, verdict: "fail", independent: true };
  const compare = (reference: object) => closureSignals([], [], report({ verification: { comparisons: [
    { ...observed, reference },
  ] } }));
  for (const change of [{ independent: false }, { version: "v2" }, { subjectId: "" },
    { conditionsId: "other" }, { verdict: "undecided" }]) {
    expect(compare({ ...source, ...change })).toEqual([]);
  }
  const result = compare(source);
  expect(result[0]).toMatchObject({ mode: "3.3", level: "signal" });
  expect(JSON.stringify(result)).not.toContain("sensitive");
  expect(compare({ ...source, verdict: "pass" })[0]).toMatchObject({ mode: "3.3", level: "clear" });
});
