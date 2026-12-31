import { expect, test } from "bun:test";
import { mastReviewLog, type ReviewDraft } from "../web/src/pages/pentests/mast-review-store";

function testStorage() {
  const items = new Map<string, string>();
  return {
    items,
    get length() { return items.size; },
    getItem: (key: string) => items.get(key) ?? null,
    setItem: (key: string, value: string) => { items.set(key, value); },
    key: (i: number) => [...items.keys()][i] ?? null,
  };
}
const engagement = crypto.randomUUID(), run = crypto.randomUUID();
const draft: ReviewDraft = {
  mode: "1.3", episode: "1.3@events.7917", revision: "a".repeat(64),
  verdict: "undetermined", reason: "Compare the prior and current editions.",
};

test("MAST decisions append and survive reload across tabs, episodes and snapshot revisions", () => {
  const storage = testStorage();
  const first = mastReviewLog(storage, engagement, run);
  const second = mastReviewLog(storage, engagement, run);
  const previous = first.append(draft).reviews[0]!;
  const original = storage.items.get(first.prefix + previous.id);
  const changed = second.append({ ...draft, revision: "b".repeat(64), verdict: "confirmed" }).reviews[0]!;
  const separate = first.append({ ...draft, episode: "1.3@trace.8401", verdict: "dismissed" }).reviews[0]!;
  expect(mastReviewLog(storage, engagement, run).read()).toEqual({ reviews: [separate, changed, previous], skipped: 0 });
  expect(storage.items.get(first.prefix + previous.id)).toBe(original);
  expect(changed.id).not.toBe(previous.id);
  expect(Number.isFinite(Date.parse(new Date(changed.at).toISOString()))).toBe(true);
});

test("MAST accepts all fourteen modes and validates source, revision, decision and nonblank reason", () => {
  const storage = testStorage();
  const log = mastReviewLog(storage, engagement, run);
  for (const bad of [
    { episode: "1.4@events.1" }, { episode: "1.3@trace.0" }, { mode: "1.6", episode: "1.6@coverage" },
    { revision: "enough?" }, { reason: "  \n" }, { reason: "\0" }, { verdict: "constructor" }, { verdict: "reopen" },
  ]) expect(() => log.append({ ...draft, ...bad } as ReviewDraft)).toThrow();
  expect(storage.length).toBe(0);
  for (const [i, max] of [5, 6, 3].entries()) {
    for (let j = 1; j <= max; j++) {
      const mode = (i + 1) + "." + j;
      const source = ["coverage", "events.2", "trace.3", "planner.4", "report.5"][j % 5]!;
      log.append({ ...draft, mode, episode: mode + "@" + source });
    }
  }
  expect(log.read().reviews).toHaveLength(14);
});

test("MAST strips unexpected fields, masks recognized secrets at rest, on reload and during export", () => {
  const storage = testStorage();
  const log = mastReviewLog(storage, engagement, run);
  const data = { ...draft, reason: "Evidence\napi_key=hidden1\nAuthorization: Bearer hidden2", raw: "hidden3" };
  const { reviews } = log.append(data);
  const key = log.prefix + reviews[0]!.id;
  expect(storage.getItem(key)).not.toContain("hidden");
  expect(log.read().reviews).toEqual(reviews);
  storage.setItem(key, JSON.stringify({ ...JSON.parse(storage.getItem(key)!), reason: "password=hidden4", raw: "hidden5" }));
  expect(log.read().reviews[0]?.reason).toBe("password=[redacted]");
  expect(log.exportJSON()).not.toContain("hidden");
});

test("MAST isolates runs and engagements, including foreign or malformed records copied into local storage", () => {
  const storage = testStorage();
  const log = mastReviewLog(storage, engagement, run);
  const other = mastReviewLog(storage, engagement, crypto.randomUUID());
  const foreign = mastReviewLog(storage, crypto.randomUUID(), run);
  const saved = other.append({ ...draft, reason: "Unrelated note" }).reviews[0]!;
  foreign.append({ ...draft, reason: "Unrelated engagement" });
  expect(log.read()).toEqual({ reviews: [], skipped: 0 });
  storage.setItem(log.prefix + saved.id, storage.getItem(other.prefix + saved.id)!);
  storage.setItem(log.prefix + "bad", "{");
  const id = crypto.randomUUID();
  storage.setItem(log.prefix + id, JSON.stringify({ ...saved, id, engagementId: engagement, runId: run, at: -1 }));
  log.append(draft);
  const result = JSON.parse(log.exportJSON());
  expect(result.skipped).toBe(3);
  expect(result.reviews).toHaveLength(1);
  expect(result.reviews[0].reason).toBe(draft.reason);
  expect(log.exportJSON()).not.toContain("Unrelated");
});

test("MAST write failures never return a successful decision", () => {
  const storage = testStorage();
  const log = mastReviewLog(storage, engagement, run);
  log.append(draft);
  storage.setItem = () => { throw new Error("Quota exceeded"); };
  expect(() => log.append(draft)).toThrow("Quota exceeded");
  expect(log.read().reviews).toHaveLength(1);
});

test("the latest verdict survives a clock adjustment and deletion of an older record", () => {
  const storage = testStorage();
  const log = mastReviewLog(storage, engagement, run);
  const entry = log.append(draft).reviews[0]!;
  const key = log.prefix + entry.id;
  const raw = JSON.parse(storage.items.get(key)!);
  storage.items.set(key, JSON.stringify({ ...raw, at: Date.now() + 3600000, order: 9 }));
  const latest = log.append({ ...draft, verdict: "confirmed" }).reviews[0]!;
  expect(latest.order).toBe(10);
  expect(log.read().reviews[0]).toEqual(latest);
  expect(JSON.parse(log.exportJSON()).reviews[0].id).toBe(latest.id);
});
