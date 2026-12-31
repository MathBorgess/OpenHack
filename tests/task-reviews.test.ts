import { expect, test } from "bun:test";
import type { LiveSnapshot } from "../web/src/pages/pentests/live-records";
import { mergeReviews, reviewLog, reviewReceipts, reviewRecord, type ReviewDraft } from "../web/src/pages/pentests/task-reviews";

function memoryStorage() {
  const values = new Map<string, string>();
  return {
    values, get length() { return values.size; },
    key: (index: number) => [...values.keys()][index] ?? null,
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => { values.set(key, value); },
  };
}

const note: ReviewDraft = {
  taskKey: "task-" + "a".repeat(64), taskTitle: "Intent 1", intent: "Note", scope: "task", text: "Review this later.",
};
const priority: ReviewDraft = { ...note, intent: "Review priority", text: "", after: 10 };

test("each review is saved separately, scoped to both engagement and run, with only scrubbed fields", () => {
  const storage = memoryStorage();
  const a = reviewLog(storage, "a:b", "c");
  const b = reviewLog(storage, "a", "b:c");
  const text = "First\n" + "β".repeat(22000) + "\nLast";
  const draft = {
    ...note, hypothesisId: "hypothesis-" + "7".repeat(64), hypothesisTitle: "Errata · api_key=hiddentitle",
    ignored: "hiddenfield", text: text + "\nAuthorization: Bearer hiddentext",
  };
  const first = a.append(draft).reviews[0]!;
  const original = storage.getItem(storage.key(0)!);
  expect(original).not.toContain("hidden");
  b.append({ ...note, intent: "Hint", scope: "run" });
  a.append({ ...note, intent: "Correction", scope: "agent", agent: "Worker 1" });
  expect(storage.length).toBe(3);
  expect(storage.getItem(storage.key(0)!)).toBe(original);
  expect(reviewLog(storage, "a:b", "d").read().reviews).toHaveLength(0);
  expect(reviewLog(storage, "z", "c").read().reviews).toHaveLength(0);
  expect(b.read().reviews.map(r => r.scope)).toEqual(["run"]);
  const [initial, correction] = a.read().reviews;
  expect(initial).toEqual(first);
  expect(initial!.id).not.toBe(correction!.id);
  const row = reviewRecord(initial!);
  expect(row.message).toContain(text);
  expect(row.message).toContain("[redacted]");
  expect(row.reason).toContain("Hypothesis · Errata");
  expect(reviewRecord(correction!).reason).toContain("Worker 1");
});

test("only task review priority changes carry values, with missing and out-of-range original priorities preserved", () => {
  for (const before of [undefined, 0, 2, 11]) {
    const log = reviewLog(memoryStorage(), "a", "b");
    const result = log.append({ ...priority, before });
    const row = reviewRecord(result.reviews[0]!);
    expect(row.title).toBe("Review priority " + (before === undefined ? "Unknown" : "P" + before) + " → P10 · Intent 1");
    expect(row.status).toBe("Local review");
    expect(row.origin).toBe("local-review");
    expect(row.guidance).toBeUndefined();
    expect(row.calls).toEqual([]);
  }
  const storage = memoryStorage();
  const log = reviewLog(storage, "a", "b");
  for (const draft of [
    { ...note, taskKey: "record:1" }, { ...note, hypothesisId: "record:2" }, { ...note, scope: "agent" as const },
    { ...note, text: "   " }, { ...note, after: 4 }, { ...priority, before: -1 }, { ...priority, before: 10 },
    { ...priority, after: 0 }, { ...priority, after: 11 }, { ...priority, scope: "run" as const },
  ]) expect(log.append(draft).error).toBeDefined();
  expect(storage.length).toBe(0);
});

test("other tabs keep their notes and outdated priority changes surface a conflict", () => {
  const storage = memoryStorage();
  const a = reviewLog(storage, "a", "b");
  const b = reviewLog(storage, "a", "b");
  a.append({ ...priority, before: 5 });
  b.append({ ...note, intent: "Requirement" });
  expect(b.append({ ...priority, before: 5, after: 3 }).error).toContain("another tab");
  expect(b.append({ ...priority, before: 10, after: 1 }).error).toBeUndefined();
  expect(a.read().reviews.map(r => r.after)).toEqual([10, undefined, 1]);
  expect(storage.length).toBe(3);
});

test("damaged or misplaced data is flagged without hiding valid reviews, failed writes never append", () => {
  const storage = memoryStorage();
  const log = reviewLog(storage, "a", "b");
  log.append(note);
  const key = storage.key(0)!;
  storage.setItem(key + "-copy", storage.getItem(key)!);
  storage.setItem(key + "-bad", "{");
  expect(log.read().reviews).toHaveLength(1);
  expect(log.read().error).toBeDefined();
  storage.setItem = () => { throw new Error("quota"); };
  expect(() => log.append(note)).toThrow("quota");
  expect(log.read().reviews).toHaveLength(1);
});

test("local reviews project to Trace without changing run time, source rows or graph", () => {
  const snapshot: LiveSnapshot = {
    end: 55, partial: true, graph: [], rows: [
      { id: "one", at: 42, title: "Item", kind: "review", agent: "Operator", calls: [] },
    ],
  };
  const reviews = reviewLog(memoryStorage(), "a", "b").append(note).reviews;
  const joined = mergeReviews(snapshot, reviews);
  expect(joined.rows.map(r => r.id)).toEqual(["one", "review-" + reviews[0]!.id]);
  expect(joined.end).toBe(55);
  expect(joined.partial).toBe(true);
  expect(joined.graph).toBe(snapshot.graph);
  expect(snapshot.rows).toHaveLength(1);
  expect(mergeReviews(joined, reviews)).toEqual(joined);
  expect(mergeReviews(joined, [])).toEqual(snapshot);
});

test("a sent review keeps its command id and shows only what the run recorded", () => {
  const commandId = "h:12345678-1234-1234-1234-123456789abc";
  const log = reviewLog(memoryStorage(), "a", "b");
  const review = log.append({ ...note, intent: "Hint", commandId }).reviews[0]!;
  expect(log.read().reviews[0]!.commandId).toBe(commandId);
  // Notes are private, and a command id must be one the server issued.
  expect(log.append({ ...note, commandId }).error).toBeDefined();
  expect(log.append({ ...note, intent: "Hint", commandId: "other" }).error).toBeDefined();
  const events = [
    { at: "", event: "hitl", action: "review", id: commandId, status: "queued" },
    { at: "", event: "hitl", action: "review", id: commandId, ok: true },
    { at: "", event: "review_delivered", id: commandId, worker: "w2" },
    { at: "", event: "review_delivered", id: commandId, worker: "w2" },
  ];
  const statuses = [0, 1, 2, 3, 4].map(n => reviewRecord(review, reviewReceipts(events.slice(0, n))).status);
  expect(statuses).toEqual(["Sent to the run", "Queued for the run", "Accepted by the run", "Delivered to Worker 02", "Delivered to Worker 02"]);
  const refused = reviewReceipts([{ at: "", event: "hitl", action: "review", id: commandId, ok: false, reason: "task_not_waiting" }]);
  expect(reviewRecord(review, refused).status).toContain("left the queue");
});
