/** The API and the graph use the same public vocabulary. A rejected label
 * falls back to its kind and ordinal in the client. */
export const liveKinds = new Map(Object.entries({
  goal: "Goal", intent: "Intent", reason: "Decision", asset: "Asset", finding: "Finding", fact: "Fact",
  hypothesis: "Hypothesis", signal: "Signal", debrief: "Debrief", digest: "Digest", chain: "Chain",
  suspect: "Candidate", capability: "Request", credential: "Credential", rate_policy: "Policy",
}));
export const liveRelations = new Map(Object.entries({
  derived_from: "derived from", supports: "supports", has: "has", targets: "targets", on: "on",
  unlocks: "unlocks", leaked_by: "linked to", supersedes: "supersedes", preserves: "preserves", falsifies: "falsifies",
}));
export const liveStatuses = new Set(["pending", "claimed", "blocked", "closed", "open", "falsified", "confirmed", "approved",
  "rejected", "candidate", "validated", "clean", "found", "assisted", "expired", "unverified", "complete", "waiting", "superseded"]);

/** Tasks that ended and can be branched. A blocked one is resumed instead. */
export const branchable = new Set(["clean", "found", "assisted", "superseded"]);

/** What the record had to show before closed or disproven work was tested again. */
export const reopenKinds = new Map([
  ["credential", "a new credential"], ["actor", "a request from another account type"], ["result", "a different result"],
  ["hypothesis", "a reopened hypothesis"],
]);

/** What became of evidence that was added to a task after its last worker could receive it. */
export const mergeOutcomes = new Map([
  ["moved", "passed to the task that continues this one"], ["follow_up", "led to a follow-up"],
  ["set_aside", "checked and set aside, no follow-up"], ["unread", "set aside, its requests are missing from the record"],
]);

export function livePriority(value: unknown): number | undefined {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 99 ? value : undefined;
}

export function safeLiveLabel(kind: string, clean: string): boolean {
  return liveKinds.has(kind) && !["credential", "capability", "rate_policy"].includes(kind)
    && /^[\p{L}\p{N}][\p{L}\p{N} _-]{1,47}$/u.test(clean)
    && !/(?:secret|password|session|cookie|credential|bearer|otp|token|api[_ -]?key)|[\w-]{22}|\d{7}/i.test(clean)
    && !/^(?:curl|wget|bash|python|powershell|sh|node|sudo|rm|DELETE|GET|POST|PATCH|PUT) /i.test(clean);
}
