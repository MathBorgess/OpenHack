import { expect, test } from "bun:test";
import { authzMatrixRows, probeAccount } from "../src/shared/run-identity";

test("a probe account is an index and a role, and anything else is not recorded", () => {
  expect(probeAccount({ index: 0, role: "customer", username: "planted@example.test" })).toEqual({ index: 0, role: "customer" });
  expect(probeAccount({ index: 1 })).toEqual({ index: 1, role: "" });
  expect(probeAccount("none")).toBe("none");
  for (const value of [undefined, null, "", "alice", 0, [], {}, { index: -1 }, { index: "0" }, { index: 1.5 }]) {
    expect(probeAccount(value)).toBe("not_recorded");
  }
});

test("matrix rows are read tolerantly and a run without them is not an empty matrix", () => {
  expect(authzMatrixRows({ counts: { policy_denied: 2 }, row_count: 2 })).toBeUndefined();
  expect(authzMatrixRows(null)).toBeUndefined();
  expect(authzMatrixRows({ rows: [
    { method: "GET", host: "shop.example.test", path: "/orders/{object_id}", object_id: "o-1", classification: "policy_denied",
      body_equivalent: false, cells: [
        { account: { index: 0, role: "customer" }, status: 200, outcome: "allowed", evidence_id: "probe:0001" },
        { status: "403", outcome: "surprise", evidence_id: "<script>" },
      ] },
    { cells: [] }, null, "row",
  ] })).toEqual([{
    method: "GET", host: "shop.example.test", path: "/orders/{object_id}", objectId: "o-1", classification: "policy_denied",
    bodyEquivalent: false, cells: [
      { account: { index: 0, role: "customer" }, status: 200, outcome: "allowed", evidenceId: "probe:0001" },
      { account: "not_recorded", status: 0, outcome: "error" },
    ],
  }]);
});
