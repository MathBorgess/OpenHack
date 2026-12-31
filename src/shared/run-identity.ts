/** Which account a recorded probe used, and the per-object rows of an access-control matrix.
 * The engine writes both on ARTEX-FULL only. Older and Baseline runs have neither, which reads as "not recorded". */

/** A declared test account by its position in the run's recorded credentials, `none` when no session was sent. */
export type PentestProbeAccount = { index: number; role: string } | "none" | "not_recorded";

export interface PentestAuthzMatrixCell {
  account: PentestProbeAccount;
  status: number;
  outcome: "allowed" | "auth_denied" | "policy_denied" | "error";
  evidenceId?: string;
}

export interface PentestAuthzMatrixRow {
  method: string;
  host: string;
  path: string;
  objectId: string;
  classification: "consistent_access" | "auth_denied" | "policy_denied" | "error";
  bodyEquivalent: boolean;
  cells: [PentestAuthzMatrixCell, PentestAuthzMatrixCell];
}

const record = (value: unknown): Record<string, unknown> =>
  value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
const text = (value: unknown, max: number): string => typeof value === "string" ? value.slice(0, max) : "";

/** Reads `account` of a probes.jsonl record or a matrix cell. Anything unexpected is "not_recorded". */
export function probeAccount(value: unknown): PentestProbeAccount {
  if (value === "none") return "none";
  const { index, role } = record(value);
  return Number.isSafeInteger(index) && (index as number) >= 0 ? { index: index as number, role: text(role, 80) } : "not_recorded";
}

function matrixCell(value: unknown): PentestAuthzMatrixCell {
  const { account, status, outcome, evidence_id: evidence } = record(value);
  return {
    account: probeAccount(account),
    status: Number.isSafeInteger(status) ? status as number : 0,
    outcome: outcome === "allowed" || outcome === "auth_denied" || outcome === "policy_denied" ? outcome : "error",
    ...(typeof evidence === "string" && /^probe:\d{1,10}$/.test(evidence) ? { evidenceId: evidence } : {}),
  };
}

/** Reads the rows of an `authz_matrix` fact. Undefined when the run did not record them, so totals are not read as zero rows. */
export function authzMatrixRows(data: unknown): PentestAuthzMatrixRow[] | undefined {
  const { rows } = record(data);
  if (!Array.isArray(rows)) return undefined;
  return rows.slice(0, 20).flatMap(raw => {
    const row = record(raw);
    const cells = row.cells;
    if (!Array.isArray(cells) || cells.length !== 2) return [];
    const kind = row.classification;
    return [{
      method: text(row.method, 10), host: text(row.host, 253), path: text(row.path, 200), objectId: text(row.object_id, 120),
      classification: kind === "consistent_access" || kind === "auth_denied" || kind === "policy_denied" ? kind : "error",
      bodyEquivalent: row.body_equivalent === true,
      cells: [matrixCell(cells[0]), matrixCell(cells[1])],
    }];
  });
}
