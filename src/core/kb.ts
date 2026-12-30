/**
 * Host-side local SQLite + FTS5 Security Knowledge Base (`~/.openhack/kb.db`).
 *
 * Uses the exact same schema as `src/harnesses/pentest/engine/src/ph4/kb.py` so the
 * pentest runner reads a read-only snapshot at `/in/kb.db` with zero network traffic
 * during pentest execution.
 *
 * Sync runs ONLY on the host (`openhack kb sync`), passing every external record
 * through `kb_staging` -> hygiene gate (`validateKbEntry`) -> atomic promotion into
 * `kb_entries` + `kb_fts` + `kb_sync_log`.
 */

import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

export type KbSource =
  | "cwe"
  | "capec"
  | "wstg"
  | "attack"
  | "business_logic"
  | "cisa_kev"
  | "ghsa"
  | "osv"
  | "nvd"
  | "google_vrp"
  | "notholy_cke";

export interface KbRelationEdge {
  src_id?: string;
  dst_id: string;
  relation: string;
  source?: string;
}

export interface RawKbEntry {
  source: KbSource | string;
  kind?: string;
  external_id?: string;
  id?: string;
  title?: string;
  name?: string;
  summary?: string;
  description?: string;
  body?: string;
  cwe_ids?: string | string[];
  cwe?: string | string[];
  cve_ids?: string | string[];
  cve?: string | string[];
  ecosystem?: string;
  package_name?: string;
  affected_versions?: string;
  domain?: string;
  severity?: string;
  cvss?: number | string | null;
  kev?: boolean | number;
  epss?: number | string | null;
  epss_date?: string;
  published_at?: string;
  references?: string[];
  relations?: KbRelationEdge[];
  source_url?: string;
  url?: string;
  retrieved_at?: string;
}

export interface NormalizedKbEntry {
  id: string;
  source: string;
  kind: string;
  external_id: string;
  title: string;
  summary: string;
  body: string;
  cwe_ids: string;
  cve_ids: string;
  ecosystem: string;
  package_name: string;
  affected_versions: string;
  domain: string;
  severity: string;
  cvss: number | null;
  kev: number;
  epss: number | null;
  epss_date: string;
  published_at: string;
  references_json: string;
  source_url: string;
  retrieved_at: string;
  sha256: string;
}

export interface SyncSourceResult {
  source: string;
  status: "watch_ok" | "watch_ok_partial" | "skipped" | "fetch_error";
  accepted: number;
  rejected: number;
  ignored: number;
  sha256: string;
  detail?: string;
  scanned_at: string;
}

export interface KbSearchResult {
  source: string;
  id: string;
  title: string;
  description: string;
  cwe?: string;
  cve?: string;
  domain?: string;
  package?: string;
  affected_versions?: string;
  severity?: string;
  cvss?: number;
  kev?: boolean;
  url?: string;
}

const ALLOWED_SOURCES = new Set<string>([
  "cwe", "capec", "wstg", "attack", "business_logic",
  "cisa_kev", "osv", "ghsa", "nvd", "google_vrp", "notholy_cke",
]);

const BUNDLED_CWE_WSTG_EDGES: readonly [string, readonly string[]][] = [
  ["CWE-639", ["WSTG-ATHZ-04", "WSTG-APIT-02", "WSTG-ATHZ-02"]],
  ["CWE-862", ["WSTG-ATHZ-02", "WSTG-ATHZ-03", "WSTG-APIT-02"]],
  ["CWE-863", ["WSTG-ATHZ-02", "WSTG-ATHZ-03", "WSTG-ATHZ-04"]],
  ["CWE-285", ["WSTG-ATHZ-02", "WSTG-ATHZ-03"]],
  ["CWE-287", ["WSTG-ATHN-04", "WSTG-ATHN-05", "WSTG-SESS-01"]],
  ["CWE-288", ["WSTG-ATHN-04", "WSTG-ATHN-09", "WSTG-BUSL-06"]],
  ["CWE-306", ["WSTG-ATHN-04", "WSTG-APIT-01", "WSTG-ATHZ-02"]],
  ["CWE-347", ["WSTG-SESS-10", "WSTG-ATHN-04"]],
  ["CWE-89", ["WSTG-INPV-05"]],
  ["CWE-78", ["WSTG-INPV-12"]],
  ["CWE-94", ["WSTG-INPV-11", "WSTG-INPV-18"]],
  ["CWE-1336", ["WSTG-INPV-18"]],
  ["CWE-918", ["WSTG-INPV-19"]],
  ["CWE-79", ["WSTG-INPV-01", "WSTG-INPV-02", "WSTG-CLNT-01"]],
  ["CWE-942", ["WSTG-CLNT-07"]],
  ["CWE-434", ["WSTG-BUSL-08", "WSTG-BUSL-09"]],
  ["CWE-22", ["WSTG-ATHZ-01"]],
  ["CWE-552", ["WSTG-CONF-04", "WSTG-CONF-05", "WSTG-ATHZ-01"]],
  ["CWE-502", ["WSTG-INPV-11"]],
  ["CWE-362", ["WSTG-BUSL-01", "WSTG-BUSL-04"]],
  ["CWE-840", ["WSTG-BUSL-01", "WSTG-BUSL-05", "WSTG-BUSL-06"]],
  ["CWE-444", ["WSTG-INPV-15"]],
  ["CWE-601", ["WSTG-CLNT-04"]],
];

const FORBIDDEN_SECRET_RE =
  /(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})/;

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS kb_entries (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    external_id TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    cwe_ids TEXT NOT NULL DEFAULT '',
    cve_ids TEXT NOT NULL DEFAULT '',
    ecosystem TEXT NOT NULL DEFAULT '',
    package_name TEXT NOT NULL DEFAULT '',
    affected_versions TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    cvss REAL DEFAULT NULL,
    kev INTEGER NOT NULL DEFAULT 0,
    epss REAL DEFAULT NULL,
    epss_date TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL DEFAULT '',
    references_json TEXT NOT NULL DEFAULT '[]',
    source_url TEXT NOT NULL DEFAULT '',
    retrieved_at TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kb_relations (
    src_id TEXT NOT NULL,
    dst_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'derived',
    PRIMARY KEY (src_id, dst_id, relation)
);
CREATE INDEX IF NOT EXISTS idx_kb_rel_src ON kb_relations(src_id);
CREATE INDEX IF NOT EXISTS idx_kb_rel_dst ON kb_relations(dst_id);

CREATE INDEX IF NOT EXISTS idx_kb_source ON kb_entries(source);
CREATE INDEX IF NOT EXISTS idx_kb_domain ON kb_entries(domain);
CREATE INDEX IF NOT EXISTS idx_kb_cwe ON kb_entries(cwe_ids);
CREATE INDEX IF NOT EXISTS idx_kb_cve ON kb_entries(cve_ids);
CREATE INDEX IF NOT EXISTS idx_kb_pkg ON kb_entries(package_name);

CREATE VIRTUAL TABLE IF NOT EXISTS kb_fts USING fts5(
    entry_id UNINDEXED,
    source,
    external_id,
    title,
    summary,
    body,
    cwe_ids,
    cve_ids,
    package_name,
    domain,
    tokenize='porter unicode61'
);

CREATE TABLE IF NOT EXISTS kb_staging (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    staged_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kb_sync_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    accepted INTEGER NOT NULL DEFAULT 0,
    rejected INTEGER NOT NULL DEFAULT 0,
    ignored INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    scanned_at TEXT NOT NULL
);
`;

const BUNDLED_BUSINESS_LOGIC: RawKbEntry[] = [
  {
    source: "business_logic", kind: "invariant", external_id: "streaming-concurrent-screens",
    domain: "streaming_media", cwe_ids: "CWE-840", severity: "high",
    title: "[Streaming & Digital Media] Concurrent playback / screen limit enforcement",
    summary: "Verify that server-side playback session registration enforces the subscription's maximum simultaneous streams/devices across parallel requests or multiple device IDs.",
    body: "Vertical: streaming_media. Signals: stream, playback, manifest, hls, dash, drm, concurrent, screens, subscription, entitlement.",
  },
  {
    source: "business_logic", kind: "invariant", external_id: "streaming-entitlement-gate",
    domain: "streaming_media", cwe_ids: "CWE-863", severity: "high",
    title: "[Streaming & Digital Media] Subscription tier & entitlement validation on media manifests",
    summary: "Verify that media manifest, playback URL, and DRM license endpoints enforce active subscription tier server-side rather than trusting client flags or stale tokens.",
    body: "Vertical: streaming_media. Signals: subscription, plan, drm, license, manifest, m3u8, mpd, entitlement.",
  },
  {
    source: "business_logic", kind: "invariant", external_id: "social-private-conversation-isolation",
    domain: "dating_social", cwe_ids: "CWE-639", severity: "critical",
    title: "[Social & Relationship Platforms] Private conversation & message isolation across users (BOLA)",
    summary: "Verify that conversation, message history, attachment, and read-receipt endpoints strictly restrict read/write access to active participants.",
    body: "Vertical: dating_social. Signals: matches, conversations, messages, chat, dm, inbox, profile, private.",
  },
  {
    source: "business_logic", kind: "invariant", external_id: "social-mutual-match-prerequisite",
    domain: "dating_social", cwe_ids: "CWE-840", severity: "high",
    title: "[Social & Relationship Platforms] Mutual-match state prerequisite before messaging or private media",
    summary: "Verify that creating conversations, sending messages, or reading private profile media enforces server-side mutual-match state.",
    body: "Vertical: dating_social. Signals: match, matching, swipe, like, conversation, message, photo.",
  },
  {
    source: "business_logic", kind: "invariant", external_id: "social-block-unmatch-revocation",
    domain: "dating_social", cwe_ids: "CWE-863", severity: "high",
    title: "[Social & Relationship Platforms] Blocked / unmatched user access revocation",
    summary: "Verify that blocking or unmatching revokes server-side access across cached IDs, thread URLs, WebSockets, and profile lookups.",
    body: "Vertical: dating_social. Signals: block, unmatch, report, match, conversation, profile.",
  },
  {
    source: "business_logic", kind: "invariant", external_id: "social-location-pii-minimization",
    domain: "dating_social", cwe_ids: "CWE-359", severity: "high",
    title: "[Social & Relationship Platforms] Non-public user PII & geolocation precision minimization",
    summary: "Verify that recommendation, match, and profile endpoints do not expose hidden email, phone, or exact geolocation coordinates of third-party users.",
    body: "Vertical: dating_social. Signals: location, distance, passport, geo, email, phone, profile, recs.",
  },
  {
    source: "business_logic", kind: "invariant", external_id: "fintech-concurrent-double-spend",
    domain: "fintech_payments", cwe_ids: "CWE-362", severity: "critical",
    title: "[Fintech, Wallets & Payments] Idempotency & concurrency control on balance/transfer mutations",
    summary: "Verify that concurrent transfer, withdrawal, or credit-redemption requests enforce atomic locking and idempotency keys.",
    body: "Vertical: fintech_payments. Signals: payment, wallet, balance, transfer, withdraw, payout, refund, ledger.",
  },
  {
    source: "business_logic", kind: "invariant", external_id: "ecom-coupon-replay-stacking",
    domain: "ecommerce_marketplace", cwe_ids: "CWE-362", severity: "high",
    title: "[E-Commerce & Marketplaces] Single-use coupon / promo redemption concurrency & stacking",
    summary: "Verify that promo codes, vouchers, and loyalty credits enforce single-use atomicity under concurrent requests and cannot be stacked beyond policy.",
    body: "Vertical: ecommerce_marketplace. Signals: cart, checkout, order, coupon, promo, voucher, discount, loyalty.",
  },
  {
    source: "business_logic", kind: "invariant", external_id: "saas-tenant-isolation",
    domain: "saas_multitenant", cwe_ids: "CWE-639", severity: "critical",
    title: "[Multi-Tenant SaaS & Workspaces] Cross-tenant organization & workspace isolation",
    summary: "Verify that every read, write, search, webhook, and bulk-export endpoint enforces tenant/organization membership server-side.",
    body: "Vertical: saas_multitenant. Signals: org, tenant, workspace, team, project, member, invite, role, rbac, export.",
  },
  {
    source: "business_logic", kind: "invariant", external_id: "auth-mfa-step-skipping",
    domain: "auth_identity", cwe_ids: "CWE-288", severity: "critical",
    title: "[Authentication, SSO & Account Recovery] Multi-step authentication & MFA completion enforcement",
    summary: "Verify that pre-MFA tokens cannot invoke authenticated API endpoints or modify account email/phone by skipping verification steps.",
    body: "Vertical: auth_identity. Signals: login, mfa, 2fa, otp, recovery, session, token, oauth, oidc, self-service.",
  },
];

const DEFAULT_OSV_PACKAGES: readonly { ecosystem: string; name: string }[] = [
  { ecosystem: "npm", name: "next" },
  { ecosystem: "npm", name: "express" },
  { ecosystem: "npm", name: "react" },
  { ecosystem: "npm", name: "react-dom" },
  { ecosystem: "npm", name: "fastify" },
  { ecosystem: "npm", name: "jsonwebtoken" },
  { ecosystem: "npm", name: "axios" },
  { ecosystem: "npm", name: "graphql" },
  { ecosystem: "PyPI", name: "django" },
  { ecosystem: "PyPI", name: "fastapi" },
  { ecosystem: "PyPI", name: "flask" },
  { ecosystem: "PyPI", name: "requests" },
  { ecosystem: "Go", name: "github.com/gin-gonic/gin" },
  { ecosystem: "Go", name: "golang.org/x/crypto" },
  { ecosystem: "Maven", name: "org.springframework:spring-web" },
  { ecosystem: "Packagist", name: "laravel/framework" },
];

export const DEFAULT_NOTHOLY_KB_TOPICS: readonly string[] = [
  "OWASP business logic authorization BOLA BFLA verification",
  "concurrent session limit subscription entitlement verification",
  "OAuth OIDC JWT claim validation misconfigurations",
  "recent critical web framework CVEs Next.js Spring Django Express",
];

function utcNow(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function defaultKbPath(homeDir: string): string {
  const override = process.env.OPENHACK_KB_PATH?.trim();
  return override || join(homeDir, "kb.db");
}

export function openKb(dbPath: string, options: { readonly?: boolean } = {}): Database {
  const readonly = Boolean(options.readonly);
  if (!readonly) mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
  const db = new Database(dbPath, readonly ? { readonly: true } : { create: true });
  if (!readonly) {
    db.exec(SCHEMA_SQL);
    const cols = db.query("PRAGMA table_info(kb_entries)").all() as { name: string }[];
    if (!cols.some(c => c.name === "epss_date")) {
      db.exec("ALTER TABLE kb_entries ADD COLUMN epss_date TEXT NOT NULL DEFAULT ''");
    }
    if (!cols.some(c => c.name === "published_at")) {
      db.exec("ALTER TABLE kb_entries ADD COLUMN published_at TEXT NOT NULL DEFAULT ''");
    }
  }
  return db;
}

export function validateKbEntry(raw: RawKbEntry): { entry: NormalizedKbEntry | null; reason: string } {
  if (!raw || typeof raw !== "object") return { entry: null, reason: "not_an_object" };
  const source = String(raw.source ?? "").trim().toLowerCase();
  if (!ALLOWED_SOURCES.has(source)) return { entry: null, reason: `unknown_source:${source}` };
  const external_id = String(raw.external_id ?? raw.id ?? "").trim().slice(0, 120);
  const title = String(raw.title ?? raw.name ?? "").trim().slice(0, 240);
  const summary = String(raw.summary ?? raw.description ?? "").trim().slice(0, 1200);
  const body = String(raw.body ?? "").trim().slice(0, 4000);
  if (!external_id || !title) return { entry: null, reason: "missing_id_or_title" };
  if (FORBIDDEN_SECRET_RE.test(`${title}\n${summary}\n${body}`)) {
    return { entry: null, reason: "forbidden_secret_pattern" };
  }
  const joinIds = (v: string | string[] | undefined): string =>
    (Array.isArray(v) ? v.map(x => String(x).trim().toUpperCase()).filter(Boolean).join(",") : String(v ?? "").trim().toUpperCase()).slice(0, 160);
  const cwe_ids = joinIds(raw.cwe_ids ?? raw.cwe);
  const cve_ids = joinIds(raw.cve_ids ?? raw.cve);
  const refs = Array.isArray(raw.references)
    ? raw.references.map(r => String(r).trim().slice(0, 300)).filter(Boolean).slice(0, 8)
    : [];
  const cvssNum = raw.cvss !== null && raw.cvss !== undefined && raw.cvss !== "" ? Number(raw.cvss) : Number.NaN;
  const epssNum = raw.epss !== null && raw.epss !== undefined && raw.epss !== "" ? Number(raw.epss) : Number.NaN;
  const base = {
    id: `${source}:${external_id}`,
    source,
    kind: String(raw.kind ?? source).slice(0, 40),
    external_id,
    title,
    summary: summary || title,
    body,
    cwe_ids,
    cve_ids,
    ecosystem: String(raw.ecosystem ?? "").trim().slice(0, 40),
    package_name: String(raw.package_name ?? "").trim().slice(0, 120),
    affected_versions: String(raw.affected_versions ?? "").trim().slice(0, 240),
    domain: String(raw.domain ?? "").trim().toLowerCase().slice(0, 60),
    severity: String(raw.severity ?? "").trim().toLowerCase().slice(0, 24),
    cvss: Number.isFinite(cvssNum) ? Math.round(cvssNum * 10) / 10 : null,
    kev: raw.kev ? 1 : 0,
    epss: Number.isFinite(epssNum) ? Math.round(epssNum * 10000) / 10000 : null,
    epss_date: String(raw.epss_date ?? "").trim().slice(0, 32),
    published_at: String(raw.published_at ?? "").trim().slice(0, 40),
    references_json: JSON.stringify(refs),
    source_url: String(raw.source_url ?? raw.url ?? "").trim().slice(0, 300),
    retrieved_at: String(raw.retrieved_at ?? utcNow()).slice(0, 40),
  };
  const sha256 = createHash("sha256")
    .update(JSON.stringify({ ...base, retrieved_at: "" }))
    .digest("hex")
    .slice(0, 32);
  return { entry: { ...base, sha256 }, reason: "" };
}

export function stageAndPromote(db: Database, source: string, rawEntries: RawKbEntry[]): SyncSourceResult {
  db.exec(SCHEMA_SQL);
  const cols = db.query("PRAGMA table_info(kb_entries)").all() as { name: string }[];
  if (!cols.some(c => c.name === "epss_date")) {
    db.exec("ALTER TABLE kb_entries ADD COLUMN epss_date TEXT NOT NULL DEFAULT ''");
  }
  if (!cols.some(c => c.name === "published_at")) {
    db.exec("ALTER TABLE kb_entries ADD COLUMN published_at TEXT NOT NULL DEFAULT ''");
  }
  const now = utcNow();
  let accepted = 0;
  let rejected = 0;
  let ignored = 0;
  const reasons: Record<string, number> = {};
  const batchHash = createHash("sha256");
  const staged: { entry: NormalizedKbEntry; relations: KbRelationEdge[] }[] = [];
  const seen = new Set<string>();

  for (const raw of rawEntries) {
    const { entry, reason } = validateKbEntry({ ...raw, source: raw.source || source });
    if (!entry) {
      if (reason.startsWith("forbidden_")) ignored++;
      else rejected++;
      reasons[reason] = (reasons[reason] ?? 0) + 1;
      continue;
    }
    if (seen.has(entry.id)) {
      ignored++;
      continue;
    }
    seen.add(entry.id);
    const rels = Array.isArray(raw.relations)
      ? raw.relations.filter(r => r && typeof r.dst_id === "string" && r.dst_id.trim() && typeof r.relation === "string" && r.relation.trim())
      : [];
    staged.push({ entry, relations: rels });
    batchHash.update(entry.sha256);
  }

  const insertStage = db.prepare(
    "INSERT OR REPLACE INTO kb_staging (id, source, payload_json, sha256, staged_at) VALUES (?, ?, ?, ?, ?)",
  );
  const selectPrev = db.prepare("SELECT sha256 FROM kb_entries WHERE id = ?");
  const upsertEntry = db.prepare(
    `INSERT OR REPLACE INTO kb_entries (
      id, source, kind, external_id, title, summary, body,
      cwe_ids, cve_ids, ecosystem, package_name, affected_versions,
      domain, severity, cvss, kev, epss, epss_date, published_at, references_json,
      source_url, retrieved_at, sha256
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  const insertRel = db.prepare(
    "INSERT OR IGNORE INTO kb_relations (src_id, dst_id, relation, source) VALUES (?, ?, ?, ?)",
  );
  const deleteFts = db.prepare("DELETE FROM kb_fts WHERE entry_id = ?");
  const insertFts = db.prepare(
    `INSERT INTO kb_fts (
      entry_id, source, external_id, title, summary, body,
      cwe_ids, cve_ids, package_name, domain
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  const clearStage = db.prepare("DELETE FROM kb_staging WHERE source = ?");
  const logSync = db.prepare(
    `INSERT INTO kb_sync_log (source, status, accepted, rejected, ignored, sha256, detail, scanned_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  );

  const digest = batchHash.digest("hex").slice(0, 12);
  const status: SyncSourceResult["status"] = rejected === 0 ? "watch_ok" : "watch_ok_partial";

  const writeRelations = (item: NormalizedKbEntry, extraRels: KbRelationEdge[]) => {
    for (const cweTok of item.cwe_ids.split(",").map(s => s.trim().toUpperCase()).filter(Boolean)) {
      if (!cweTok.startsWith("CWE-")) continue;
      if (item.source === "capec") {
        insertRel.run(`cwe:${cweTok}`, item.id, "enables_attack_pattern", "capec");
      } else if (item.id !== `cwe:${cweTok}`) {
        insertRel.run(item.id, `cwe:${cweTok}`, "has_weakness", item.source);
      }
    }
    for (const cveTok of item.cve_ids.split(",").map(s => s.trim().toUpperCase()).filter(Boolean)) {
      if (item.external_id.toUpperCase() !== cveTok) {
        insertRel.run(item.id, `cve:${cveTok}`, "references_cve", item.source);
      }
    }
    for (const rel of extraRels) {
      const srcId = (rel.src_id?.trim() || item.id).slice(0, 160);
      const dstId = rel.dst_id.trim().slice(0, 160);
      const relType = rel.relation.trim().slice(0, 60);
      const relSrc = (rel.source?.trim() || item.source).slice(0, 60);
      if (srcId && dstId && relType && srcId !== dstId) {
        insertRel.run(srcId, dstId, relType, relSrc);
      }
    }
  };

  const tx = db.transaction(() => {
    for (const { entry: item } of staged) {
      insertStage.run(item.id, item.source, JSON.stringify(item), item.sha256, now);
    }
    for (const { entry: item, relations: extraRels } of staged) {
      const prev = selectPrev.get(item.id) as { sha256: string } | null;
      if (prev && prev.sha256 === item.sha256) {
        // Idempotent backfill of typed kb_relations on pre-existing kb.db files.
        writeRelations(item, extraRels);
        ignored++;
        continue;
      }
      upsertEntry.run(
        item.id, item.source, item.kind, item.external_id, item.title, item.summary, item.body,
        item.cwe_ids, item.cve_ids, item.ecosystem, item.package_name, item.affected_versions,
        item.domain, item.severity, item.cvss, item.kev, item.epss, item.epss_date, item.published_at, item.references_json,
        item.source_url, item.retrieved_at, item.sha256,
      );
      writeRelations(item, extraRels);
      if (prev) deleteFts.run(item.id);
      insertFts.run(
        item.id, item.source, item.external_id, item.title, item.summary, item.body,
        item.cwe_ids, item.cve_ids, item.package_name, item.domain,
      );
      accepted++;
    }
    clearStage.run(source);
    logSync.run(source, status, accepted, rejected, ignored, digest, JSON.stringify(reasons), now);
  });
  tx();

  return { source, status, accepted, rejected, ignored, sha256: digest, detail: Object.keys(reasons).length ? JSON.stringify(reasons) : undefined, scanned_at: now };
}

export function seedBundledKb(db: Database, knowledgeDataDir: string): SyncSourceResult[] {
  const results: SyncSourceResult[] = [];
  for (const src of ["cwe", "capec", "wstg", "attack"] as const) {
    const filePath = join(knowledgeDataDir, `${src}.json`);
    if (!existsSync(filePath)) continue;
    const payload = JSON.parse(readFileSync(filePath, "utf8")) as { retrieved_at?: string; entries?: Record<string, unknown>[] };
    const entries: RawKbEntry[] = (payload.entries ?? []).map((e) => {
      const extId = String(e.id ?? "").trim();
      const relatedCwes = Array.isArray(e.related_cwes)
        ? e.related_cwes.map(x => String(x).trim().toUpperCase()).filter(c => c.startsWith("CWE-"))
        : [];
      const attackIds = Array.isArray(e.attack_ids)
        ? e.attack_ids.map(x => String(x).trim().toUpperCase()).filter(a => /^T\d{4}/.test(a))
        : [];
      const capecRelations: KbRelationEdge[] = src === "capec"
        ? [
          ...relatedCwes.map(cwe => ({ src_id: `cwe:${cwe}`, dst_id: `capec:${extId}`, relation: "enables_attack_pattern", source: "capec" })),
          ...attackIds.map(att => ({ src_id: `capec:${extId}`, dst_id: `attack:${att}`, relation: "maps_to_attack", source: "capec" })),
        ]
        : [];
      const bodyParts = src === "capec"
        ? [
          Array.isArray(e.domains) && e.domains.length ? `Domains: ${e.domains.map(String).join(", ")}` : "",
          relatedCwes.length ? `Weaknesses: ${relatedCwes.join(", ")}` : "",
          attackIds.length ? `ATT&CK: ${attackIds.join(", ")}` : "",
        ].filter(Boolean).join(" | ")
        : Array.isArray(e.tactics)
          ? e.tactics.map(String).join(" ")
          : Array.isArray(e.category)
            ? e.category.map(String).join(" ")
            : String(e.category ?? e.section ?? "");
      return {
        source: src,
        kind: src,
        external_id: extId,
        title: String(e.name ?? extId),
        summary: String(e.description ?? "").slice(0, 1000),
        body: bodyParts,
        cwe_ids: src === "cwe" ? extId : relatedCwes,
        severity: String(e.severity ?? "").toLowerCase(),
        relations: capecRelations,
        source_url: String(e.url ?? ""),
        retrieved_at: String(payload.retrieved_at ?? utcNow()),
      };
    });
    results.push(stageAndPromote(db, src, entries));
  }
  results.push(stageAndPromote(db, "business_logic", BUNDLED_BUSINESS_LOGIC));
  // Seed curated CWE -> OWASP WSTG test checklist edges idempotently.
  const insertRel = db.prepare(
    "INSERT OR IGNORE INTO kb_relations (src_id, dst_id, relation, source) VALUES (?, ?, ?, ?)",
  );
  const txRel = db.transaction(() => {
    for (const [cweId, wstgs] of BUNDLED_CWE_WSTG_EDGES) {
      for (const wstgId of wstgs) {
        insertRel.run(`cwe:${cweId}`, `wstg:${wstgId}`, "tested_by_wstg", "wstg");
      }
    }
  });
  txRel();
  return results;
}

export async function fetchCisaKevEntries(fetchImpl: typeof fetch = fetch, limit = 1500): Promise<RawKbEntry[]> {
  const resp = await fetchImpl("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", {
    headers: { "User-Agent": "OpenHack-KB-Sync/1.0" },
    signal: AbortSignal.timeout(30_000),
  });
  if (!resp.ok) throw new Error(`CISA KEV HTTP ${resp.status}`);
  const data = (await resp.json()) as { vulnerabilities?: Record<string, unknown>[] };
  const vulns = (data.vulnerabilities ?? []).slice(0, limit);
  return vulns.map((v) => ({
    source: "cisa_kev",
    kind: "cve",
    external_id: String(v.cveID ?? ""),
    cve_ids: String(v.cveID ?? ""),
    cwe_ids: Array.isArray(v.cwes) ? v.cwes.map(String) : [],
    title: `${String(v.cveID ?? "")}: ${String(v.vulnerabilityName ?? v.product ?? "")}`.slice(0, 240),
    summary: String(v.shortDescription ?? "").slice(0, 1000),
    body: `Vendor: ${String(v.vendorProject ?? "")} Product: ${String(v.product ?? "")}. Remediation: ${String(v.requiredAction ?? "")}`.slice(0, 1200),
    package_name: String(v.product ?? "").slice(0, 120),
    severity: "critical",
    kev: true,
    retrieved_at: String(v.dateAdded ?? utcNow()),
    source_url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(String(v.cveID ?? ""))}`,
  }));
}

export async function fetchGhsaEntries(fetchImpl: typeof fetch = fetch, githubToken = "", perPage = 100): Promise<RawKbEntry[]> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "OpenHack-KB-Sync/1.0",
  };
  if (githubToken) headers.Authorization = `Bearer ${githubToken}`;
  const resp = await fetchImpl(`https://api.github.com/advisories?type=reviewed&per_page=${Math.min(100, Math.max(10, perPage))}`, {
    headers,
    signal: AbortSignal.timeout(30_000),
  });
  if (!resp.ok) throw new Error(`GHSA HTTP ${resp.status}`);
  const rows = (await resp.json()) as Record<string, unknown>[];
  return (Array.isArray(rows) ? rows : []).map((r) => {
    const vulns = Array.isArray(r.vulnerabilities) ? (r.vulnerabilities as Record<string, unknown>[]) : [];
    const firstPkg = vulns[0]?.package as Record<string, unknown> | undefined;
    const cwes = Array.isArray(r.cwes) ? (r.cwes as Record<string, unknown>[]).map(c => String(c.cwe_id ?? "")).filter(Boolean) : [];
    const cvssObj = r.cvss as { score?: number } | undefined;
    return {
      source: "ghsa",
      kind: "advisory",
      external_id: String(r.ghsa_id ?? r.cve_id ?? ""),
      cve_ids: String(r.cve_id ?? ""),
      cwe_ids: cwes,
      title: String(r.summary ?? r.ghsa_id ?? "").slice(0, 240),
      summary: String(r.description ?? r.summary ?? "").slice(0, 1000),
      ecosystem: String(firstPkg?.ecosystem ?? ""),
      package_name: String(firstPkg?.name ?? ""),
      affected_versions: String(vulns[0]?.vulnerable_version_range ?? ""),
      severity: String(r.severity ?? "").toLowerCase(),
      cvss: typeof cvssObj?.score === "number" ? cvssObj.score : null,
      published_at: String(r.published_at ?? r.updated_at ?? ""),
      source_url: String(r.html_url ?? ""),
      retrieved_at: String(r.updated_at ?? r.published_at ?? utcNow()),
    };
  });
}

function parseOsvVulnRecord(pkg: { ecosystem: string; name: string }, v: Record<string, unknown>): RawKbEntry | null {
  const id = String(v.id ?? "").trim();
  if (!id) return null;
  const aliases = Array.isArray(v.aliases) ? v.aliases.map(String) : [];
  const cves = aliases.filter(a => a.toUpperCase().startsWith("CVE-"));
  const dbSpec = (v.database_specific && typeof v.database_specific === "object")
    ? (v.database_specific as Record<string, unknown>) : {};
  const cwes = Array.isArray(dbSpec.cwe_ids) ? dbSpec.cwe_ids.map(String) : [];
  const affectedList = Array.isArray(v.affected) ? (v.affected as Record<string, unknown>[]) : [];
  const versionRanges: string[] = [];
  for (const aff of affectedList.slice(0, 4)) {
    const affPkg = (aff.package && typeof aff.package === "object") ? (aff.package as Record<string, unknown>) : null;
    if (affPkg?.name && String(affPkg.name).toLowerCase() !== pkg.name.toLowerCase()) continue;
    const ranges = Array.isArray(aff.ranges) ? (aff.ranges as Record<string, unknown>[]) : [];
    for (const rg of ranges.slice(0, 3)) {
      const events = Array.isArray(rg.events) ? (rg.events as Record<string, unknown>[]) : [];
      let intro = "";
      let fixed = "";
      for (const ev of events) {
        if (typeof ev.introduced === "string") intro = ev.introduced;
        if (typeof ev.fixed === "string") fixed = ev.fixed;
      }
      if (intro || fixed) {
        const expr = fixed ? (intro && intro !== "0" ? `>= ${intro}, < ${fixed}` : `< ${fixed}`) : `>= ${intro}`;
        if (!versionRanges.includes(expr)) versionRanges.push(expr);
      }
    }
    const affDb = (aff.database_specific && typeof aff.database_specific === "object")
      ? (aff.database_specific as Record<string, unknown>) : null;
    const lastKnown = String(affDb?.last_known_affected_version_range ?? "").trim();
    if (!versionRanges.length && lastKnown) versionRanges.push(lastKnown);
  }
  const published = String(v.published ?? dbSpec.nvd_published_at ?? v.modified ?? "").slice(0, 40);
  const summaryText = String(v.summary ?? "").trim();
  const detailsText = String(v.details ?? "").trim();
  return {
    source: "osv",
    kind: "advisory",
    external_id: id,
    cve_ids: cves,
    cwe_ids: cwes,
    title: `${pkg.ecosystem}/${pkg.name} ${id}: ${summaryText || id}`.slice(0, 240),
    summary: (summaryText || detailsText || id).slice(0, 1000),
    body: detailsText.slice(0, 2500),
    ecosystem: pkg.ecosystem,
    package_name: pkg.name,
    affected_versions: versionRanges.join("; ").slice(0, 240),
    severity: String(dbSpec.severity ?? "").toLowerCase(),
    published_at: published,
    source_url: `https://osv.dev/vulnerability/${encodeURIComponent(id)}`,
    retrieved_at: String(v.modified ?? published ?? utcNow()),
  };
}

export async function fetchOsvEntries(
  fetchImpl: typeof fetch = fetch,
  packages: readonly { ecosystem: string; name: string }[] = DEFAULT_OSV_PACKAGES,
): Promise<RawKbEntry[]> {
  const out: RawKbEntry[] = [];
  // Prefer full per-package `/v1/query` hydration (returns summary, aliases/CVEs, CWEs, published_at,
  // and affected[].ranges, unlike `/v1/querybatch` which returns stub IDs only).
  let fullHydrationSucceeded = false;
  const batchSize = 5;
  for (let offset = 0; offset < packages.length; offset += batchSize) {
    const slice = packages.slice(offset, offset + batchSize);
    const settled = await Promise.allSettled(
      slice.map(async (pkg) => {
        const resp = await fetchImpl("https://api.osv.dev/v1/query", {
          method: "POST",
          headers: { "Content-Type": "application/json", "User-Agent": "OpenHack-KB-Sync/1.0" },
          body: JSON.stringify({ package: { ecosystem: pkg.ecosystem, name: pkg.name } }),
          signal: AbortSignal.timeout(25_000),
        });
        if (!resp.ok) return null;
        const data = (await resp.json()) as { vulns?: Record<string, unknown>[] };
        const vulns = Array.isArray(data.vulns) ? data.vulns : [];
        // Keep newest 25 advisories per package so recent CVEs are never crowded out by 2016 entries.
        vulns.sort((a, b) => String(b.published ?? b.modified ?? "").localeCompare(String(a.published ?? a.modified ?? "")));
        const parsed: RawKbEntry[] = [];
        for (const v of vulns.slice(0, 25)) {
          const rec = parseOsvVulnRecord(pkg, v);
          if (rec) parsed.push(rec);
        }
        return parsed;
      }),
    );
    for (const item of settled) {
      if (item.status === "fulfilled" && item.value !== null) {
        fullHydrationSucceeded = true;
        out.push(...item.value);
      }
    }
  }
  if (fullHydrationSucceeded && out.length > 0) {
    return out;
  }

  // Fallback to `/v1/querybatch` (e.g., if a test mock or proxy only exposes querybatch).
  const resp = await fetchImpl("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: { "Content-Type": "application/json", "User-Agent": "OpenHack-KB-Sync/1.0" },
    body: JSON.stringify({ queries: packages.map(p => ({ package: { ecosystem: p.ecosystem, name: p.name } })) }),
    signal: AbortSignal.timeout(30_000),
  });
  if (!resp.ok) throw new Error(`OSV HTTP ${resp.status}`);
  const data = (await resp.json()) as { results?: { vulns?: Record<string, unknown>[] }[] };
  const results = data.results ?? [];
  for (let i = 0; i < results.length; i++) {
    const pkg = packages[i];
    if (!pkg) continue;
    for (const v of (results[i]?.vulns ?? []).slice(0, 15)) {
      const rec = parseOsvVulnRecord(pkg, v);
      if (rec) out.push(rec);
    }
  }
  return out;
}

/**
 * Passive host-side EPSS enrichment from FIRST (`https://api.first.org/data/v1/epss`).
 * Sends ONLY public CVE IDs already in `kb.db`; fail-open so offline/rate-limited syncs never fail.
 */
export async function enrichEpssScores(
  db: Database,
  fetchImpl: typeof fetch = fetch,
  maxCves = 400,
): Promise<{ updated: number; date: string }> {
  const cap = Math.max(1, Math.min(800, maxCves));
  const rows = db.query(
    `SELECT external_id, cve_ids, kev FROM kb_entries
     WHERE epss IS NULL AND (UPPER(external_id) LIKE 'CVE-%' OR UPPER(cve_ids) LIKE '%CVE-%')
     ORDER BY substr(COALESCE(NULLIF(published_at, ''), CASE WHEN UPPER(external_id) LIKE 'CVE-%' THEN substr(external_id, 5, 4) ELSE '' END), 1, 4) DESC,
              kev DESC, id DESC
     LIMIT ?`,
  ).all(cap * 2) as { external_id: string; cve_ids: string; kev: number }[];
  const seen = new Set<string>();
  const cves: string[] = [];
  for (const r of rows) {
    const raw = `${r.external_id || ""} ${r.cve_ids || ""}`.toUpperCase();
    for (const m of raw.matchAll(/\bCVE-\d{4}-\d{4,7}\b/g)) {
      const id = m[0];
      if (!seen.has(id)) {
        seen.add(id);
        cves.push(id);
        if (cves.length >= cap) break;
      }
    }
    if (cves.length >= cap) break;
  }
  if (!cves.length) return { updated: 0, date: "" };

  const updateStmt = db.prepare(
    `UPDATE kb_entries SET epss = ?, epss_date = ?
     WHERE (UPPER(external_id) = ? OR UPPER(cve_ids) LIKE ?) AND (epss IS NULL OR epss_date < ?)`,
  );
  let updated = 0;
  let latestDate = "";
  const chunkSize = 80;
  for (let i = 0; i < cves.length; i += chunkSize) {
    const batch = cves.slice(i, i + chunkSize);
    try {
      const resp = await fetchImpl(
        `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(batch.join(","))}`,
        { headers: { "User-Agent": "OpenHack-KB-Sync/1.0" }, signal: AbortSignal.timeout(15_000) },
      );
      if (!resp.ok) continue;
      const body = (await resp.json()) as { data?: { cve?: string; epss?: string | number; date?: string }[] };
      const items = Array.isArray(body.data) ? body.data : [];
      if (!items.length) continue;
      const tx = db.transaction(() => {
        for (const item of items) {
          const cveId = String(item.cve ?? "").trim().toUpperCase();
          const scoreNum = Number(item.epss);
          const dt = String(item.date ?? "").trim().slice(0, 32);
          if (!cveId || !Number.isFinite(scoreNum)) continue;
          const rounded = Math.round(scoreNum * 10000) / 10000;
          const res = updateStmt.run(rounded, dt, cveId, `%${cveId}%`, dt || "9999");
          if (res.changes > 0) updated += Number(res.changes);
          if (dt > latestDate) latestDate = dt;
        }
      });
      tx();
    } catch {
      // Fail-open: EPSS enrichment never blocks local KB sync.
    }
  }
  return { updated, date: latestDate };
}

/**
 * Optional host-side sync from NotHoly CKE 2.0 MCP (`https://api.notholy.com/mcp`).
 * Sends ONLY generic defensive/taxonomy topics (NEVER target URLs, findings, cookies, or source code).
 */
export async function fetchNotHolyCkeEntries(
  apiKey: string,
  topics: readonly string[] = DEFAULT_NOTHOLY_KB_TOPICS,
  fetchImpl: typeof fetch = fetch,
  mcpUrl = "https://api.notholy.com/mcp",
): Promise<RawKbEntry[]> {
  if (!apiKey.trim()) return [];
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    Authorization: `Bearer ${apiKey.trim()}`,
  };
  let sessionId = "";
  const rpc = async (id: number, method: string, params: Record<string, unknown>) => {
    const resp = await fetchImpl(mcpUrl, {
      method: "POST",
      headers: { ...headers, ...(sessionId ? { "Mcp-Session-Id": sessionId } : {}) },
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
      signal: AbortSignal.timeout(25_000),
    });
    const sid = resp.headers.get("mcp-session-id");
    if (sid) sessionId = sid;
    if (!resp.ok) throw new Error(`NotHoly MCP HTTP ${resp.status}`);
    const text = await resp.text();
    const jsonLine = text.trim().startsWith("{")
      ? text.trim()
      : (text.split(/\r?\n/).filter(l => l.startsWith("data:")).map(l => l.slice(5).trim()).find(l => l.startsWith("{")) ?? "{}");
    return JSON.parse(jsonLine) as { result?: Record<string, unknown>; error?: { message?: string } };
  };

  await rpc(1, "initialize", {
    protocolVersion: "2025-03-26",
    capabilities: {},
    clientInfo: { name: "openhack-kb-sync", version: "1.0.0" },
  });
  const listed = await rpc(2, "tools/list", {});
  const tools = Array.isArray(listed.result?.tools) ? (listed.result.tools as { name?: string }[]).map(t => String(t.name ?? "")) : [];
  const ckeTool = tools.find(t => t === "cke_search") ?? tools.find(t => /cke_search/i.test(t));
  const ckeRelatedTool = tools.find(t => t === "cke_related") ?? tools.find(t => /cke_related/i.test(t));
  const vulnSearchTool = tools.find(t => t === "vuln_search") ?? tools.find(t => /vuln_search/i.test(t));
  if (!ckeTool && !vulnSearchTool) return [];

  const parseMcpJsonArray = (blob: string): Record<string, unknown>[] => {
    const trimmed = blob.trim();
    const arrStart = trimmed.indexOf("[");
    const objStart = trimmed.indexOf("{");
    const start = arrStart >= 0 && (objStart < 0 || arrStart < objStart) ? arrStart : objStart;
    if (start < 0) return [];
    try {
      const parsed = JSON.parse(trimmed.slice(start)) as unknown;
      const items = Array.isArray(parsed)
        ? parsed
        : (parsed && typeof parsed === "object" && Array.isArray((parsed as { results?: unknown[] }).results)
          ? (parsed as { results: unknown[] }).results
          : [parsed]);
      return items.filter((it): it is Record<string, unknown> => Boolean(it && typeof it === "object"));
    } catch {
      return [];
    }
  };

  const entries: RawKbEntry[] = [];
  let rpcId = 3;
  if (ckeTool) {
    for (const topic of topics.slice(0, 6)) {
      const called = await rpc(rpcId++, "tools/call", { name: ckeTool, arguments: { query: topic, limit: 20 } });
      const content = Array.isArray(called.result?.content) ? (called.result.content as { text?: string }[]) : [];
      const blob = content.map(c => String(c.text ?? "")).join("\n").trim();
      if (!blob) continue;
      const items = parseMcpJsonArray(blob);
      if (items.length) {
        for (const r of items.slice(0, 20)) {
          const title = String(r.title ?? r.headingPath ?? r.name ?? r.id ?? topic).slice(0, 240);
          const summary = String(r.snippet ?? r.summary ?? r.description ?? r.content ?? "").slice(0, 1000);
          if (!summary) continue;
          const extId = String(r.id ?? r.documentId ?? createHash("sha256").update(`${topic}:${title}`).digest("hex").slice(0, 16));
          const srcObj = r.source && typeof r.source === "object" ? (r.source as { name?: string; id?: string }) : undefined;
          entries.push({
            source: "notholy_cke",
            kind: "advisory",
            external_id: extId,
            title,
            summary,
            body: [srcObj?.name ? `Source: ${srcObj.name}` : "", String(r.headingPath ?? "")].filter(Boolean).join(" · "),
            cwe_ids: String(r.cwe ?? r.cwe_id ?? ""),
            cve_ids: String(r.cve ?? r.cve_id ?? ""),
            severity: String(r.severity ?? ""),
            source_url: String(r.url ?? ""),
          });
        }
      } else {
        const extId = createHash("sha256").update(`${topic}:${blob.slice(0, 200)}`).digest("hex").slice(0, 16);
        entries.push({
          source: "notholy_cke",
          kind: "advisory",
          external_id: extId,
          title: `CKE: ${topic}`.slice(0, 240),
          summary: blob.slice(0, 1000),
        });
      }
    }
  }
  if (vulnSearchTool) {
    const queries: Record<string, unknown>[] = [
      { kev: true, min_cvss: 8.0, sort: "newest", limit: 50 },
      { min_cvss: 9.0, sort: "newest", limit: 50 },
    ];
    for (const qArgs of queries) {
      const called = await rpc(rpcId++, "tools/call", { name: vulnSearchTool, arguments: qArgs });
      const content = Array.isArray(called.result?.content) ? (called.result.content as { text?: string }[]) : [];
      const blob = content.map(c => String(c.text ?? "")).join("\n").trim();
      for (const r of parseMcpJsonArray(blob).slice(0, 50)) {
        const id = String(r.id ?? "").trim();
        if (!id) continue;
        const title = String(r.title ?? id).slice(0, 240);
        entries.push({
          source: "notholy_cke",
          kind: "cve",
          external_id: id,
          cve_ids: id.toUpperCase().startsWith("CVE-") ? id.toUpperCase() : String(r.cve ?? ""),
          cwe_ids: String(r.cwe ?? r.cwe_id ?? ""),
          title: `${id}: ${title}`.slice(0, 240),
          summary: String(r.summary ?? r.description ?? title).slice(0, 1000),
          severity: String(r.severity ?? "").toLowerCase(),
          cvss: typeof r.cvss === "number" ? r.cvss : null,
          epss: typeof r.epss === "number" ? r.epss : null,
          epss_date: String(r.epss_date ?? r.epssDate ?? ""),
          published_at: String(r.published ?? r.published_at ?? ""),
          affected_versions: String(r.affected_versions ?? r.affectedVersions ?? "").slice(0, 240),
          kev: Boolean(r.kev),
          retrieved_at: String(r.published ?? utcNow()),
          source_url: id.toUpperCase().startsWith("CVE-") ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}` : "",
        });
      }
    }
  }
  if (ckeRelatedTool && entries.length) {
    // Enrich synced generic public CVE/CWE entries with explicit graph relations returned by NotHoly CKE 2.0 `cke_related`.
    const seeds: { id: string; entry: RawKbEntry }[] = [];
    const seenSeed = new Set<string>();
    for (const ent of entries) {
      const ext = String(ent.external_id ?? "").trim().toUpperCase();
      const candidate = ext.startsWith("CVE-") || ext.startsWith("CWE-")
        ? ext
        : String(Array.isArray(ent.cve_ids) ? ent.cve_ids[0] ?? "" : ent.cve_ids ?? "").split(",")[0]?.trim().toUpperCase() ?? "";
      if (candidate && /^(?:CVE-\d{4}-\d+|CWE-\d+)$/.test(candidate) && !seenSeed.has(candidate)) {
        seenSeed.add(candidate);
        seeds.push({ id: candidate, entry: ent });
        if (seeds.length >= 6) break;
      }
    }
    for (const seed of seeds) {
      try {
        const called = await rpc(rpcId++, "tools/call", { name: ckeRelatedTool, arguments: { id: seed.id } });
        const content = Array.isArray(called.result?.content) ? (called.result.content as { text?: string }[]) : [];
        const blob = content.map(c => String(c.text ?? "")).join("\n").trim();
        if (!blob) continue;
        const relEdges: KbRelationEdge[] = [...(seed.entry.relations ?? [])];
        for (const obj of parseMcpJsonArray(blob)) {
          const pushList = (vals: unknown, prefix: string, relation: string, srcOverride?: string) => {
            const arr = Array.isArray(vals) ? vals : [];
            for (const item of arr) {
              const rawId = typeof item === "string"
                ? item
                : String((item as Record<string, unknown>)?.id ?? (item as Record<string, unknown>)?.external_id ?? "");
              const norm = rawId.trim().toUpperCase();
              if (!norm) continue;
              const dst = norm.includes(":") ? norm.toLowerCase() : `${prefix}:${norm}`;
              relEdges.push({ src_id: srcOverride, dst_id: dst, relation, source: "notholy_cke" });
            }
          };
          const seedNode = seed.id.startsWith("CWE-") ? `cwe:${seed.id}` : `notholy_cke:${seed.id}`;
          pushList(obj.cwes ?? obj.weaknesses, "cwe", "has_weakness", seedNode);
          pushList(obj.capecs ?? obj.attack_patterns, "capec", "enables_attack_pattern", seed.id.startsWith("CWE-") ? `cwe:${seed.id}` : undefined);
          pushList(obj.attack ?? obj.attack_techniques ?? obj.techniques, "attack", "maps_to_attack");
          pushList(obj.wstg ?? obj.wstg_checks, "wstg", "tested_by_wstg");
          if (Array.isArray(obj.edges ?? obj.relations)) {
            for (const e of (obj.edges ?? obj.relations) as Record<string, unknown>[]) {
              const src = String(e.src_id ?? e.source_id ?? e.from ?? "").trim();
              const dst = String(e.dst_id ?? e.target_id ?? e.to ?? "").trim();
              const rel = String(e.relation ?? e.type ?? "").trim();
              if (src && dst && rel) relEdges.push({ src_id: src, dst_id: dst, relation: rel, source: "notholy_cke" });
            }
          }
        }
        if (relEdges.length) seed.entry.relations = relEdges;
      } catch {
        // Non-fatal: partial enrichment never blocks KB sync.
      }
    }
  }
  return entries;
}

export async function syncKb(
  dbPath: string,
  options: {
    knowledgeDataDir: string;
    sources?: string[];
    notholyApiKey?: string;
    githubToken?: string;
    topics?: string[];
    fetchImpl?: typeof fetch;
  },
): Promise<SyncSourceResult[]> {
  const db = openKb(dbPath);
  const fetchImpl = options.fetchImpl ?? fetch;
  const requested = new Set((options.sources ?? ["bundled", "cisa_kev", "ghsa", "osv"]).map(s => s.trim().toLowerCase()));
  const results: SyncSourceResult[] = [];
  try {
    if (requested.has("bundled") || requested.has("all")) {
      results.push(...seedBundledKb(db, options.knowledgeDataDir));
    }
    const runExternal = async (name: string, loader: () => Promise<RawKbEntry[]>) => {
      try {
        const rows = await loader();
        results.push(stageAndPromote(db, name, rows));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const now = utcNow();
        db.prepare(
          "INSERT INTO kb_sync_log (source, status, accepted, rejected, ignored, sha256, detail, scanned_at) VALUES (?, ?, 0, 0, 0, '', ?, ?)",
        ).run(name, "fetch_error", msg.slice(0, 240), now);
        results.push({ source: name, status: "fetch_error", accepted: 0, rejected: 0, ignored: 0, sha256: "", detail: msg.slice(0, 240), scanned_at: now });
      }
    };
    if (requested.has("cisa_kev") || requested.has("all")) {
      await runExternal("cisa_kev", () => fetchCisaKevEntries(fetchImpl));
    }
    if (requested.has("ghsa") || requested.has("all")) {
      await runExternal("ghsa", () => fetchGhsaEntries(fetchImpl, options.githubToken ?? process.env.GITHUB_TOKEN ?? ""));
    }
    if (requested.has("osv") || requested.has("all")) {
      await runExternal("osv", () => fetchOsvEntries(fetchImpl));
    }
    if (requested.has("cisa_kev") || requested.has("ghsa") || requested.has("osv") || requested.has("epss") || requested.has("all")) {
      await enrichEpssScores(db, fetchImpl);
    }
    if (requested.has("notholy") || requested.has("notholy_cke")) {
      if (options.notholyApiKey?.trim()) {
        await runExternal("notholy_cke", () =>
          fetchNotHolyCkeEntries(options.notholyApiKey!, options.topics?.length ? options.topics : DEFAULT_NOTHOLY_KB_TOPICS, fetchImpl),
        );
      } else {
        results.push({ source: "notholy_cke", status: "skipped", accepted: 0, rejected: 0, ignored: 0, sha256: "", detail: "No NotHoly API key configured", scanned_at: utcNow() });
      }
    }
  } finally {
    db.close();
  }
  return results;
}

export function searchKb(
  dbPath: string,
  query: string,
  options: { source?: string; domain?: string; cwe?: string; limit?: number } = {},
): KbSearchResult[] {
  if (!existsSync(dbPath)) return [];
  const db = openKb(dbPath, { readonly: true });
  try {
    const cap = Math.max(1, Math.min(25, options.limit ?? 8));
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (options.source?.trim()) { where.push("e.source = ?"); params.push(options.source.trim().toLowerCase()); }
    if (options.domain?.trim()) { where.push("e.domain = ?"); params.push(options.domain.trim().toLowerCase()); }
    if (options.cwe?.trim()) { where.push("UPPER(e.cwe_ids) LIKE ?"); params.push(`%${options.cwe.trim().toUpperCase()}%`); }

    const tokens = (query.match(/[A-Za-z0-9_.-]{2,40}/g) ?? []).filter(t => !["AND", "OR", "NOT", "NEAR"].includes(t.toUpperCase())).slice(0, 10);
    const ftsExpr = tokens.map(t => `"${t.replaceAll('"', "")}"`).join(" OR ");
    let rows: Record<string, unknown>[] = [];
    if (ftsExpr) {
      const sql = `SELECT e.*, bm25(kb_fts) AS rank FROM kb_fts f JOIN kb_entries e ON e.id = f.entry_id WHERE kb_fts MATCH ? ${where.length ? `AND ${where.join(" AND ")}` : ""} ORDER BY e.kev DESC, rank ASC LIMIT ?`;
      try {
        rows = db.prepare(sql).all(ftsExpr, ...params, cap) as Record<string, unknown>[];
      } catch {
        rows = [];
      }
    }
    if (!rows.length) {
      const fbWhere = [...where];
      const fbParams = [...params];
      if (query.trim()) {
        const needle = `%${query.trim().toLowerCase()}%`;
        fbWhere.push("(LOWER(e.external_id) LIKE ? OR LOWER(e.title) LIKE ? OR LOWER(e.summary) LIKE ? OR LOWER(e.cwe_ids) LIKE ? OR LOWER(e.cve_ids) LIKE ?)");
        fbParams.push(needle, needle, needle, needle, needle);
      }
      const sql = `SELECT e.* FROM kb_entries e ${fbWhere.length ? `WHERE ${fbWhere.join(" AND ")}` : ""} ORDER BY e.kev DESC, COALESCE(e.cvss, 0) DESC, e.id ASC LIMIT ?`;
      rows = db.prepare(sql).all(...fbParams, cap) as Record<string, unknown>[];
    }
    return rows.map((r) => ({
      source: String(r.source ?? ""),
      id: String(r.external_id ?? ""),
      title: String(r.title ?? ""),
      description: String(r.summary ?? "").slice(0, 360),
      ...(r.cwe_ids ? { cwe: String(r.cwe_ids) } : {}),
      ...(r.cve_ids ? { cve: String(r.cve_ids) } : {}),
      ...(r.domain ? { domain: String(r.domain) } : {}),
      ...(r.package_name ? { package: String(r.package_name) } : {}),
      ...(r.affected_versions ? { affected_versions: String(r.affected_versions) } : {}),
      ...(r.severity ? { severity: String(r.severity) } : {}),
      ...(typeof r.cvss === "number" ? { cvss: r.cvss } : {}),
      ...(r.kev ? { kev: true } : {}),
      ...(r.source_url ? { url: String(r.source_url) } : {}),
    }));
  } finally {
    db.close();
  }
}

export function kbStats(dbPath: string): {
  exists: boolean;
  path: string;
  totalEntries: number;
  bySource: Record<string, number>;
  kevCount: number;
  cveCount: number;
  stagingPending: number;
  relationCount: number;
  recentSyncs: Record<string, unknown>[];
} {
  if (!existsSync(dbPath)) {
    return { exists: false, path: dbPath, totalEntries: 0, bySource: {}, kevCount: 0, cveCount: 0, stagingPending: 0, relationCount: 0, recentSyncs: [] };
  }
  const db = openKb(dbPath, { readonly: true });
  try {
    const srcRows = db.prepare("SELECT source, COUNT(*) AS cnt FROM kb_entries GROUP BY source ORDER BY source").all() as { source: string; cnt: number }[];
    const bySource = Object.fromEntries(srcRows.map(r => [r.source, Number(r.cnt)]));
    const totalEntries = Object.values(bySource).reduce((a, b) => a + b, 0);
    const kevCount = Number((db.prepare("SELECT COUNT(*) AS cnt FROM kb_entries WHERE kev = 1").get() as { cnt: number } | null)?.cnt ?? 0);
    const cveCount = Number((db.prepare("SELECT COUNT(*) AS cnt FROM kb_entries WHERE cve_ids != ''").get() as { cnt: number } | null)?.cnt ?? 0);
    const stagingPending = Number((db.prepare("SELECT COUNT(*) AS cnt FROM kb_staging").get() as { cnt: number } | null)?.cnt ?? 0);
    let relationCount = 0;
    try {
      relationCount = Number((db.prepare("SELECT COUNT(*) AS cnt FROM kb_relations").get() as { cnt: number } | null)?.cnt ?? 0);
    } catch {
      relationCount = 0;
    }
    const recentSyncs = db.prepare("SELECT source, status, accepted, rejected, ignored, sha256, scanned_at FROM kb_sync_log ORDER BY id DESC LIMIT 12").all() as Record<string, unknown>[];
    return { exists: true, path: dbPath, totalEntries, bySource, kevCount, cveCount, stagingPending, relationCount, recentSyncs };
  } finally {
    db.close();
  }
}
