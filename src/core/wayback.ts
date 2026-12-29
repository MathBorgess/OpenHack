/**
 * Host-side passive Wayback Machine CDX & historical JS snapshot fetcher.
 *
 * Implements the Internet Archive Wayback CDX API (`wayback-cdx-server`) and historical
 * JS snapshot collection (`wayback-diff` style) strictly as read-only GET queries carrying
 * ONLY the public in-scope target hostname — never credentials, cookies, findings, source
 * code, or `X-OpenHack-Engagement`.
 *
 * Opt-in only (`engagement.hunting.waybackDiff === true`), fail-open on timeout/offline,
 * and written read-only into `/in/wayback-snapshots.json` for engine-side temporal diffing.
 */

export interface WaybackUrlRecord {
  timestamp: string;
  original: string;
  path: string;
  mimetype: string;
  statuscode: string;
  digest: string;
  length: number;
}

export interface WaybackJsSnapshot {
  path: string;
  original: string;
  timestamp: string;
  digest: string;
  previousTimestamp?: string;
  previousDigest?: string;
  content: string;
  previousContent?: string;
}

export interface WaybackPreFetchResult {
  ok: boolean;
  host: string;
  fetchedAt: string;
  urls: WaybackUrlRecord[];
  jsSnapshots: WaybackJsSnapshot[];
  error?: string;
}

const JS_EXT_RE = /\.(?:m?js|cjs)(?:$|\?)/i;
const MAX_JS_SNAPSHOTS = 6;
const MAX_JS_BYTES = 262_144;

function normalizePath(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return parsed.pathname || "/";
  } catch {
    return rawUrl.startsWith("/") ? rawUrl.split("?")[0]! : "/";
  }
}

export function isPublicWaybackHost(host: string): boolean {
  const clean = (host || "").trim().toLowerCase().replace(/:\d+$/, "");
  if (!clean || !clean.includes(".")) return false;
  if (clean === "localhost" || clean.endsWith(".localhost") || clean.endsWith(".local") || clean.endsWith(".internal") || clean.endsWith(".lan")) {
    return false;
  }
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(clean) || clean.includes(":")) return false;
  return true;
}

export async function fetchWaybackDiffSeeds(
  host: string,
  options: {
    fetchImpl?: typeof fetch;
    limit?: number;
    maxJsSnapshots?: number;
    timeoutMs?: number;
  } = {},
): Promise<WaybackPreFetchResult> {
  const fetchedAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const cleanHost = (host || "").trim().toLowerCase().replace(/:\d+$/, "");
  if (!isPublicWaybackHost(cleanHost)) {
    return { ok: false, host: cleanHost, fetchedAt, urls: [], jsSnapshots: [], error: "non-public host skipped" };
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const limit = Math.max(20, Math.min(400, options.limit ?? 220));
  const maxJs = Math.max(0, Math.min(MAX_JS_SNAPSHOTS, options.maxJsSnapshots ?? 5));
  const timeoutMs = Math.max(3_000, Math.min(25_000, options.timeoutMs ?? 15_000));

  const cdxUrl =
    `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(`${cleanHost}/*`)}` +
    `&output=json&collapse=digest&fl=timestamp,original,mimetype,statuscode,digest,length` +
    `&filter=statuscode:200&limit=${limit}`;

  let rows: unknown[];
  try {
    const resp = await fetchImpl(cdxUrl, {
      method: "GET",
      headers: { "User-Agent": "OpenHack-Wayback-Diff/1.0", Accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!resp.ok) {
      return { ok: false, host: cleanHost, fetchedAt, urls: [], jsSnapshots: [], error: `Wayback CDX HTTP ${resp.status}` };
    }
    const parsed = (await resp.json()) as unknown;
    if (!Array.isArray(parsed) || parsed.length < 2) {
      return { ok: true, host: cleanHost, fetchedAt, urls: [], jsSnapshots: [] };
    }
    rows = parsed.slice(1);
  } catch (err) {
    return {
      ok: false,
      host: cleanHost,
      fetchedAt,
      urls: [],
      jsSnapshots: [],
      error: err instanceof Error ? err.message.slice(0, 180) : "Wayback CDX lookup failed",
    };
  }

  const urls: WaybackUrlRecord[] = [];
  const seenUrlKey = new Set<string>();
  const jsByPath = new Map<string, WaybackUrlRecord[]>();

  for (const row of rows) {
    if (!Array.isArray(row) || row.length < 6) continue;
    const timestamp = String(row[0] ?? "").trim();
    const original = String(row[1] ?? "").trim();
    const mimetype = String(row[2] ?? "").trim().toLowerCase();
    const statuscode = String(row[3] ?? "").trim();
    const digest = String(row[4] ?? "").trim();
    const length = Number(row[5] ?? 0) || 0;
    if (!timestamp || !original) continue;
    const path = normalizePath(original);
    const rec: WaybackUrlRecord = { timestamp, original, path, mimetype, statuscode, digest, length };
    const key = `${path}::${digest}`;
    if (!seenUrlKey.has(key)) {
      seenUrlKey.add(key);
      urls.push(rec);
    }
    if (JS_EXT_RE.test(path) || mimetype.includes("javascript")) {
      const list = jsByPath.get(path) ?? [];
      if (!list.some((item) => item.digest === digest)) {
        list.push(rec);
        jsByPath.set(path, list);
      }
    }
  }

  // Prioritize JS paths that have >= 2 distinct historical digests (wayback-diff signal), then newest bundles.
  const jsCandidates = [...jsByPath.entries()]
    .map(([path, versions]) => {
      const sorted = [...versions].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
      return { path, versions: sorted };
    })
    .sort((a, b) => (b.versions.length - a.versions.length) || b.versions.at(-1)!.timestamp.localeCompare(a.versions.at(-1)!.timestamp))
    .slice(0, maxJs);

  const fetchSnapshotBody = async (rec: WaybackUrlRecord): Promise<string> => {
    try {
      const snapUrl = `https://web.archive.org/web/${encodeURIComponent(rec.timestamp)}id_/${rec.original}`;
      const resp = await fetchImpl(snapUrl, {
        method: "GET",
        headers: { "User-Agent": "OpenHack-Wayback-Diff/1.0" },
        signal: AbortSignal.timeout(Math.min(8_000, timeoutMs)),
      });
      if (!resp.ok) return "";
      const txt = await resp.text();
      return txt.slice(0, MAX_JS_BYTES);
    } catch {
      return "";
    }
  };

  const jsSnapshots: WaybackJsSnapshot[] = [];
  for (const item of jsCandidates) {
    const latest = item.versions.at(-1)!;
    const prev = item.versions.length >= 2 ? item.versions[0] : undefined;
    const content = await fetchSnapshotBody(latest);
    if (!content) continue;
    const previousContent = prev ? await fetchSnapshotBody(prev) : undefined;
    jsSnapshots.push({
      path: item.path,
      original: latest.original,
      timestamp: latest.timestamp,
      digest: latest.digest,
      ...(prev ? { previousTimestamp: prev.timestamp, previousDigest: prev.digest } : {}),
      content,
      ...(previousContent ? { previousContent } : {}),
    });
  }

  return { ok: true, host: cleanHost, fetchedAt, urls: urls.slice(0, 220), jsSnapshots };
}
