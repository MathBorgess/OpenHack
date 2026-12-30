/**
 * Host-side passive historical URL & JS snapshot fetcher (Wayback CDX + urlscan.io fallback + local cache).
 *
 * Implements the Internet Archive Wayback CDX API (`wayback-cdx-server`) and historical
 * JS snapshot collection (`wayback-diff` style), with automatic fallback/supplement from
 * urlscan.io's unauthenticated public search index and a local per-host disk cache so
 * Archive.org 429/timeout spikes never blind a run to legacy API versions and endpoints.
 *
 * Strictly read-only GET queries carrying ONLY public in-scope target hostnames — never
 * credentials, cookies, findings, source code, or `X-OpenHack-Engagement`.
 *
 * Opt-in only (`engagement.hunting.waybackDiff === true`), fail-open on timeout/offline,
 * and written read-only into `/in/wayback-snapshots.json` for engine-side temporal diffing.
 */

import { mkdir, readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";

export interface WaybackUrlRecord {
  timestamp: string;
  original: string;
  host?: string;
  path: string;
  mimetype: string;
  statuscode: string;
  digest: string;
  length: number;
  source?: "wayback" | "urlscan" | "cache";
}

export interface WaybackJsSnapshot {
  path: string;
  host?: string;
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
  hosts?: string[];
  sources?: string[];
  fetchedAt: string;
  urls: WaybackUrlRecord[];
  jsSnapshots: WaybackJsSnapshot[];
  warnings?: string[];
  error?: string;
}

export interface WaybackFetchOptions {
  fetchImpl?: typeof fetch;
  limit?: number;
  maxJsSnapshots?: number;
  timeoutMs?: number;
  cacheDir?: string;
  cacheTtlMs?: number;
  enableUrlscanFallback?: boolean;
  skipWayback?: boolean;
}

const JS_EXT_RE = /\.(?:m?js|cjs)(?:$|\?)/i;
const STATIC_ASSET_RE = /\.(?:png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|css|mp4|webm|mp3|pdf)(?:$|\?)/i;
const API_HINT_RE = /(?:^|\/)(?:api|v\d+(?:\.\d+)?|graphql|gql|oauth|oidc|auth|internal|legacy|beta|admin|swagger|openapi|rpc|rest|self-service|users?|matches|messages|profile|billing|checkout|payment|webhook)(?:\/|$|\?)/i;
const MAX_JS_SNAPSHOTS = 6;
const MAX_JS_BYTES = 262_144;
const DEFAULT_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const USER_AGENT = "OpenHack-Wayback-Diff/1.1";

function normalizePath(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return parsed.pathname || "/";
  } catch {
    return rawUrl.startsWith("/") ? rawUrl.split("?")[0]! : "/";
  }
}

function extractHost(rawUrl: string, fallbackHost: string): string {
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return fallbackHost;
  }
}

function hostMatchesBase(candidateHost: string, baseHost: string): boolean {
  const c = candidateHost.trim().toLowerCase().replace(/:\d+$/, "");
  const b = baseHost.trim().toLowerCase().replace(/:\d+$/, "");
  if (!c || !b) return false;
  return c === b || c.endsWith(`.${b}`);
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

/**
 * Extract unique public in-scope hostnames from `targetUrl` + `scope`, prioritizing API/app
 * subdomains alongside the primary target host so historical API versions (e.g. `api.*`) are covered.
 */
export function collectWaybackHosts(
  targetUrl: string,
  scope: readonly string[] = [],
  maxHosts = 5,
): string[] {
  const seen = new Set<string>();
  const apiHosts: string[] = [];
  const primaryHosts: string[] = [];
  const otherHosts: string[] = [];

  let targetHost = "";
  try {
    targetHost = new URL(targetUrl).hostname.toLowerCase();
  } catch {
    targetHost = (targetUrl || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0]!.replace(/:\d+$/, "");
  }

  const add = (raw: string, isTarget = false) => {
    let cleaned = (raw || "").trim().toLowerCase();
    if (!cleaned) return;
    if (cleaned.includes("://")) {
      try {
        cleaned = new URL(cleaned).hostname.toLowerCase();
      } catch {
        return;
      }
    }
    cleaned = cleaned.replace(/^\*\./, "").split("/")[0]!.replace(/:\d+$/, "").replace(/\.$/, "");
    if (!isPublicWaybackHost(cleaned) || seen.has(cleaned)) return;
    seen.add(cleaned);
    if (isTarget) {
      primaryHosts.push(cleaned);
    } else if (/^(?:api|gateway|gw|backend|app|data|auth|sso|graphql|v\d+|mobile|edge)[.-]/.test(cleaned)) {
      apiHosts.push(cleaned);
    } else {
      otherHosts.push(cleaned);
    }
  };

  add(targetHost, true);
  for (const item of scope) add(item, false);

  // API subdomains first (richest legacy /v1, /v2, /v3 signal), then primary host (JS bundles), then remaining scope hosts.
  return [...apiHosts, ...primaryHosts, ...otherHosts].slice(0, Math.max(1, Math.min(8, maxHosts)));
}

function recordScore(rec: WaybackUrlRecord): number {
  let score = 0;
  if (API_HINT_RE.test(rec.path)) score += 60;
  if (/\/v[0-9]+(?:\.[0-9]+)?(?:\/|$)/i.test(rec.path)) score += 40;
  if (rec.host && /^(?:api|gateway|backend|data|auth|graphql)[.-]/i.test(rec.host)) score += 30;
  if (JS_EXT_RE.test(rec.path) || rec.mimetype.includes("javascript")) score += 25;
  if (rec.mimetype.includes("json")) score += 20;
  if (rec.statuscode === "200") score += 10;
  else if (rec.statuscode === "401" || rec.statuscode === "403" || rec.statuscode === "405") score += 15;
  return score;
}

function safeCacheFile(cacheDir: string, host: string): string {
  const slug = host.toLowerCase().replace(/[^a-z0-9.-]+/g, "_").slice(0, 120);
  return join(cacheDir, `${slug}.json`);
}

async function readHostCache(cacheDir: string, host: string, ttlMs: number): Promise<WaybackPreFetchResult | null> {
  try {
    const file = safeCacheFile(cacheDir, host);
    const info = await stat(file);
    if (Date.now() - info.mtimeMs > ttlMs) return null;
    const raw = await readFile(file, "utf8");
    const parsed = JSON.parse(raw) as WaybackPreFetchResult;
    if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.urls)) return null;
    return {
      ...parsed,
      ok: true,
      sources: ["cache"],
      urls: parsed.urls.map((u) => ({ ...u, source: u.source ?? "cache" })),
      jsSnapshots: Array.isArray(parsed.jsSnapshots) ? parsed.jsSnapshots : [],
    };
  } catch {
    return null;
  }
}

async function writeHostCache(cacheDir: string, host: string, data: WaybackPreFetchResult): Promise<void> {
  try {
    await mkdir(cacheDir, { recursive: true, mode: 0o700 });
    const file = safeCacheFile(cacheDir, host);
    await writeFile(file, JSON.stringify(data), { mode: 0o600 });
  } catch {
    // Best-effort cache; never fail the run.
  }
}

async function fetchCdxRows(
  fetchImpl: typeof fetch,
  url: string,
  timeoutMs: number,
): Promise<{ ok: boolean; status: number; rows: unknown[]; error?: string }> {
  try {
    const resp = await fetchImpl(url, {
      method: "GET",
      headers: { "User-Agent": USER_AGENT, Accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!resp.ok) {
      return { ok: false, status: resp.status, rows: [], error: `Wayback CDX HTTP ${resp.status}` };
    }
    const parsed = (await resp.json()) as unknown;
    if (!Array.isArray(parsed) || parsed.length < 2) {
      return { ok: true, status: resp.status, rows: [] };
    }
    return { ok: true, status: resp.status, rows: parsed.slice(1) };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      rows: [],
      error: err instanceof Error ? err.message.slice(0, 180) : "Wayback CDX lookup failed",
    };
  }
}

async function fetchUrlscanHistory(
  fetchImpl: typeof fetch,
  cleanHost: string,
  timeoutMs: number,
): Promise<{ ok: boolean; urls: WaybackUrlRecord[]; error?: string }> {
  const searchUrl = `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(`domain:${cleanHost}`)}&size=100`;
  try {
    const resp = await fetchImpl(searchUrl, {
      method: "GET",
      headers: { "User-Agent": USER_AGENT, Accept: "application/json" },
      signal: AbortSignal.timeout(Math.min(10_000, timeoutMs)),
    });
    if (!resp.ok) {
      return { ok: false, urls: [], error: `urlscan HTTP ${resp.status}` };
    }
    const parsed = (await resp.json()) as { results?: Array<Record<string, unknown>> };
    const results = Array.isArray(parsed?.results) ? parsed.results : [];
    const urls: WaybackUrlRecord[] = [];
    const seen = new Set<string>();
    for (const item of results) {
      const task = (item?.task && typeof item.task === "object" ? item.task : {}) as Record<string, unknown>;
      const page = (item?.page && typeof item.page === "object" ? item.page : {}) as Record<string, unknown>;
      const rawTime = String(task.time ?? "").replace(/[^0-9]/g, "").slice(0, 14) || "00000000000000";
      const status = String(page.status ?? "200").trim();
      const mime = String(page.mimeType ?? "").trim().toLowerCase();
      for (const rawUrl of [String(page.url ?? "").trim(), String(task.url ?? "").trim()]) {
        if (!rawUrl || !rawUrl.startsWith("http")) continue;
        const h = extractHost(rawUrl, "");
        if (!hostMatchesBase(h, cleanHost)) continue;
        const path = normalizePath(rawUrl);
        if (STATIC_ASSET_RE.test(path)) continue;
        const key = `${h}${path}`;
        if (seen.has(key)) continue;
        seen.add(key);
        urls.push({
          timestamp: rawTime,
          original: rawUrl,
          host: h,
          path,
          mimetype: mime || (JS_EXT_RE.test(path) ? "application/javascript" : "text/html"),
          statuscode: status || "200",
          digest: `urlscan:${key}`,
          length: 0,
          source: "urlscan",
        });
      }
    }
    return { ok: true, urls };
  } catch (err) {
    return {
      ok: false,
      urls: [],
      error: err instanceof Error ? err.message.slice(0, 160) : "urlscan lookup failed",
    };
  }
}

export async function fetchWaybackDiffSeeds(
  host: string,
  options: WaybackFetchOptions = {},
): Promise<WaybackPreFetchResult> {
  const fetchedAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const cleanHost = (host || "").trim().toLowerCase().replace(/:\d+$/, "");
  if (!isPublicWaybackHost(cleanHost)) {
    return { ok: false, host: cleanHost, fetchedAt, urls: [], jsSnapshots: [], error: "non-public host skipped" };
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const limit = Math.max(20, Math.min(400, options.limit ?? 220));
  const maxJs = Math.max(0, Math.min(MAX_JS_SNAPSHOTS, options.maxJsSnapshots ?? 5));
  const timeoutMs = Math.max(3_000, Math.min(25_000, options.timeoutMs ?? 12_000));
  const currentYear = new Date().getUTCFullYear();
  const fromYear = Math.max(2018, currentYear - 3);
  const warnings: string[] = [];
  const sourcesUsed: string[] = [];

  // Pass 1: Fast URL inventory using `collapse=urlkey` and keeping 2xx/3xx/401/403/405 API captures
  // (historical API endpoints commonly return 401/403/405 to unauthenticated crawlers).
  const cdxBase =
    `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(`${cleanHost}/*`)}` +
    `&output=json&fl=timestamp,original,mimetype,statuscode,digest,length`;
  const primaryCdxUrl =
    `${cdxBase}&collapse=urlkey&from=${fromYear}&filter=!statuscode:404&filter=!statuscode:5..&limit=${limit}`;

  let primary = options.skipWayback
    ? { ok: false, status: 429, rows: [] as unknown[], error: "Wayback CDX skipped (rate-limited/timed out on sibling host)" }
    : await fetchCdxRows(fetchImpl, primaryCdxUrl, timeoutMs);
  if (!options.skipWayback && !primary.ok && primary.status === 503) {
    // Retry once on transient HTTP 503 only (never aggravate 429 or double-wait on timeout).
    const retryUrl =
      `${cdxBase}&collapse=urlkey&from=${Math.max(2020, currentYear - 1)}&filter=!statuscode:404&filter=!statuscode:5..&limit=${Math.min(100, limit)}`;
    const retry = await fetchCdxRows(fetchImpl, retryUrl, Math.min(10_000, timeoutMs));
    if (retry.ok) primary = retry;
  }

  const urls: WaybackUrlRecord[] = [];
  const seenUrlKey = new Set<string>();
  const jsByPath = new Map<string, WaybackUrlRecord[]>();

  const ingestCdxRows = (rows: unknown[]) => {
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
      if (STATIC_ASSET_RE.test(path)) continue;
      const recHost = extractHost(original, cleanHost);
      const rec: WaybackUrlRecord = {
        timestamp,
        original,
        host: recHost,
        path,
        mimetype,
        statuscode,
        digest,
        length,
        source: "wayback",
      };
      const key = `${recHost}${path}::${digest}`;
      if (!seenUrlKey.has(key)) {
        seenUrlKey.add(key);
        urls.push(rec);
      }
      if (JS_EXT_RE.test(path) || mimetype.includes("javascript")) {
        const jsKey = `${recHost}${path}`;
        const list = jsByPath.get(jsKey) ?? [];
        if (!list.some((item) => item.digest === digest)) {
          list.push(rec);
          jsByPath.set(jsKey, list);
        }
      }
    }
  };

  if (primary.ok) {
    sourcesUsed.push("wayback");
    ingestCdxRows(primary.rows);
    // Pass 2: Targeted JS-only digest query when Pass 1 succeeded (for wayback-diff across bundle revisions)
    const multiDigestJsCount = [...jsByPath.values()].filter((v) => v.length >= 2).length;
    if (maxJs > 0 && multiDigestJsCount < 2 && primary.rows.length > 0) {
      const jsCdxUrl =
        `${cdxBase}&collapse=digest&from=${Math.max(2020, currentYear - 2)}&filter=statuscode:200&filter=mimetype:.*javascript.*&limit=60`;
      const jsRes = await fetchCdxRows(fetchImpl, jsCdxUrl, Math.min(12_000, timeoutMs));
      if (jsRes.ok) ingestCdxRows(jsRes.rows);
    }
  } else if (primary.error) {
    warnings.push(`${cleanHost}: ${primary.error}`);
  }

  // Fallback/supplement via urlscan.io when Wayback failed or returned sparse URLs
  const useUrlscan = options.enableUrlscanFallback ?? true;
  if (useUrlscan && (!primary.ok || urls.length < 25)) {
    const us = await fetchUrlscanHistory(fetchImpl, cleanHost, timeoutMs);
    if (us.ok && us.urls.length > 0) {
      if (!sourcesUsed.includes("urlscan")) sourcesUsed.push("urlscan");
      for (const rec of us.urls) {
        const key = `${rec.host ?? cleanHost}${rec.path}::${rec.digest}`;
        if (!seenUrlKey.has(key)) {
          seenUrlKey.add(key);
          urls.push(rec);
        }
      }
    } else if (!us.ok && us.error && !primary.ok) {
      warnings.push(`${cleanHost}: ${us.error}`);
    }
  }

  // Fetch up to `maxJs` historical JS snapshots (only for wayback records with real digests)
  const jsCandidates = [...jsByPath.values()]
    .map((versions) => {
      const sorted = [...versions].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
      return { path: sorted[0]!.path, host: sorted[0]!.host, versions: sorted };
    })
    .sort((a, b) => (b.versions.length - a.versions.length) || b.versions.at(-1)!.timestamp.localeCompare(a.versions.at(-1)!.timestamp))
    .slice(0, maxJs);

  const fetchSnapshotBody = async (rec: WaybackUrlRecord): Promise<string> => {
    try {
      const snapUrl = `https://web.archive.org/web/${encodeURIComponent(rec.timestamp)}id_/${rec.original}`;
      const resp = await fetchImpl(snapUrl, {
        method: "GET",
        headers: { "User-Agent": USER_AGENT },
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
  if (primary.ok && jsCandidates.length > 0) {
    for (const item of jsCandidates) {
      const latest = item.versions.at(-1)!;
      const prev = item.versions.length >= 2 ? item.versions[0] : undefined;
      const content = await fetchSnapshotBody(latest);
      if (!content) continue;
      const previousContent = prev ? await fetchSnapshotBody(prev) : undefined;
      jsSnapshots.push({
        path: item.path,
        ...(item.host ? { host: item.host } : {}),
        original: latest.original,
        timestamp: latest.timestamp,
        digest: latest.digest,
        ...(prev ? { previousTimestamp: prev.timestamp, previousDigest: prev.digest } : {}),
        content,
        ...(previousContent ? { previousContent } : {}),
      });
    }
  }

  // Prioritize API / versioned / JS paths before slicing to limit
  urls.sort((a, b) => recordScore(b) - recordScore(a) || b.timestamp.localeCompare(a.timestamp));
  const boundedUrls = urls.slice(0, limit);

  if (boundedUrls.length > 0 || jsSnapshots.length > 0) {
    const result: WaybackPreFetchResult = {
      ok: true,
      host: cleanHost,
      hosts: [cleanHost],
      sources: sourcesUsed,
      fetchedAt,
      urls: boundedUrls,
      jsSnapshots,
      ...(warnings.length ? { warnings } : {}),
    };
    if (options.cacheDir) {
      await writeHostCache(options.cacheDir, cleanHost, result);
    }
    return result;
  }

  // If live archive APIs failed/rate-limited, serve fresh local disk cache if available
  if (options.cacheDir) {
    const cached = await readHostCache(options.cacheDir, cleanHost, options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS);
    if (cached && (cached.urls.length > 0 || cached.jsSnapshots.length > 0)) {
      return {
        ...cached,
        warnings: [...warnings, "served from local passive archive cache"],
      };
    }
  }

  if (primary.ok) {
    return {
      ok: true,
      host: cleanHost,
      hosts: [cleanHost],
      sources: sourcesUsed,
      fetchedAt,
      urls: [],
      jsSnapshots: [],
      ...(warnings.length ? { warnings } : {}),
    };
  }

  return {
    ok: false,
    host: cleanHost,
    hosts: [cleanHost],
    sources: sourcesUsed,
    fetchedAt,
    urls: [],
    jsSnapshots: [],
    ...(warnings.length ? { warnings } : {}),
    error: warnings[0] ?? primary.error ?? "Wayback CDX lookup failed",
  };
}

/**
 * Fetch and merge passive historical URLs & JS snapshots across multiple in-scope hosts
 * (e.g. `api.gotinder.com` + `tinder.com`) with polite concurrency (2 at a time).
 */
export async function fetchWaybackDiffSeedsMulti(
  hosts: readonly string[],
  options: WaybackFetchOptions = {},
): Promise<WaybackPreFetchResult> {
  const fetchedAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const cleanHosts = [...new Set(hosts.map((h) => (h || "").trim().toLowerCase().replace(/:\d+$/, "")).filter(isPublicWaybackHost))].slice(0, 5);
  if (cleanHosts.length === 0) {
    return { ok: false, host: "", hosts: [], sources: [], fetchedAt, urls: [], jsSnapshots: [], error: "no public in-scope hosts" };
  }
  if (cleanHosts.length === 1) {
    return fetchWaybackDiffSeeds(cleanHosts[0]!, options);
  }

  const perHostLimit = Math.max(60, Math.min(200, Math.floor((options.limit ?? 320) / cleanHosts.length) + 40));
  const perHostJs = Math.max(1, Math.min(3, Math.ceil((options.maxJsSnapshots ?? 5) / cleanHosts.length)));
  const results: WaybackPreFetchResult[] = [];

  let waybackTripped = Boolean(options.skipWayback);
  for (let i = 0; i < cleanHosts.length; i += 2) {
    const batch = cleanHosts.slice(i, i + 2);
    const settled = await Promise.all(
      batch.map((h) =>
        fetchWaybackDiffSeeds(h, {
          ...options,
          limit: perHostLimit,
          maxJsSnapshots: perHostJs,
          skipWayback: waybackTripped,
        }),
      ),
    );
    results.push(...settled);
    if (!waybackTripped && settled.every((r) => !(r.sources ?? []).includes("wayback")) &&
        settled.some((r) => (r.warnings ?? []).some((w) => /timed out|429/i.test(w)) || /timed out|429/i.test(r.error ?? ""))) {
      waybackTripped = true;
    }
  }

  const mergedUrls: WaybackUrlRecord[] = [];
  const seenUrl = new Set<string>();
  const mergedJs: WaybackJsSnapshot[] = [];
  const seenJs = new Set<string>();
  const sources = new Set<string>();
  const warnings: string[] = [];

  for (const r of results) {
    for (const s of r.sources ?? []) sources.add(s);
    for (const w of r.warnings ?? []) warnings.push(w);
    if (!r.ok && r.error && !(r.warnings ?? []).includes(r.error)) warnings.push(r.error);
    for (const u of r.urls) {
      const k = `${u.host ?? r.host}${u.path}::${u.digest}`;
      if (!seenUrl.has(k)) {
        seenUrl.add(k);
        mergedUrls.push(u);
      }
    }
    for (const js of r.jsSnapshots) {
      const k = `${js.host ?? r.host}${js.path}::${js.digest}`;
      if (!seenJs.has(k)) {
        seenJs.add(k);
        mergedJs.push(js);
      }
    }
  }

  mergedUrls.sort((a, b) => recordScore(b) - recordScore(a) || b.timestamp.localeCompare(a.timestamp));
  const anyOk = results.some((r) => r.ok) || mergedUrls.length > 0 || mergedJs.length > 0;

  return {
    ok: anyOk,
    host: cleanHosts[0]!,
    hosts: cleanHosts,
    sources: [...sources],
    fetchedAt,
    urls: mergedUrls.slice(0, Math.max(100, Math.min(400, options.limit ?? 350))),
    jsSnapshots: mergedJs.slice(0, Math.max(0, Math.min(8, options.maxJsSnapshots ?? 6))),
    ...(warnings.length ? { warnings: warnings.slice(0, 8) } : {}),
    ...(!anyOk ? { error: warnings[0] ?? "Historical archive lookup failed" } : {}),
  };
}
