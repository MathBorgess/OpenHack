import { afterEach, expect, test } from "bun:test";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  kbStats,
  openKb,
  searchKb,
  seedBundledKb,
  stageAndPromote,
  syncKb,
  validateKbEntry,
} from "../src/core/kb";
import cweWstg from "../src/harnesses/pentest/engine/src/ph4/assets/cwe_wstg.json";
import { threatCatalogue } from "../src/harnesses/pentest/threat-catalogue";
import { LocalPentests } from "../src/harnesses/pentest/pentests";
import type { HarnessLauncher } from "../src/harnesses/pentest/runner";
import { collectWaybackHosts, fetchWaybackDiffSeeds, fetchWaybackDiffSeedsMulti, isPublicWaybackHost } from "../src/core/wayback";
import { LocalWorkspace } from "../src/core/workspace";
import { startDashboard } from "../src/server/index";
import { batchGate, businessInvariants, temporalDiff } from "../web/src/pages/pentests/cognition";

const KNOWLEDGE_DATA_DIR = resolve(
  import.meta.dir,
  "../src/harnesses/pentest/engine/src/ph4/assets/artex/knowledge/data",
);

const roots: string[] = [];
afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

async function runCli(args: string[], home?: string) {
  const cwd = home ?? (await mkdtemp(join(tmpdir(), "openhack-kb-cli-")));
  if (!home) roots.push(cwd);
  const child = Bun.spawn([Bun.which("bun")!, resolve(import.meta.dir, "../src/cli/index.ts"), ...args], {
    cwd,
    env: { ...process.env, OPENHACK_HOME: cwd, OPENHACK_KB_PATH: "" },
    stdout: "pipe",
    stderr: "pipe",
  });
  return {
    code: await child.exited,
    out: await new Response(child.stdout).text(),
    err: await new Response(child.stderr).text(),
    home: cwd,
  };
}

test("KB hygiene gate rejects secret leaks, malformed records, and unknown sources", () => {
  const secretLeak = validateKbEntry({
    source: "osv",
    external_id: "GHSA-leak-1",
    title: "Advisory with leaked key",
    summary: "Contains " + "AKIA" + "IOSFODNN7EXAMPLE in payload",
  });
  expect(secretLeak.entry).toBeNull();
  expect(secretLeak.reason).toBe("forbidden_secret_pattern");

  const privKeyLeak = validateKbEntry({
    source: "ghsa",
    external_id: "GHSA-leak-2",
    title: "Private key leak",
    body: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
  });
  expect(privKeyLeak.entry).toBeNull();
  expect(privKeyLeak.reason).toBe("forbidden_secret_pattern");

  const badSource = validateKbEntry({
    source: "untrusted_feed",
    external_id: "X-1",
    title: "Untrusted",
  });
  expect(badSource.entry).toBeNull();
  expect(badSource.reason).toContain("unknown_source");

  const missingTitle = validateKbEntry({ source: "cwe", external_id: "CWE-999" });
  expect(missingTitle.entry).toBeNull();
  expect(missingTitle.reason).toBe("missing_id_or_title");

  const clean = validateKbEntry({
    source: "cisa_kev",
    external_id: "CVE-2025-99999",
    cve_ids: "CVE-2025-99999",
    cwe_ids: ["CWE-287"],
    title: "CVE-2025-99999: Auth bypass in Demo Gateway",
    summary: "Improper token audience verification allows unauthorized session issuance.",
    kev: true,
    cvss: 9.8,
  });
  expect(clean.entry).not.toBeNull();
  expect(clean.entry!.id).toBe("cisa_kev:CVE-2025-99999");
  expect(clean.entry!.kev).toBe(1);
  expect(clean.entry!.cvss).toBe(9.8);
});

test("bundled KB seeding, atomic staging promotion, dedup, and FTS5 BM25 search", async () => {
  const dir = await mkdtemp(join(tmpdir(), "openhack-kb-unit-"));
  roots.push(dir);
  const dbPath = join(dir, "kb.db");

  const db = openKb(dbPath);
  const seeded = seedBundledKb(db, KNOWLEDGE_DATA_DIR);
  expect(seeded.some((r) => r.source === "cwe" && r.accepted > 100)).toBe(true);
  expect(seeded.some((r) => r.source === "wstg" && r.accepted > 50)).toBe(true);
  expect(seeded.some((r) => r.source === "attack" && r.accepted > 100)).toBe(true);
  expect(seeded.some((r) => r.source === "business_logic" && r.accepted >= 10)).toBe(true);

  // Re-promoting identical entries must ignore unchanged hashes and leave kb_staging empty
  const res1 = stageAndPromote(db, "osv", [
    {
      source: "osv",
      external_id: "GHSA-test-0001",
      cve_ids: ["CVE-2026-10001"],
      title: "npm/next GHSA-test-0001: Middleware authorization bypass",
      summary: "Crafted internal routing header bypasses middleware authorization checks.",
      package_name: "next",
      ecosystem: "npm",
      severity: "critical",
      cvss: 9.1,
    },
    {
      source: "osv",
      external_id: "GHSA-bad-secret",
      title: "Should be ignored by hygiene gate",
      summary: "Contains " + "sk_" + "live_" + "1234567890abcdef1234567890",
    },
  ]);
  expect(res1.status).toBe("watch_ok");
  expect(res1.accepted).toBe(1);
  expect(res1.ignored).toBe(1);

  const res2 = stageAndPromote(db, "osv", [
    {
      source: "osv",
      external_id: "GHSA-test-0001",
      cve_ids: ["CVE-2026-10001"],
      title: "npm/next GHSA-test-0001: Middleware authorization bypass",
      summary: "Crafted internal routing header bypasses middleware authorization checks.",
      package_name: "next",
      ecosystem: "npm",
      severity: "critical",
      cvss: 9.1,
    },
  ]);
  expect(res2.accepted).toBe(0);
  expect(res2.ignored).toBe(1);
  db.close();

  const stats = kbStats(dbPath);
  expect(stats.exists).toBe(true);
  expect(stats.stagingPending).toBe(0);
  expect(stats.totalEntries).toBeGreaterThan(1500);
  expect(stats.bySource.osv).toBe(1);
  expect(stats.cveCount).toBeGreaterThanOrEqual(1);

  // FTS5 search with domain and source filters
  const blHits = searchKb(dbPath, "concurrent playback screens", { domain: "streaming_media", source: "business_logic" });
  expect(blHits.length).toBeGreaterThanOrEqual(1);
  expect(blHits[0]!.id).toBe("streaming-concurrent-screens");

  const osvHits = searchKb(dbPath, "middleware authorization bypass next", { source: "osv" });
  expect(osvHits.length).toBe(1);
  expect(osvHits[0]!.cve).toBe("CVE-2026-10001");
});

test("syncKb orchestrates mocked CISA KEV, GHSA, OSV, and NotHoly CKE MCP feeds without real network", async () => {
  const dir = await mkdtemp(join(tmpdir(), "openhack-kb-sync-"));
  roots.push(dir);
  const dbPath = join(dir, "kb.db");

  const requestedUrls: string[] = [];
  const notholyPrompts: string[] = [];

  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    requestedUrls.push(url);
    if (url.includes("known_exploited_vulnerabilities.json")) {
      return new Response(
        JSON.stringify({
          vulnerabilities: [
            {
              cveID: "CVE-2025-55555",
              vendorProject: "ExampleVendor",
              product: "EdgeGateway",
              vulnerabilityName: "EdgeGateway Authentication Bypass",
              shortDescription: "Allows unauthenticated access to management endpoints.",
              requiredAction: "Apply vendor update.",
              cwes: ["CWE-287"],
              dateAdded: "2025-05-01",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("api.github.com/advisories")) {
      // Simulate transient upstream failure: must log fetch_error without breaking other sources
      return new Response("upstream unavailable", { status: 503 });
    }
    if (url.includes("api.osv.dev/v1/querybatch")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              vulns: [
                {
                  id: "GHSA-osv-9999",
                  aliases: ["CVE-2026-22222"],
                  summary: "Server-side request forgery in HTTP client redirect handling",
                  modified: "2026-02-01T00:00:00Z",
                },
              ],
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("api.notholy.com/mcp")) {
      const rpc = JSON.parse(String(init?.body ?? "{}")) as {
        id: number;
        method: string;
        params?: { name?: string; arguments?: { query?: string } };
      };
      if (rpc.method === "initialize") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { protocolVersion: "2025-03-26" } }), {
          status: 200,
          headers: { "Content-Type": "application/json", "mcp-session-id": "sess-mock-1" },
        });
      }
      if (rpc.method === "tools/list") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { tools: [{ name: "cke_search" }] } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (rpc.method === "tools/call") {
        const q = String(rpc.params?.arguments?.query ?? "");
        notholyPrompts.push(q);
        // Respond via SSE data frame to exercise Streamable HTTP SSE parsing
        const payload = JSON.stringify({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            content: [
              {
                text: JSON.stringify({
                  results: [
                    {
                      id: "CKE-BL-001",
                      title: "Concurrent entitlement enforcement pattern",
                      summary: "Check server-side lock semantics for concurrent playback and tier entitlements.",
                      cwe: "CWE-840",
                      severity: "high",
                    },
                  ],
                }),
              },
            ],
          },
        });
        return new Response(`event: message\ndata: ${payload}\n\n`, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      }
    }
    return new Response("not found", { status: 404 });
  }) as typeof fetch;

  const results = await syncKb(dbPath, {
    knowledgeDataDir: KNOWLEDGE_DATA_DIR,
    sources: ["bundled", "cisa_kev", "ghsa", "osv", "notholy_cke"],
    notholyApiKey: "nh_test_mock_key",
    topics: ["concurrent session limit subscription entitlement verification"],
    fetchImpl: fakeFetch,
  });

  expect(results.find((r) => r.source === "cisa_kev")?.accepted).toBe(1);
  expect(results.find((r) => r.source === "ghsa")?.status).toBe("fetch_error");
  expect(results.find((r) => r.source === "osv")?.accepted).toBe(1);
  expect(results.find((r) => r.source === "notholy_cke")?.accepted).toBe(1);
  expect(notholyPrompts).toEqual(["concurrent session limit subscription entitlement verification"]);
  expect(requestedUrls.some((u) => u.includes("api.notholy.com/mcp"))).toBe(true);

  const stats = kbStats(dbPath);
  expect(stats.kevCount).toBe(1);
  expect(stats.bySource.notholy_cke).toBe(1);
  expect(stats.stagingPending).toBe(0);

  const kevHits = searchKb(dbPath, "EdgeGateway Authentication Bypass");
  expect(kevHits.some((h) => h.id === "CVE-2025-55555" && h.kev === true)).toBe(true);

  // When notholyApiKey is missing, notholy_cke is cleanly skipped without network call
  const skipped = await syncKb(dbPath, {
    knowledgeDataDir: KNOWLEDGE_DATA_DIR,
    sources: ["notholy_cke"],
    fetchImpl: fakeFetch,
  });
  expect(skipped[0]?.status).toBe("skipped");
});

test("CLI openhack kb status, sync --sources bundled, and search work offline", async () => {
  const before = await runCli(["kb", "status", "--json"]);
  expect(before.code).toBe(0);
  expect(before.err).toBe("");
  expect(JSON.parse(before.out).exists).toBe(false);

  const synced = await runCli(["kb", "sync", "--sources", "bundled", "--json"], before.home);
  expect(synced.code).toBe(0);
  expect(synced.err).toBe("");
  const syncJson = JSON.parse(synced.out);
  expect(syncJson.stats.exists).toBe(true);
  expect(syncJson.stats.totalEntries).toBeGreaterThan(1500);

  const searched = await runCli(
    ["kb", "search", "private conversation", "--domain", "dating_social", "--json"],
    before.home,
  );
  expect(searched.code).toBe(0);
  const hits = JSON.parse(searched.out);
  expect(hits.length).toBeGreaterThanOrEqual(1);
  expect(hits[0].domain).toBe("dating_social");

  const invalid = await runCli(["kb", "search"], before.home);
  expect(invalid.code).toBe(1);
  expect(invalid.err).toContain("Usage: openhack kb search");
}, 30_000);

test("Pilar 1: businessInvariants parser and LocalPentests.hitlCommand update_invariant consent gate", async () => {
  const parsed = businessInvariants([
    {
      at: "2026-12-29T10:00:00Z",
      event: "graph",
      op: "node",
      id: "capability:invariant:streaming-concurrent-screens",
      kind: "capability",
      label: "[Streaming & Digital Media] Concurrent playback / screen limit enforcement",
      data: {
        invariant: true,
        domain: "streaming_media",
        domain_label: "Streaming & Digital Media",
        title: "Concurrent playback / screen limit enforcement",
        verification_property: "Enforce max simultaneous active streams server-side.",
        cwe: "CWE-840",
        status: "candidate",
        priority: 8,
        related_routes: ["/v2/playback/session"],
      },
    },
    {
      at: "2026-12-29T10:01:00Z",
      event: "invariant_updated",
      invariant_id: "capability:invariant:streaming-concurrent-screens",
      status: "approved",
    },
    {
      at: "2026-12-29T10:02:00Z",
      event: "graph",
      op: "node",
      id: "capability:invariant:streaming-token-reuse",
      kind: "capability",
      label: "Token reuse",
      data: {
        invariant: true,
        domain: "streaming_media",
        title: "Signed media URL scope",
        verification_property: "Expire playback tokens after downgrade.",
        cwe: "CWE-613",
        status: "denied",
        priority: 7,
      },
    },
  ]);
  expect(parsed.length).toBe(2);
  expect(parsed[0]!.id).toBe("capability:invariant:streaming-concurrent-screens");
  expect(parsed[0]!.status).toBe("approved");
  expect(parsed[1]!.status).toBe("denied");

  // LocalPentests.hitlCommand MUST reject unconsented update_invariant, pass kbPath to launcher, and stream consented commands
  const home = await mkdtemp(join(tmpdir(), "openhack-hitl-inv-"));
  roots.push(home);
  const delivered: string[] = [];
  let capturedKbPath: string | undefined;
  let releaseRun!: () => void;
  const launcher: HarnessLauncher = (opts) => {
    capturedKbPath = opts.kbPath;
    return {
      done: new Promise<number>((resolveDone) => {
        releaseRun = () => {
          opts.onEvent({ at: new Date().toISOString(), event: "done", state: "cancelled" });
          resolveDone(130);
        };
      }),
      async writeHitl(text) {
        delivered.push(text);
      },
      stop() {
        releaseRun();
      },
    };
  };
  const pentests = new LocalPentests({
    home,
    skipChecks: true,
    launcher,
    model: async () => ({ ok: true, label: "Mock", api: "responses", model: "gpt-5-mini", key: "k" }),
  });
  const eng = await pentests.create({
    name: "Streaming Test",
    targetUrl: "https://stream.example.test",
    scope: ["stream.example.test"],
    authorization: { authorizedBy: "Researcher", reference: "AUTH-1", confirmed: true },
  });
  const run = await pentests.startRun(eng.id);
  try {
    expect(capturedKbPath).toBe(join(home, "kb.db"));
    await expect(
      pentests.hitlCommand(eng.id, run.id, {
        action: "update_invariant",
        op: "add",
        domain: "streaming_media",
        title: "Max 2 screens",
        property: "Reject third simultaneous playback session.",
        confirmed: false,
      }),
    ).rejects.toThrow(/consent/i);

    const ok = await pentests.hitlCommand(eng.id, run.id, {
      action: "update_invariant",
      op: "add",
      domain: "streaming_media",
      title: "Max 2 screens",
      property: "Reject third simultaneous playback session.",
      cwe: "CWE-840",
      confirmed: true,
    });
    expect(ok.ok).toBe(true);
    expect(delivered.length).toBe(1);
    const written = await readFile(join(home, "pentests", eng.id, "runs", run.id, "hitl-commands.jsonl"), "utf8");
    const row = JSON.parse(written.trim());
    expect(row.action).toBe("update_invariant");
    expect(row.op).toBe("add");
    expect(row.confirmed).toBe(true);
    expect(row.verification_property).toContain("third simultaneous");
  } finally {
    releaseRun();
  }
});

test("Wayback CDX fetcher collects historical URLs & multi-digest JS snapshots without real network", async () => {
  expect(isPublicWaybackHost("app.example.com")).toBe(true);
  expect(isPublicWaybackHost("localhost")).toBe(false);
  expect(isPublicWaybackHost("127.0.0.1")).toBe(false);

  const localSkip = await fetchWaybackDiffSeeds("localhost");
  expect(localSkip.ok).toBe(false);

  const fakeFetch = (async (input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes("/cdx/search/cdx")) {
      return new Response(
        JSON.stringify([
          ["timestamp", "original", "mimetype", "statuscode", "digest", "length"],
          ["20250101000000", "https://app.example.com/v1/old-route", "application/json", "200", "DIG1", "120"],
          ["20250105000000", "https://app.example.com/assets/main.js", "application/javascript", "200", "JSOLD", "200"],
          ["20260110000000", "https://app.example.com/assets/main.js", "application/javascript", "200", "JSNEW", "260"],
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("20250105000000id_")) return new Response('fetch("/api/v1/old");', { status: 200 });
    if (url.includes("20260110000000id_")) return new Response('fetch("/api/v2/new");', { status: 200 });
    return new Response("", { status: 404 });
  }) as typeof fetch;

  const res = await fetchWaybackDiffSeeds("app.example.com", { fetchImpl: fakeFetch });
  expect(res.ok).toBe(true);
  expect(res.urls.length).toBe(3);
  expect(res.jsSnapshots.length).toBe(1);
  expect(res.jsSnapshots[0]!.digest).toBe("JSNEW");
  expect(res.jsSnapshots[0]!.previousDigest).toBe("JSOLD");
  expect(res.jsSnapshots[0]!.content).toContain("/api/v2/new");
  expect(res.jsSnapshots[0]!.previousContent).toContain("/api/v1/old");

  // Multi-host collector prioritizes API subdomains alongside primary host and strips wildcards
  const hosts = collectWaybackHosts("https://tinder.com/", ["*.gotinder.com", "api.gotinder.com", "tinder.com", "localhost"]);
  expect(hosts[0]).toBe("api.gotinder.com");
  expect(hosts).toContain("tinder.com");
  expect(hosts).toContain("gotinder.com");
  expect(hosts).not.toContain("localhost");

  // Wayback 429 / timeout automatically falls back to urlscan.io and populates per-host disk cache
  const cacheDir = await mkdtemp(join(tmpdir(), "openhack-wb-cache-"));
  roots.push(cacheDir);
  const throttledFetch = (async (input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes("web.archive.org")) {
      return new Response("Too many requests", { status: 429 });
    }
    if (url.includes("urlscan.io/api/v1/search")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              task: { time: "2025-11-10T10:00:00Z", url: "https://api.example.com/v1/matches", domain: "api.example.com" },
              page: { url: "https://api.example.com/v1/matches", status: 401, mimeType: "application/json", domain: "api.example.com" },
            },
            {
              task: { time: "2025-12-01T10:00:00Z", url: "https://other.evil.com/ignore", domain: "other.evil.com" },
              page: { url: "https://other.evil.com/ignore", status: 200, mimeType: "text/html", domain: "other.evil.com" },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response("", { status: 404 });
  }) as typeof fetch;

  const fallbackRes = await fetchWaybackDiffSeedsMulti(["api.example.com", "example.com"], {
    fetchImpl: throttledFetch,
    cacheDir,
  });
  expect(fallbackRes.ok).toBe(true);
  expect(fallbackRes.sources).toContain("urlscan");
  expect(fallbackRes.urls.some((u) => u.path === "/v1/matches" && u.statuscode === "401")).toBe(true);
  expect(fallbackRes.urls.every((u) => u.host !== "other.evil.com")).toBe(true);

  // When ALL live sources fail later, local disk cache still supplies the archived URLs
  const offlineFetch = (async () => {
    throw new Error("network down");
  }) as unknown as typeof fetch;
  const cachedRes = await fetchWaybackDiffSeeds("api.example.com", { fetchImpl: offlineFetch, cacheDir });
  expect(cachedRes.ok).toBe(true);
  expect(cachedRes.sources).toContain("cache");
  expect(cachedRes.urls.some((u) => u.path === "/v1/matches")).toBe(true);
});

test("Dashboard loopback API exposes /api/kb/status, /api/kb/sync, /api/kb/search and hunting defaults/batch HITL", async () => {
  const home = await mkdtemp(join(tmpdir(), "openhack-kb-api-"));
  roots.push(home);
  const workspace = new LocalWorkspace({ home });
  const server = startDashboard({ workspace, port: 0 });
  const base = `http://127.0.0.1:${server.port}`;
  try {
    const st0 = await fetch(`${base}/api/kb/status`).then((r) => r.json()) as { stats: { exists: boolean }; notholyConfigured: boolean };
    expect(st0.stats.exists).toBe(false);

    const synced = await fetch(`${base}/api/kb/sync`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-OpenHack-Client": "dashboard" },
      body: JSON.stringify({ sources: ["bundled"] }),
    }).then((r) => r.json()) as { stats: { exists: boolean; totalEntries: number } };
    expect(synced.stats.exists).toBe(true);
    expect(synced.stats.totalEntries).toBeGreaterThan(1500);

    const found = await fetch(`${base}/api/kb/search?q=concurrent+playback&domain=streaming_media`).then((r) => r.json()) as {
      hits: Array<{ id: string }>;
    };
    expect(found.hits.some((h) => h.id === "streaming-concurrent-screens")).toBe(true);
  } finally {
    await server.stop(true);
  }

  // Verify hunting defaults flow into launcher (caidoEnabled + batch_approve/batch_finish consent gates)
  let capturedCaido: boolean | undefined;
  let capturedBatchMode: boolean | undefined;
  const delivered: string[] = [];
  let releaseRun!: () => void;
  const launcher: HarnessLauncher = (opts) => {
    capturedCaido = opts.caidoEnabled;
    capturedBatchMode = opts.engagement.hunting?.batch_mode;
    return {
      done: new Promise<number>((resolveDone) => {
        releaseRun = () => {
          opts.onEvent({ at: new Date().toISOString(), event: "done", state: "cancelled" });
          resolveDone(130);
        };
      }),
      async writeHitl(text) {
        delivered.push(text);
      },
      stop() {
        releaseRun();
      },
    };
  };
  const pentests = new LocalPentests({
    home,
    skipChecks: true,
    launcher,
    defaults: async () => ({ caidoEnabled: true, kbEnabled: true, batchMode: true, batchSize: 8, dedicatedJsAnalysts: 3, waybackDiff: false }),
    model: async () => ({ ok: true, label: "Mock", api: "responses", model: "gpt-5-mini", key: "k" }),
  });
  const eng = await pentests.create({
    name: "Hunting Batch Test",
    targetUrl: "https://app.example.test",
    scope: ["app.example.test"],
    authorization: { authorizedBy: "Owner", reference: "REF-B", confirmed: true },
    experiment: { preset: "artex_full", cognition: true },
  });
  const run = await pentests.startRun(eng.id);
  try {
    expect(capturedCaido).toBe(true);
    expect(capturedBatchMode).toBe(true);
    await expect(
      pentests.hitlCommand(eng.id, run.id, { action: "batch_approve", batchId: "batch-1", confirmed: false }),
    ).rejects.toThrow(/consent/i);
    const okApp = await pentests.hitlCommand(eng.id, run.id, {
      action: "batch_approve",
      batchId: "batch-1",
      selectedIds: ["slice:s1"],
      confirmed: true,
    });
    expect(okApp.ok).toBe(true);
    const okFin = await pentests.hitlCommand(eng.id, run.id, { action: "batch_finish", confirmed: true });
    expect(okFin.ok).toBe(true);
    expect(delivered.at(-1)).toContain('"action":"batch_finish"');
  } finally {
    releaseRun();
  }

  // Legacy cognition engagement saved without `hunting` still inherits live Settings hunting defaults on launch/resume.
  const legacyCaptured: { caido?: boolean; batchMode?: boolean } = {};
  const legacyLauncher: HarnessLauncher = (opts) => {
    legacyCaptured.caido = opts.caidoEnabled;
    legacyCaptured.batchMode = opts.engagement.hunting?.batch_mode;
    return launcher(opts);
  };
  const legacyPentests = new LocalPentests({
    home,
    skipChecks: true,
    launcher: legacyLauncher,
    defaults: async () => ({ caidoEnabled: true, kbEnabled: true, batchMode: true, batchSize: 12, dedicatedJsAnalysts: 2, waybackDiff: true }),
    model: async () => ({ ok: true, label: "Mock", api: "responses", model: "gpt-5-mini", key: "k" }),
  });
  // Create with no defaults first so stored engagement has hunting: undefined
  const noDefPentests = new LocalPentests({
    home,
    skipChecks: true,
    launcher,
    model: async () => ({ ok: true, label: "Mock", api: "responses", model: "gpt-5-mini", key: "k" }),
  });
  const legacyEng = await noDefPentests.create({
    name: "Legacy Cognition Engagement",
    targetUrl: "https://legacy.example.test",
    scope: ["legacy.example.test"],
    authorization: { authorizedBy: "Owner", reference: "REF-L", confirmed: true },
    experiment: { preset: "artex_full", cognition: true },
  });
  await legacyPentests.startRun(legacyEng.id);
  try {
    expect(legacyCaptured.caido).toBe(true);
    expect(legacyCaptured.batchMode).toBe(true);
  } finally {
    releaseRun();
  }

  // UI parsers for temporalDiff & batchGate
  const td = temporalDiff([
    {
      at: "2026-12-29T12:00:00Z",
      event: "temporal_diff",
      has_prior_run: true,
      wayback_available: true,
      summary: { added_routes: 2, changed_routes: 1, historical_routes: 3, wayback_urls: 10, js_bundles_diffed: 1, js_added_endpoints: 2, js_removed_endpoints: 1 },
      routes_diff: { added: ["/v2/new"], changed: [{ path: "/v2/me", old_status: 401, new_status: 200 }], removed_or_historical: ["/v1/old"] },
      js_diff: { added_endpoints: ["/api/v2/new"], removed_endpoints: ["/api/v1/old"] },
    },
  ]);
  expect(td?.waybackAvailable).toBe(true);
  expect(td?.summary.addedRoutes).toBe(2);

  const bg = batchGate([
    {
      at: "2026-12-29T12:01:00Z",
      event: "batch_gate",
      state: "waiting",
      next_batch_id: "batch-1",
      completed_count: 0,
      total_batches: 2,
      batch_size: 8,
      batches: [{ id: "batch-1", index: 1, title: "Batch 1", status: "pending", count: 1, kinds: ["js_diff_added"], items: [{ id: "slice:1", kind: "js_diff_added", title: "New JS route", target: "/api/v2/new", severity: "high", cwe: "CWE-862", rationale: "Added in JS diff" }] }],
    },
  ]);
  expect(bg?.state).toBe("waiting");
  expect(bg?.batches[0]?.items[0]?.id).toBe("slice:1");
});

test("every seeded CWE -> WSTG edge names a bundled test, agrees with the threat catalogue and replaces older ids", async () => {
  const dir = await mkdtemp(join(tmpdir(), "openhack-kb-wstg-"));
  roots.push(dir);
  const db = openKb(join(dir, "kb.db"));
  seedBundledKb(db, KNOWLEDGE_DATA_DIR);
  db.run("INSERT INTO kb_relations (src_id, dst_id, relation, source) VALUES ('cwe:CWE-287', 'wstg:WSTG-ATHN-04', 'tested_by_wstg', 'wstg')");
  seedBundledKb(db, KNOWLEDGE_DATA_DIR);
  const edges = db.query("SELECT src_id, dst_id FROM kb_relations WHERE relation = 'tested_by_wstg'").all() as { src_id: string; dst_id: string }[];
  const tests = new Set((db.query("SELECT id FROM kb_entries WHERE source = 'wstg'").all() as { id: string }[]).map(row => row.id));
  db.close();

  expect(edges.filter(edge => !tests.has(edge.dst_id))).toEqual([]);
  const bridge = new Map<string, string[]>();
  for (const { src_id, dst_id } of edges) bridge.set(src_id.slice(4), [...(bridge.get(src_id.slice(4)) ?? []), dst_id.slice(5)]);
  const sorted = (table: Iterable<[string, string[]]>) => Object.fromEntries([...table].map(([cwe, ids]) => [cwe, [...ids].sort()]));
  expect(sorted(bridge)).toEqual(sorted(Object.entries(cweWstg)));
  // `session-integrity` also covers reused sessions: its logout test does not check a signature, which is all CWE-347 is.
  const missing = threatCatalogue.rules.filter(rule => bridge.has(rule.cwe)).map(rule => [rule.id, rule.wstg.filter(id => !bridge.get(rule.cwe)!.includes(id))]);
  expect(missing.filter(([, ids]) => ids!.length)).toEqual([["session-integrity", ["WSTG-SESS-06"]]]);
  expect(bridge.get("CWE-89")).toEqual(["WSTG-INJT-04"]);
  expect(bridge.get("CWE-918")).toEqual(["WSTG-INJT-18"]);
  expect(bridge.get("CWE-287")).not.toContain("WSTG-ATHN-04");
});

test("bundled MITRE CAPEC catalog seeds kb_relations (CVE->CWE->CAPEC->ATT&CK) and persists NotHoly cke_related edges", async () => {
  const dir = await mkdtemp(join(tmpdir(), "openhack-kb-capec-"));
  roots.push(dir);
  const dbPath = join(dir, "kb.db");

  const db = openKb(dbPath);
  const seeded = seedBundledKb(db, KNOWLEDGE_DATA_DIR);
  const capecRes = seeded.find((r) => r.source === "capec");
  expect(capecRes).toBeDefined();
  expect(capecRes!.accepted).toBeGreaterThanOrEqual(500);

  stageAndPromote(db, "cisa_kev", [
    {
      source: "cisa_kev",
      kind: "cve",
      external_id: "CVE-2020-15175",
      cve_ids: "CVE-2020-15175",
      cwe_ids: ["CWE-552"],
      title: "Teclib GLPI Files or Directories Accessible to External Parties Vulnerability",
      summary: "GLPI exposes internal files/directories to external parties.",
      kev: true,
    },
  ]);

  const relHasWeakness = db.query(
    "SELECT 1 FROM kb_relations WHERE src_id = 'cisa_kev:CVE-2020-15175' AND dst_id = 'cwe:CWE-552' AND relation = 'has_weakness'",
  ).get();
  const relEnablesCapec = db.query(
    "SELECT 1 FROM kb_relations WHERE src_id = 'cwe:CWE-552' AND dst_id = 'capec:CAPEC-150' AND relation = 'enables_attack_pattern' AND source = 'capec'",
  ).get();
  const relMapsAttack = db.query(
    "SELECT 1 FROM kb_relations WHERE src_id = 'capec:CAPEC-150' AND dst_id = 'attack:T1003' AND relation = 'maps_to_attack' AND source = 'capec'",
  ).get();
  const relWstg = db.query(
    "SELECT 1 FROM kb_relations WHERE src_id = 'cwe:CWE-639' AND dst_id = 'wstg:WSTG-ATHZ-04' AND relation = 'tested_by_wstg'",
  ).get();
  expect(relHasWeakness).not.toBeNull();
  expect(relEnablesCapec).not.toBeNull();
  expect(relMapsAttack).not.toBeNull();
  expect(relWstg).not.toBeNull();
  db.close();

  const stats = kbStats(dbPath);
  expect(stats.bySource.capec).toBeGreaterThanOrEqual(500);
  expect(stats.relationCount).toBeGreaterThan(1400);

  // Mocked NotHoly CKE 2.0 `cke_related` enrichment persists returned edges without real network.
  const fakeFetch = (async (_input: string | URL | Request, init?: RequestInit) => {
    const rpc = JSON.parse(String(init?.body ?? "{}")) as {
      id: number;
      method: string;
      params?: { name?: string; arguments?: Record<string, unknown> };
    };
    if (rpc.method === "initialize") {
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { protocolVersion: "2025-03-26" } }), {
        status: 200,
        headers: { "Content-Type": "application/json", "mcp-session-id": "sess-rel-1" },
      });
    }
    if (rpc.method === "tools/list") {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { tools: [{ name: "vuln_search" }, { name: "cke_related" }] } }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (rpc.method === "tools/call" && rpc.params?.name === "vuln_search") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            content: [{
              text: JSON.stringify({
                results: [{ id: "CVE-2020-15175", title: "GLPI Exposure", cwe: "CWE-552", cvss: 7.5, kev: true }],
              }),
            }],
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (rpc.method === "tools/call" && rpc.params?.name === "cke_related") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            content: [{
              text: JSON.stringify({
                cwes: ["CWE-552"],
                capecs: ["CAPEC-150"],
                attack_techniques: ["T1003"],
                wstg_checks: ["WSTG-CONF-04"],
              }),
            }],
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response("{}", { status: 200 });
  }) as typeof fetch;

  const syncRes = await syncKb(dbPath, {
    knowledgeDataDir: KNOWLEDGE_DATA_DIR,
    sources: ["notholy_cke"],
    notholyApiKey: "nh_test_key_only",
    fetchImpl: fakeFetch,
  });
  expect(syncRes.some((r) => r.source === "notholy_cke" && r.accepted >= 1)).toBe(true);

  const dbAfter = openKb(dbPath, { readonly: true });
  const ckeRel = dbAfter.query(
    "SELECT 1 FROM kb_relations WHERE src_id = 'notholy_cke:CVE-2020-15175' AND dst_id = 'attack:T1003' AND relation = 'maps_to_attack' AND source = 'notholy_cke'",
  ).get();
  dbAfter.close();
  expect(ckeRel).not.toBeNull();
});

test("OSV /v1/query full hydration populates affected_versions, published_at, CVEs, and FIRST EPSS enrichment", async () => {
  const dir = await mkdtemp(join(tmpdir(), "openhack-kb-osv-epss-"));
  roots.push(dir);
  const dbPath = join(dir, "kb.db");

  const seenUrls: string[] = [];
  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    seenUrls.push(url);
    if (url === "https://api.osv.dev/v1/query") {
      const reqBody = JSON.parse(String(init?.body ?? "{}")) as { package?: { ecosystem?: string; name?: string } };
      if (reqBody.package?.name === "next") {
        return new Response(
          JSON.stringify({
            vulns: [
              {
                id: "GHSA-f82v-jwr5-mffw",
                aliases: ["CVE-2025-29927"],
                summary: "Next.js Middleware Authorization Bypass",
                details: "Crafted x-middleware-subrequest header bypasses authorization checks.",
                published: "2025-03-21T18:00:00Z",
                modified: "2025-03-25T10:00:00Z",
                database_specific: { severity: "CRITICAL", cwe_ids: ["CWE-285", "CWE-287"] },
                affected: [
                  {
                    package: { ecosystem: "npm", name: "next" },
                    ranges: [{ type: "SEMVER", events: [{ introduced: "14.0.0" }, { fixed: "14.2.25" }] }],
                  },
                  {
                    package: { ecosystem: "npm", name: "next" },
                    ranges: [{ type: "SEMVER", events: [{ introduced: "15.0.0" }, { fixed: "15.2.3" }] }],
                  },
                ],
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ vulns: [] }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (url.startsWith("https://api.first.org/data/v1/epss")) {
      return new Response(
        JSON.stringify({
          data: [{ cve: "CVE-2025-29927", epss: "0.94123", date: "2026-12-28" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response("not mocked", { status: 404 });
  }) as typeof fetch;

  const res = await syncKb(dbPath, {
    knowledgeDataDir: KNOWLEDGE_DATA_DIR,
    sources: ["osv"],
    fetchImpl: fakeFetch,
  });
  expect(res.some((r) => r.source === "osv" && r.accepted === 1)).toBe(true);
  expect(seenUrls.some((u) => u === "https://api.osv.dev/v1/query")).toBe(true);
  expect(seenUrls.some((u) => u.startsWith("https://api.first.org/data/v1/epss"))).toBe(true);

  const db = openKb(dbPath, { readonly: true });
  const row = db.query(
    "SELECT external_id, cve_ids, cwe_ids, affected_versions, published_at, epss, epss_date, severity FROM kb_entries WHERE source = 'osv' AND external_id = 'GHSA-f82v-jwr5-mffw'",
  ).get() as Record<string, unknown> | null;
  db.close();
  expect(row).not.toBeNull();
  expect(String(row!.cve_ids)).toContain("CVE-2025-29927");
  expect(String(row!.cwe_ids)).toContain("CWE-287");
  expect(String(row!.affected_versions)).toContain(">= 14.0.0, < 14.2.25");
  expect(String(row!.affected_versions)).toContain(">= 15.0.0, < 15.2.3");
  expect(String(row!.published_at)).toBe("2025-03-21T18:00:00Z");
  expect(Number(row!.epss)).toBeCloseTo(0.9412, 4);
  expect(String(row!.epss_date)).toBe("2026-12-28");
  expect(String(row!.severity)).toBe("critical");
});
