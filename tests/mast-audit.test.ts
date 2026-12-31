import { expect, test } from "bun:test";
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { LocalWorkspace } from "../src/core/workspace";
import { buildMastAudit } from "../src/harnesses/pentest/mast";
import { startDashboard } from "../src/server";
import { mastEligible, type MastReport, type Source } from "../src/shared/mast";
import { catalog } from "../web/src/pages/pentests/mast-catalog";
import { MastPanel } from "../web/src/pages/pentests/MastAudit";
import OrientAuditPage from "../web/src/pages/pentests/OrientAuditPage";

const id = crypto.randomUUID(), runId = crypto.randomUUID();
const finishedAt = "2026-01-02T03:04:05Z";
const audit = (data: Partial<Record<Source, string | null>>) => buildMastAudit(async key => data[key]);
const lines = (...values: unknown[]) => values.map(value => JSON.stringify(value)).join("\n");
const intent = "task-private";
const node = { event: "graph", op: "node", kind: "intent", id: intent };
const source = { event: "graph", op: "node", kind: "fact", id: "fact-private" };
const change = (data: object) => ({ event: "graph", op: "update", id: intent, data, line: 9999 });
const done = change({ status: "clean" });
const reopen = change({ status: "open", reason: "operator resume re-run" });
const claim = { event: "intent_claimed", intent, worker: "worker-private", specialist: "a-private" };
const close = { ...claim, event: "intent_closed", outcome: "clean" };
const mask = "private";

test("FC1.3 correlates completed work by ID and physical lines, preserving retries and contradictory counters", async () => {
  const attempt = [
    { ...claim, specialist: "b-private" },
    { event: "tool_finished", worker: claim.worker, tool: mask, command: mask, stdout: mask, returncode: 0 },
    { event: "model_error", worker: claim.worker, error: mask },
    { event: "run_finished", worker: claim.worker, tool_calls: 0 },
  ];
  const report = await audit({
    events: lines(node, done) + "\n\nbad\n" + lines(change({ specialist: mask }), { ...reopen, at: finishedAt, secret: mask }),
    trace: lines(claim, close, ...attempt, ...attempt, { ...close, outcome: "blocked" }),
    planner: null, report: "[1]",
  });
  expect(report.files.map(f => [f.status, f.invalid])).toEqual([["read", 1], ["read", 0], ["unavailable", 0], ["read", 1]]);
  const entry = report.signals[0]!;
  expect(entry.episode).toBe("1.3@events.6");
  expect(entry.level).toBe("signal");
  expect(entry.refs.filter(r => r.file === "events").map(r => r.line)).toEqual([2, 5, 6]);
  expect(entry.refs[2]?.at).toBe("2026-01-02T03:04:05.000Z");
  expect(entry.detail).toContain("2 tentativas com erro");
  expect(entry.detail).toContain("2 recibos");
  expect(entry.detail).toContain("coincidem em 2");
  expect(report.signals.some(s => s.mode === "1.2" && s.level === "context")).toBe(true);
  expect(JSON.stringify(report)).not.toContain(mask);
  expect(report.revision).toMatch(/^[a-f0-9]{64}$/);
});

test("only a unique cited source between closure and reopen supports an exception, still subject to review", async () => {
  const cited = change({ status: "open", evidence_ids: [source.id] });
  for (const events of [
    [node, source, done, cited], [node, done, cited, source], [node, done, source, source, cited],
    [node, done, { ...source, kind: "operator" }, cited], [node, done, cited],
  ]) {
    const report = await audit({ events: lines(...events) });
    expect(report.signals[0]?.level).toBe("signal");
    expect(report.signals[0]?.title).toContain("sem confirmação");
  }
  const report = await audit({ events: lines(node, done, source, cited) });
  expect(report.signals[0]?.level).toBe("context");
  expect(report.signals[0]?.refs.map(ref => ref.line)).toEqual([2, 3, 4]);
  expect(report.signals[0]?.episode).toBe("1.3@events.4");
  expect(JSON.stringify(report)).not.toContain(mask);
});

test("a retry, a mismatched task or a blocked result does not imply a repeated completion", async () => {
  for (const events of [
    [node, reopen, reopen], [node, done, { ...reopen, id: "other" }], [node, change({ status: "blocked" }), reopen],
    [{ ...node, kind: "unknown" }, done, reopen], [node, done, done],
  ]) {
    const report = await audit({ events: lines(...events), trace: lines(claim, claim) });
    expect(report.signals.some(s => s.mode === "1.3")).toBe(false);
  }
});

test("bounded selection keeps alerts ahead of context and provides stable distinct anchors", async () => {
  const report = await audit({ events: lines(node, ...Array.from({ length: 52 }, () => [done, reopen]).flat()),
    report: JSON.stringify({ verification: { status: "incomplete" } }) });
  expect(report.omitted).toBe(2);
  expect(report.signals).toHaveLength(51);
  expect(new Set(report.signals.map(s => s.episode)).size).toBe(51);
  expect(report.signals.at(-1)?.episode).toBe("3.2@report.1");
});

test("read-only HTTP audit rejects active, paused, undated or mismatched runs, refreshes changed archives", async () => {
  const home = await mkdtemp(join(tmpdir(), "openhack-mast-"));
  const workspace = new LocalWorkspace({ home });
  const server = startDashboard({ workspace, port: 0 });
  try {
    const folder = join(home, "pentests", id, "runs", runId);
    const path = folder + ".json";
    await mkdir(folder, { recursive: true });
    const url = `http://127.0.0.1:${server.port}/api/pentests/${id}/runs/${runId}/mast`;
    const get = (method = "GET") => fetch(url, { method, headers: { "X-OpenHack-Client": "dashboard" } });
    const save = async (patch: object) => writeFile(path, JSON.stringify({ id: runId, engagementId: id, state: "complete", finishedAt, ...patch }));
    expect((await get()).status).toBe(404);
    await save({ engagementId: crypto.randomUUID() });
    expect((await get()).status).toBe(404);
    await save({ id: crypto.randomUUID() });
    expect((await get()).status).toBe(404);
    for (const patch of [{ state: "running" }, { state: "queued" }, { paused: "usage" }, { finishedAt: null }, { finishedAt: "?" }]) {
      await save(patch);
      expect((await get()).status).toBe(409);
    }
    for (const state of ["complete", "cancelled", "failed"] as const) {
      await save({ state });
      expect(mastEligible({ state, finishedAt })).toBe(true);
      expect((await get()).status).toBe(200);
    }
    expect((await get("POST")).status).toBe(405);
    const before = await readFile(path, "utf8");
    const empty = await (await get()).json() as MastReport;
    expect(empty.signals).toHaveLength(0);
    expect(empty.files.every(f => f.status === "missing")).toBe(true);
    await writeFile(join(folder, "events.jsonl"), lines(node, done, reopen));
    const result = await (await get()).json() as MastReport;
    expect(result.revision).not.toBe(empty.revision);
    expect(result.signals[0]?.mode).toBe("1.3");
    expect(await (await get()).json()).toEqual(result);
    if (process.platform !== "win32") {
      await symlink(path, join(folder, "report.json"));
      const restricted = await (await get()).json() as MastReport;
      expect(restricted.files.find(f => f.file === "report")?.status).toBe("unavailable");
    }
    expect(await readFile(path, "utf8")).toBe(before);
    await save({ state: "running" });
    expect((await get()).status).toBe(409);
  } finally {
    server.stop(true);
    await workspace.shutdown();
    await rm(home, { recursive: true, force: true });
  }
});

test("Audit presents all 14 investigation paths, treats missing data as unknown and gates the view", async () => {
  const report = await audit({});
  const html = renderToStaticMarkup(createElement(MastPanel, { id, runId, report }));
  expect(catalog.map(mode => mode.id)).toEqual(["1.1","1.2","1.3","1.4","1.5","2.1","2.2","2.3","2.4","2.5","2.6","3.1","3.2","3.3"]);
  for (const mode of catalog) {
    expect(html).toContain(mode.name);
    for (const hint of [mode.required, mode.next, mode.verify, mode.alternative, mode.question]) expect(hint.length).toBeGreaterThan(10);
  }
  expect(html).toContain("Dados insuficientes");
  expect(html).toContain("Parecer humano");
  for (const finished of [true, false]) {
    const page = renderToStaticMarkup(createElement(OrientAuditPage, { id, runId, finished, live: !finished }));
    expect(page.includes("Auditoria MAST")).toBe(finished);
  }
});

test("terminal state alone does not expose a run during its final save", () => {
  expect(mastEligible({ state: "complete", finishedAt, auditPending: true })).toBe(false);
  expect(mastEligible({ state: "complete", finishedAt, paused: "time" })).toBe(false);
  expect(mastEligible({ state: "failed", finishedAt, paused: "spend" })).toBe(false);
});

test("a mode with more than one level is discoverable in each matching filter", async () => {
  const report = await audit({ events: lines(node, done, source, change({ status: "open", cites: [source.id] }), done, reopen) });
  expect(report.signals.map(s => s.episode)).toEqual(["1.3@events.6", "1.3@events.4"]);
  const html = renderToStaticMarkup(createElement(MastPanel, { id, runId, report }));
  expect(html).toContain("Um modo pode ter episódios em mais de uma categoria.");
  expect(html).toContain("Reabertura sem evidência nova citada");
});
