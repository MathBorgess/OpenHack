import { afterEach, expect, test } from "bun:test";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LocalWorkspace } from "../src/core/workspace";
import type { AgentClient, AgentOptions } from "../src/harnesses/code-scanning/openai";
import { startDashboard } from "../src/server";

const secret = "private-synthetic-content";
const item = {
  evidence: "E1", layer: "verification",
  hypothesis: "A entrega pode ter sido concluída com uma verificação pendente.",
  alternative: "Uma interrupção pode ter impedido o registro final.",
  change: "Registre a cobertura de cada critério de aceitação.",
  test: "Simule a conclusão com um dos critérios sem resultado.",
  criterion: "O relatório identifica o critério ausente e indica cobertura parcial.",
};
type ModelChoice = { provider: string; model: string };
type View = { revision: string; target: ModelChoice & { id: string }; status: string; retry?: string; result?: unknown };
const consent = (view: View) => ({ revision: view.revision, target: view.target.id, consent: true });
const headers = { "Content-Type": "application/json", "X-OpenHack-Client": "dashboard" };
const homes: string[] = [];
const instances: { server: Bun.Server<void>; workspace: LocalWorkspace }[] = [];

async function stopAll() {
  for (const { server, workspace } of instances.splice(0)) {
    server.stop(true);
    await workspace.shutdown();
  }
}
afterEach(async () => {
  await stopAll();
  for (const home of homes.splice(0)) await rm(home, { recursive: true, force: true });
});

async function fixture(answer: () => unknown = () => ({ items: [item] })) {
  const home = await mkdtemp(join(tmpdir(), "openhack-mast-diagnosis-"));
  homes.push(home);
  const id = crypto.randomUUID(), runId = crypto.randomUUID();
  const folder = join(home, "pentests", id, "runs", runId);
  const save = (patch: object = {}) => writeFile(folder + ".json", JSON.stringify({
    id: runId, engagementId: id, state: "complete", finishedAt: "2026-01-02T03:04:05Z", ...patch,
  }));
  const settingsFile = join(home, "settings.json");
  const configure = (model: string, customEndpoints: object[] = []) => writeFile(settingsFile,
    JSON.stringify({ provider: "openai", model, reasoning: "high", context: secret, customEndpoints }));
  const report = (status: string) => writeFile(join(folder, "report.json"),
    JSON.stringify({ verification: { status }, notes: secret }));
  await mkdir(folder, { recursive: true });
  await configure("audit-test");
  await save();
  await report("incomplete");
  await writeFile(join(folder, "events.jsonl"), JSON.stringify({ event: "phase", text: secret }));
  await writeFile(join(folder, "transcript.jsonl"), JSON.stringify({ event: "tool_started", command: secret }));
  const calls: (ModelChoice & { reasoning?: string; text: string; steps: number; allowTools?: boolean })[] = [];
  function start() {
    const workspace = new LocalWorkspace({ home, listModels: async () => [], clientFactory(settings): AgentClient {
      return { async run<T>(options: AgentOptions<T>) {
        await options.beforeRequest?.();
        calls.push({ provider: settings.provider, model: settings.model, reasoning: settings.reasoning, text: options.system + "\n" + options.prompt,
          steps: options.steps, allowTools: options.allowTools });
        await Bun.sleep(10);
        return options.schema.parse(answer());
      } };
    } });
    const server = startDashboard({ workspace, port: 0 });
    instances.push({ server, workspace });
    const url = `http://127.0.0.1:${server.port}/api/pentests/${id}/runs/${runId}/mast/diagnosis`;
    const post = (body: object) => fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
    const view = async (selection?: ModelChoice) => {
      const response = await fetch(selection ? url + "?" + new URLSearchParams(selection) : url, { headers });
      expect(response.status).toBe(200);
      return await response.json() as View;
    };
    return { url, post, view };
  }
  return { ...start(), start, save, configure, report, calls, id, runId, folder, settingsFile };
}

test("diagnosis requires a closed run, explicit consent and a current archive and provider", async () => {
  const app = await fixture();
  const view = await app.view();
  expect(view.status).toBe("idle");
  expect(view.target.model).toBe("audit-test");
  const body = consent(view);
  expect((await fetch(app.url, { method: "POST", body: JSON.stringify(body) })).status).toBe(403);
  expect((await app.post({ ...body, consent: false })).status).toBe(400);
  expect((await app.post({ ...body, prompt: secret })).status).toBe(400);
  for (const patch of [{ state: "running" }, { state: "queued" }, { paused: "usage" }, { finishedAt: null }]) {
    await app.save(patch);
    expect((await fetch(app.url, { headers })).status).toBe(409);
    expect((await app.post(body)).status).toBe(409);
  }
  await app.save();
  await app.configure("different-model");
  expect((await app.post(body)).status).toBe(409);
  await app.configure("audit-test");
  await app.report("partial_verification");
  expect((await app.post(body)).status).toBe(409);
  expect(app.calls).toHaveLength(0);
});

test("diagnosis sends only anonymous evidence once and reuses the result after a restart", async () => {
  const app = await fixture();
  const body = consent(await app.view());
  expect(app.calls).toHaveLength(0);
  await Promise.all([app.post(body), app.post(body)]);
  const ready = await app.view();
  expect(ready.status).toBe("ready");
  expect(JSON.stringify(ready.result)).toContain(item.hypothesis);
  expect(app.calls).toHaveLength(1);
  const call = app.calls[0]!;
  expect(call).toMatchObject({ model: "audit-test", steps: 0, allowTools: false });
  expect(call.text).toContain("E1");
  expect(call.text).toContain("3.2");
  for (const privateValue of [secret, app.id, app.runId, body.revision]) expect(call.text).not.toContain(privateValue);
  await stopAll();
  const restarted = app.start();
  expect((await restarted.view()).result).toEqual(ready.result);
  await restarted.post(body);
  expect(app.calls).toHaveLength(1);
  await app.report("partial_verification");
  expect((await restarted.view()).status).toBe("idle");
  expect(app.calls).toHaveLength(1);
});

for (const [description, answer] of [
  ["unknown evidence", () => ({ items: [{ ...item, evidence: "E999" }] })],
  ["malformed response", () => ({ items: [{ ...item, criterion: "" }] })],
  ["provider error", () => { throw new Error(secret); }],
] as const) {
  test(`diagnosis with ${description} exposes no raw error or fabricated conclusion`, async () => {
    const app = await fixture(answer);
    const response = await app.post(consent(await app.view()));
    expect(await response.text()).not.toContain(secret);
    const view = await app.view();
    expect(["failed", "uncertain"]).toContain(view.status);
    expect(JSON.stringify(view)).not.toContain(secret);
    expect(view.result).toBeFalsy();
    expect(app.calls).toHaveLength(1);
  });
}

test("an interrupted call is never retried on reload, replay or stale manual retry", async () => {
  let fail = true;
  const app = await fixture(() => {
    if (fail) throw new Error(secret);
    return { items: [item] };
  });
  const body = consent(await app.view());
  await app.post(body);
  const interrupted = await app.view();
  expect(interrupted.status).toBe("uncertain");
  expect(interrupted.retry).toBeTruthy();
  await app.post(body);
  await app.post({ ...body, retry: crypto.randomUUID() });
  expect(app.calls).toHaveLength(1);
  fail = false;
  const retry = { ...body, retry: interrupted.retry };
  await Promise.all([app.post(retry), app.post(retry)]);
  expect((await app.view()).status).toBe("ready");
  await app.post(retry);
  expect(app.calls).toHaveLength(2);
});

test("no provider call without eligible evidence, even when a request is posted directly", async () => {
  const app = await fixture();
  await app.report("complete");
  const empty = await app.view();
  expect(empty.status).toBe("empty");
  await app.post(consent(empty));
  expect(app.calls).toHaveLength(0);
});

test("a repeated task yields only counters and a local evidence anchor without journal text or line IDs", async () => {
  const app = await fixture();
  const node = { event: "graph", op: "node", kind: "intent", id: secret };
  const update = (status: string) => ({ ...node, op: "update", data: { status, reason: secret } });
  await writeFile(join(app.folder, "events.jsonl"), [node, update("clean"), update("open")]
    .map(row => JSON.stringify(row)).join("\n"));
  const view = await app.view();
  await app.post(consent(view));
  const prompt = app.calls[0]!.text;
  expect(prompt).toContain('"mode":"1.3"');
  expect(prompt).toContain('"matchedSource":false');
  expect(prompt).not.toContain(secret);
  expect(prompt).not.toContain("events.jsonl");
  expect(prompt).not.toContain("events.3");
  expect(JSON.stringify((await app.view()).result)).toContain("1.3@events.3");
});

test("declines duplicate priority claims and responses with apparent credentials", async () => {
  for (const items of [[item, item], [{ ...item, test: "Bearer example-private-bearer" }]]) {
    const app = await fixture(() => ({ items }));
    await app.post(consent(await app.view()));
    const view = await app.view();
    expect(view.status).toBe("failed");
    expect(view.result).toBeUndefined();
    expect(JSON.stringify(view)).not.toContain("example-private-bearer");
  }
});

test("audit-only choices isolate results for each provider and model without changing settings or the run", async () => {
  let sequence = 0;
  const app = await fixture(() => ({ items: [{ ...item, hypothesis: item.hypothesis + " " + ++sequence }] }));
  const files = [app.settingsFile, app.folder + ".json", join(app.folder, "report.json")];
  const contents = () => Promise.all(files.map(path => readFile(path, "utf8")));
  const original = await contents();
  const choices = [
    { provider: "openai", model: "audit-test" },
    { provider: "openai", model: "audit-other" },
    { provider: "anthropic", model: "audit-other" },
  ];
  const defaults = await app.view();
  const targets = await Promise.all(choices.map(choice => app.view(choice)));
  expect(targets[0]?.target).toEqual(defaults.target);
  expect(new Set(targets.map(view => view.target.id)).size).toBe(3);
  expect(app.calls).toHaveLength(0);
  const receipts = [];
  for (const selection of choices) {
    const view = await app.view(selection);
    expect(view.target).toMatchObject(selection);
    expect(view.status).toBe("idle");
    const response = await app.post({ ...consent(view), selection });
    expect(response.status).toBe(200);
    const ready = await response.json() as View;
    expect(ready.status).toBe("ready");
    receipts.push(ready.result);
  }
  expect(app.calls.map(({ provider, model }) => ({ provider, model }))).toEqual(choices);
  expect(app.calls.map(call => call.reasoning)).toEqual(["high", undefined, undefined]);
  expect(new Set(receipts.map(value => JSON.stringify(value))).size).toBe(3);
  await stopAll();
  const restarted = app.start();
  for (const [index, choice] of choices.entries()) {
    const saved = await restarted.view(choice);
    expect(saved.result).toEqual(receipts[index]);
    await restarted.post({ ...consent(saved), selection: choice });
  }
  expect((await restarted.view()).result).toEqual(receipts[0]);
  expect(app.calls).toHaveLength(3);
  expect(await contents()).toEqual(original);
});

test("consent cannot be reused for a different audit model, provider or default", async () => {
  const app = await fixture();
  const selection = { provider: "anthropic", model: "review" };
  const body = consent(await app.view(selection));
  expect((await app.post(body)).status).toBe(409);
  expect((await app.post({ ...body, selection: { ...selection, model: "other" } })).status).toBe(409);
  expect((await app.post({ ...body, selection: { ...selection, provider: "openai" } })).status).toBe(409);
  expect(app.calls).toHaveLength(0);
});

test("custom audit consent binds the saved endpoint URL even when the UUID stays the same", async () => {
  const app = await fixture();
  const endpoint = { id: crypto.randomUUID(), name: "Test", baseUrl: "https://a.invalid/v1", auth: "none", api: "chat_completions" };
  const selection = { provider: "custom:" + endpoint.id, model: "org/model:release" };
  await app.configure("audit-test", [endpoint]);
  const initial = await app.view(selection);
  expect(initial.target).toMatchObject(selection);
  const body = { ...consent(initial), selection };
  await app.configure("audit-test", [{ ...endpoint, baseUrl: "https://b.invalid/v1" }]);
  const moved = await app.view(selection);
  expect(moved.target.id).not.toBe(initial.target.id);
  expect((await app.post(body)).status).toBe(409);
  await app.configure("audit-test");
  expect((await fetch(app.url + "?" + new URLSearchParams(selection), { headers })).status).toBe(409);
  expect((await app.post({ ...consent(moved), selection })).status).toBe(409);
  expect(app.calls).toHaveLength(0);
  await app.configure("audit-test", [endpoint]);
  expect((await app.post(body)).status).toBe(200);
  expect(app.calls[0]).toMatchObject(selection);
  expect(app.calls).toHaveLength(1);
});

test("diagnosis rejects incomplete, unknown and ambiguous model selections without dispatching", async () => {
  const app = await fixture();
  const body = consent(await app.view());
  for (const selection of [
    { model: "x" }, { provider: "openai" }, { provider: "unknown", model: "x" },
    { provider: "custom:missing", model: "x" }, { provider: "openai", model: " " },
    { provider: "openai", model: "x", baseUrl: "https://unexpected.invalid" },
  ]) {
    const query = new URLSearchParams(Object.entries(selection));
    expect((await fetch(app.url + "?" + query, { headers })).status).toBe(400);
    expect((await app.post({ ...body, selection })).status).toBe(400);
  }
  const url = app.url + "?provider=openai&model=x";
  expect((await fetch(url + "&model=y", { headers })).status).toBe(400);
  expect((await fetch(url, { headers, method: "POST", body: JSON.stringify(body) })).status).toBe(400);
  expect(app.calls).toHaveLength(0);
});
