import { afterEach, expect, test } from "bun:test";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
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
type View = { revision: string; target: { id: string; model: string }; status: string; retry?: string; result?: unknown };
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
  const configure = (model: string) => writeFile(join(home, "settings.json"),
    JSON.stringify({ provider: "openai", model, context: secret }));
  const report = (status: string) => writeFile(join(folder, "report.json"),
    JSON.stringify({ verification: { status }, notes: secret }));
  await mkdir(folder, { recursive: true });
  await configure("audit-test");
  await save();
  await report("incomplete");
  await writeFile(join(folder, "events.jsonl"), JSON.stringify({ event: "phase", text: secret }));
  await writeFile(join(folder, "transcript.jsonl"), JSON.stringify({ event: "tool_started", command: secret }));
  const calls: { model: string; text: string; steps: number; allowTools?: boolean }[] = [];
  function start() {
    const workspace = new LocalWorkspace({ home, clientFactory(settings): AgentClient {
      return { async run<T>(options: AgentOptions<T>) {
        await options.beforeRequest?.();
        calls.push({ model: settings.model, text: options.system + "\n" + options.prompt,
          steps: options.steps, allowTools: options.allowTools });
        await Bun.sleep(10);
        return options.schema.parse(answer());
      } };
    } });
    const server = startDashboard({ workspace, port: 0 });
    instances.push({ server, workspace });
    const url = `http://127.0.0.1:${server.port}/api/pentests/${id}/runs/${runId}/mast/diagnosis`;
    const post = (body: object) => fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
    const view = async () => {
      const response = await fetch(url, { headers });
      expect(response.status).toBe(200);
      return await response.json() as View;
    };
    return { url, post, view };
  }
  return { ...start(), start, save, configure, report, calls, id, runId, folder };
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
