import { afterEach, expect, test } from "bun:test";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { engagementInputSchema } from "../src/shared/pentest";
import { LocalPentests } from "../src/harnesses/pentest/pentests";
import type { HarnessEngagement, HarnessLauncher } from "../src/harnesses/pentest/runner";

const roots: string[] = [];
afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

test("ctfConfigSchema validates prefix templates and rejects empty/malformed prefixes when enabled", () => {
  const base = {
    name: "CTF Challenge",
    targetUrl: "https://ctf.example.test",
    authorization: { authorizedBy: "Owner", confirmed: true as const },
  };

  expect(engagementInputSchema.parse({ ...base, ctf: { enabled: true, flagPrefix: "BBCTF(...)", stopOnCapture: true } }).ctf).toEqual({
    enabled: true,
    flagPrefix: "BBCTF(...)",
    stopOnCapture: true,
  });
  expect(engagementInputSchema.parse({ ...base, ctf: { enabled: true, flagPrefix: "FLAG{...}", stopOnCapture: false } }).ctf?.flagPrefix).toBe("FLAG{...}");
  expect(engagementInputSchema.parse({ ...base, ctf: { enabled: true, flagPrefix: "BBCTF" } }).ctf?.stopOnCapture).toBe(true);
  expect(engagementInputSchema.parse({ ...base, ctf: { enabled: false, flagPrefix: "" } }).ctf?.enabled).toBe(false);

  expect(() => engagementInputSchema.parse({ ...base, ctf: { enabled: true, flagPrefix: "" } })).toThrow();
  expect(() => engagementInputSchema.parse({ ...base, ctf: { enabled: true, flagPrefix: "bad prefix with spaces!!" } })).toThrow();
});

test("LocalPentests persists ctf config, forwards snake_case ctf to runner, and surfaces report.ctf & ctfCaptured", async () => {
  const home = await mkdtemp(join(tmpdir(), "openhack-ctf-mode-"));
  roots.push(home);

  let launchedEngagement: HarnessEngagement | undefined;
  const launcher: HarnessLauncher = (options) => {
    launchedEngagement = options.engagement;
    const done = (async () => {
      options.onEvent({
        at: "2026-12-30T14:00:00Z",
        event: "ctf_flag_captured",
        flag: "BBCTF(d3m0_flag_123)",
        verified: true,
        source: "tool_output",
        worker: "w1",
        tool: "http_request",
        text: "CTF flag captured (w1) via http_request: BBCTF(d3m0_flag_123)",
      });
      await mkdir(options.output, { recursive: true });
      await writeFile(
        join(options.output, "report.json"),
        JSON.stringify({
          state: "complete",
          findings: [],
          unproven: [],
          rejected: [],
          ctf: {
            enabled: true,
            flag_prefix: "BBCTF(...)",
            pattern_display: "BBCTF(...)",
            stop_on_capture: true,
            captured: true,
            verified_count: 1,
            flags: [
              {
                flag: "BBCTF(d3m0_flag_123)",
                source: "tool_output",
                verified: true,
                worker: "w1",
                tool: "http_request",
                endpoint: "/admin/flag",
                captured_at: "2026-12-30T14:00:00Z",
              },
            ],
          },
        }),
      );
      return 0;
    })();
    return { done, stop: () => {} };
  };

  const pentests = new LocalPentests({
    home,
    launcher,
    skipChecks: true,
    reach: async () => true,
    model: async () => ({
      ok: true,
      label: "Test",
      ref: "openai",
      model: "gpt-5",
      api: "responses",
      key: "test-key",
    }),
  });

  const created = await pentests.create({
    name: "BBCTF Web 01",
    targetUrl: "https://ctf.example.test",
    authorization: { authorizedBy: "Owner", confirmed: true },
    ctf: { enabled: true, flagPrefix: "BBCTF(...)", stopOnCapture: true },
  });
  expect(created.ctf).toEqual({ enabled: true, flagPrefix: "BBCTF(...)", stopOnCapture: true });

  const run = await pentests.startRun(created.id);
  // Wait for fake runner to finish
  for (let i = 0; i < 40; i++) {
    const detail = await pentests.getRun(created.id, run.id);
    if (detail.state !== "running") break;
    await new Promise((r) => setTimeout(r, 25));
  }

  expect(launchedEngagement?.ctf).toEqual({
    enabled: true,
    flag_prefix: "BBCTF(...)",
    stop_on_capture: true,
  });

  const detail = await pentests.getRun(created.id, run.id);
  expect(detail.report?.ctf?.captured).toBe(true);
  expect(detail.report?.ctf?.flags[0]?.flag).toBe("BBCTF(d3m0_flag_123)");

  const { runs } = await pentests.get(created.id);
  expect(runs[0]?.ctfCaptured).toBe(1);

  // Toggling CTF off via update removes ctf from subsequent runner engagements
  const updated = await pentests.update(created.id, {
    ctf: { enabled: false, flagPrefix: "", stopOnCapture: true },
  });
  expect(updated.ctf?.enabled).toBe(false);
  const rawStored = JSON.parse(await readFile(join(home, "pentests", created.id, "engagement.json"), "utf8"));
  expect(rawStored.ctf.enabled).toBe(false);
});
