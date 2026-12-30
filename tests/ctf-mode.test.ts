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

test("resumeRun enables CTF mode + flag prefix on an existing non-CTF run and merges captured flags across parts", async () => {
  const home = await mkdtemp(join(tmpdir(), "openhack-ctf-resume-"));
  roots.push(home);

  const launchedEngagements: HarnessEngagement[] = [];
  let partCalls = 0;
  const launcher: HarnessLauncher = (options) => {
    launchedEngagements.push(options.engagement);
    const callIdx = ++partCalls;
    const done = (async () => {
      await mkdir(options.output, { recursive: true });
      if (callIdx === 1) {
        // First part: non-CTF run paused at spend cap so it can be resumed
        await writeFile(
          join(options.output, "report.json"),
          JSON.stringify({
            state: "complete",
            stop_reason: "spend cap reached",
            findings: [],
            unproven: [],
            rejected: [],
            wall_seconds: 60,
          }),
        );
        options.onEvent({ at: "2026-12-30T14:01:00Z", event: "done", state: "complete" });
        return 0;
      } else {
        // Second (resumed) part: CTF enabled with BBCTF(...), captures a verified flag
        options.onEvent({
          at: "2026-12-30T14:30:00Z",
          event: "ctf_flag_captured",
          flag: "BBCTF(r3sum3d_fl4g_99)",
          verified: true,
          source: "tool_output",
          worker: "w2",
          tool: "bash",
          text: "CTF flag captured (w2) via bash: BBCTF(r3sum3d_fl4g_99)",
        });
        await writeFile(
          join(options.output, "report.json"),
          JSON.stringify({
            state: "complete",
            stop_reason: "ctf flag captured",
            findings: [],
            unproven: [],
            rejected: [],
            wall_seconds: 45,
            ctf: {
              enabled: true,
              flag_prefix: "BBCTF(...)",
              pattern_display: "BBCTF(...)",
              stop_on_capture: true,
              captured: true,
              verified_count: 1,
              flags: [
                {
                  flag: "BBCTF(r3sum3d_fl4g_99)",
                  source: "tool_output",
                  verified: true,
                  worker: "w2",
                  tool: "bash",
                  endpoint: "/secret",
                  captured_at: "2026-12-30T14:30:00Z",
                },
              ],
            },
          }),
        );
        options.onEvent({ at: "2026-12-30T14:31:00Z", event: "done", state: "complete" });
      }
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

  // Start as a normal non-CTF engagement
  const created = await pentests.create({
    name: "Regular to CTF Resume",
    targetUrl: "https://ctf.example.test",
    authorization: { authorizedBy: "Owner", confirmed: true },
  });
  expect(created.ctf).toBeUndefined();

  const run = await pentests.startRun(created.id);
  for (let i = 0; i < 40; i++) {
    const d = await pentests.getRun(created.id, run.id);
    if (d.state !== "running") break;
    await new Promise((r) => setTimeout(r, 25));
  }
  expect(launchedEngagements[0]?.ctf).toBeUndefined();

  // Resume the paused run while enabling CTF mode with BBCTF(...)
  await pentests.resumeRun(created.id, run.id, {
    ctf: { enabled: true, flagPrefix: "BBCTF(...)", stopOnCapture: true },
  });
  for (let i = 0; i < 40; i++) {
    const d = await pentests.getRun(created.id, run.id);
    if (d.state !== "running" && (d.resumes ?? 0) >= 1) break;
    await new Promise((r) => setTimeout(r, 25));
  }

  expect(launchedEngagements[1]?.ctf).toEqual({
    enabled: true,
    flag_prefix: "BBCTF(...)",
    stop_on_capture: true,
  });

  // Engagement persisted the new CTF setting AND merged report carries the captured flag
  const { pentest: afterPentest, runs } = await pentests.get(created.id);
  expect(afterPentest.ctf).toEqual({ enabled: true, flagPrefix: "BBCTF(...)", stopOnCapture: true });
  const detail = await pentests.getRun(created.id, run.id);
  expect(detail.report?.ctf?.captured).toBe(true);
  expect(detail.report?.ctf?.flags.map((f) => f.flag)).toEqual(["BBCTF(r3sum3d_fl4g_99)"]);
  expect(runs[0]?.ctfCaptured).toBe(1);
});
