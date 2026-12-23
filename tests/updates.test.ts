import { afterEach, expect, test } from "bun:test";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, readdir, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { RELEASE_KEYS, Updater, isForkRemoteUrl, newer, releaseTarget, signedByOpenHack, signedMessage } from "../src/core/updates";
import { startDashboard, type DashboardWorkspace } from "../src/server";

const roots: string[] = [];
const servers: Bun.Server<void>[] = [];
afterEach(async () => {
  for (const server of servers.splice(0)) server.stop(true);
  await Promise.all(roots.splice(0).map(root => rm(root, { recursive: true, force: true })));
});

// A key made for these tests stands in for OpenHack's release key.
const testKey = generateKeyPairSync("ed25519");
const keys = [testKey.publicKey.export({ type: "spki", format: "der" }).toString("base64")];

/** A release archive whose "executable" is a script that prints its version, and a fake GitHub that serves it. */
async function release(version: string, options: { prints?: string; checksum?: string; signature?: "none" | "stranger" | "endless" } = {}) {
  const root = await realpath(await mkdtemp(join(tmpdir(), "openhack-update-")));
  roots.push(root);
  const name = `openhack-${version}-test-x64`;
  await mkdir(join(root, "build", name), { recursive: true });
  await writeFile(join(root, "build", name, "openhack"), `#!/bin/sh\necho ${options.prints ?? version}\n`);
  for (const notice of ["LICENSE", "THIRD_PARTY_NOTICES.md", "BUN-LICENSE.md", "FONT-LICENSE.txt", "DEPENDENCY-LICENSES.txt"]) await writeFile(join(root, "build", name, notice), `${notice} for ${version}\n`);
  const packed = Bun.spawnSync(["tar", "-czf", join(root, "archive.tar.gz"), "-C", join(root, "build"), name]);
  expect(packed.exitCode).toBe(0);
  const archive = await readFile(join(root, "archive.tar.gz"));
  const sha = options.checksum ?? createHash("sha256").update(archive).digest("hex");
  const requests: string[] = [];
  let served = 0;
  const fake = (async (input: RequestInfo | URL) => {
    const url = String(input);
    requests.push(url);
    if (url === "https://api.github.com/repos/MathBorgess/OpenHack/releases/latest") return Response.json({ tag_name: `v${version}` });
    if (url.endsWith(`/v${version}/${name}.tar.gz`)) return new Response(archive, { headers: { "content-length": String(archive.byteLength) } });
    if (url.endsWith(`/v${version}/${name}.tar.gz.sha256`)) return new Response(`${sha}  ${name}.tar.gz\n`);
    if (url.endsWith(`/v${version}/${name}.tar.gz.sig`) && options.signature === "endless") {
      // A file that never ends, with no length announced: it must be dropped after a few bytes.
      return new Response(new ReadableStream<Uint8Array>({ pull(controller) { served += 65536; controller.enqueue(new Uint8Array(65536).fill(65)); } }));
    }
    if (url.endsWith(`/v${version}/${name}.tar.gz.sig`) && options.signature !== "none") {
      const signer = options.signature === "stranger" ? generateKeyPairSync("ed25519").privateKey : testKey.privateKey;
      return new Response(`${sign(null, signedMessage(`${name}.tar.gz`, sha), signer).toString("base64")}\n`);
    }
    return new Response("not found", { status: 404 });
  }) as typeof fetch;
  const bin = join(root, "bin");
  await mkdir(bin);
  const execPath = join(bin, "openhack");
  await writeFile(execPath, "#!/bin/sh\necho old\n");
  await chmod(execPath, 0o755);
  const home = join(root, "home");
  return { root, home, bin, execPath, fake, requests, served: () => served };
}

test("versions compare as numbers, and only stable releases count", () => {
  expect(newer("2.10.0", "2.9.9")).toBe(true);
  expect(newer("2.1.0", "2.1.0")).toBe(false);
  expect(newer("2.0.9", "2.1.0")).toBe(false);
  expect(newer("3.0.0-beta.1", "2.1.0")).toBe(false);
  expect(releaseTarget("darwin", "arm64")).toBe("darwin-arm64");
  expect(releaseTarget("win32", "x64")).toBeUndefined();
});

test("an update is downloaded, checked, and swapped in for the running executable", async () => {
  const app = await release("9.9.9");
  let restarted = 0;
  const updater = new Updater({ home: app.home, version: "2.1.0", standalone: true, execPath: app.execPath, target: "test-x64", fetch: app.fake, keys, afterInstall: async () => { restarted++; } });
  const before = await updater.view();
  expect(before).toMatchObject({ current: "2.1.0", latest: "9.9.9", available: true, canInstall: true, state: "idle" });
  const after = await updater.install();
  expect(after.state).toBe("restarting");
  expect(restarted).toBe(1);
  expect(await readFile(app.execPath, "utf8")).toContain("echo 9.9.9");
  expect(await readFile(join(app.bin, "openhack-licenses", "LICENSE"), "utf8")).toBe("LICENSE for 9.9.9\n");
  // Nothing staged is left beside the executable.
  expect((await readdir(app.bin)).sort()).toEqual(["openhack", "openhack-licenses"]);
});

test("a download that does not match its checksum changes nothing", async () => {
  const app = await release("9.9.9", { checksum: "0".repeat(64) });
  const updater = new Updater({ home: app.home, version: "2.1.0", standalone: true, execPath: app.execPath, target: "test-x64", fetch: app.fake, keys });
  await expect(updater.install()).rejects.toThrow("did not match its published checksum");
  expect(await readFile(app.execPath, "utf8")).toContain("echo old");
  expect(await readdir(app.bin)).toEqual(["openhack"]);
  expect((await updater.view()).state).toBe("failed");
});

test("a release OpenHack did not sign is not installed, even when its checksum matches", async () => {
  // Someone able to publish a release can publish a matching checksum beside it, but cannot sign it.
  for (const signature of ["none", "stranger"] as const) {
    const app = await release("9.9.9", { signature });
    const updater = new Updater({ home: app.home, version: "2.1.0", standalone: true, execPath: app.execPath, target: "test-x64", fetch: app.fake, keys });
    await expect(updater.install()).rejects.toThrow(signature === "none" ? "has no OpenHack signature" : "is not signed by OpenHack");
    expect(await readFile(app.execPath, "utf8")).toContain("echo old");
    expect(await readdir(app.bin)).toEqual(["openhack"]);
  }
  // A signature is for one archive: it does not carry over to another name or another file.
  const digest = "a".repeat(64);
  const signature = sign(null, signedMessage("openhack-9.9.9-test-x64.tar.gz", digest), testKey.privateKey).toString("base64");
  expect(signedByOpenHack("openhack-9.9.9-test-x64.tar.gz", digest, signature, keys)).toBe(true);
  expect(signedByOpenHack("openhack-9.9.8-test-x64.tar.gz", digest, signature, keys)).toBe(false);
  expect(signedByOpenHack("openhack-9.9.9-test-x64.tar.gz", "b".repeat(64), signature, keys)).toBe(false);
  expect(signedByOpenHack("openhack-9.9.9-test-x64.tar.gz", digest, signature)).toBe(false);
  expect(signedByOpenHack("openhack-9.9.9-test-x64.tar.gz", digest, "not a signature", keys)).toBe(false);
  expect(RELEASE_KEYS.length).toBeGreaterThan(0);
});

test("an oversized signature file is dropped instead of being read into memory", async () => {
  const app = await release("9.9.9", { signature: "endless" });
  const updater = new Updater({ home: app.home, version: "2.1.0", standalone: true, execPath: app.execPath, target: "test-x64", fetch: app.fake, keys });
  await expect(updater.install()).rejects.toThrow("A release file is larger than expected.");
  expect(app.served()).toBeLessThan(1024 * 1024);
  expect(await readFile(app.execPath, "utf8")).toContain("echo old");
});

test("a download that reports another version is not installed", async () => {
  const app = await release("9.9.9", { prints: "1.0.0" });
  const updater = new Updater({ home: app.home, version: "2.1.0", standalone: true, execPath: app.execPath, target: "test-x64", fetch: app.fake, keys });
  await expect(updater.install()).rejects.toThrow("did not start on this system");
  expect(await readFile(app.execPath, "utf8")).toContain("echo old");
});

test("the newest version is not installed again, and a source checkout updates from main", async () => {
  const app = await release("2.1.0");
  const current = new Updater({ home: app.home, version: "2.1.0", standalone: true, execPath: app.execPath, target: "test-x64", fetch: app.fake, keys });
  expect((await current.view()).available).toBe(false);
  await expect(current.install()).rejects.toThrow("already up to date");
  const commands: string[] = [];
  const git = async (args: string[]) => {
    commands.push(args.join(" "));
    if (args[0] === "fetch") return "";
    if (args[0] === "status") return "";
    if (args[0] === "rev-parse" && args[1] === "origin/main") return "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    if (args[0] === "rev-parse" && args[1] === "HEAD") return "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n";
    if (args[0] === "rev-parse" && args[1] === "--abbrev-ref") return "main\n";
    if (args[0] === "checkout" || args[0] === "pull") return "";
    throw new Error(`unexpected git ${args.join(" ")}`);
  };
  const ran: string[] = [];
  const source = new Updater({
    home: app.home, version: "2.0.0", standalone: false, execPath: app.execPath, sourceRoot: app.root, git,
    run: async (command, args) => { ran.push([command, ...args].join(" ")); },
  });
  expect(await source.view({ check: true })).toMatchObject({ available: true, canInstall: true, latest: "aaaaaaa" });
  await source.install();
  expect(commands).toContain("checkout main");
  expect(commands).toContain("pull --ff-only origin main");
  expect(ran).toEqual(["bun install --frozen-lockfile", "bun run build"]);
  expect(await readFile(app.execPath, "utf8")).toContain("echo old");
});

test("a dirty clone is not updated from main", async () => {
  const app = await release("2.1.0");
  const source = new Updater({
    home: app.home, version: "2.0.0", standalone: false, execPath: app.execPath, sourceRoot: app.root,
    git: async args => {
      if (args[0] === "fetch") return "";
      if (args[0] === "status") return " M README.md\n";
      if (args[0] === "rev-parse" && args[1] === "origin/main") return "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
      if (args[0] === "rev-parse" && args[1] === "HEAD") return "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n";
      if (args[0] === "rev-parse") return "main\n";
      return "";
    },
  });
  expect(await source.view({ check: true })).toMatchObject({ available: true, canInstall: false, reason: "This clone has uncommitted changes. Commit or stash them, then update from main." });
  await expect(source.install()).rejects.toThrow("git checkout main && git pull --ff-only origin main && bun install --frozen-lockfile && bun run build");
});

test("with automatic checks off nothing is asked until the person asks, and one answer is reused", async () => {
  const app = await release("9.9.9");
  const off = new Updater({ home: app.home, version: "2.1.0", standalone: true, execPath: app.execPath, target: "test-x64", fetch: app.fake, keys, automatic: async () => false });
  expect(await off.view()).toMatchObject({ available: false, automatic: false });
  expect(app.requests).toEqual([]);
  expect((await off.view({ check: true })).latest).toBe("9.9.9");
  expect(app.requests).toHaveLength(1);
  // A second copy reads the saved answer instead of asking again.
  const next = new Updater({ home: app.home, version: "2.1.0", standalone: true, execPath: app.execPath, target: "test-x64", fetch: app.fake, keys });
  expect((await next.view()).latest).toBe("9.9.9");
  expect(app.requests).toHaveLength(1);
});

test("a failed check says so and keeps the last known version", async () => {
  const app = await release("9.9.9");
  let down = false;
  const flaky = (async (input: RequestInfo | URL) => { if (down) throw new Error("fetch failed"); return app.fake(input); }) as typeof fetch;
  const updater = new Updater({ home: app.home, version: "2.1.0", standalone: true, execPath: app.execPath, target: "test-x64", fetch: flaky, keys });
  expect((await updater.view()).latest).toBe("9.9.9");
  down = true;
  const view = await updater.view({ check: true });
  expect(view).toMatchObject({ latest: "9.9.9", available: true, error: "Could not check for updates. Check your connection and try again." });
});

test("the dashboard reports, checks and starts an update, and refuses while work is running", async () => {
  const calls: string[] = [];
  const view = { current: "2.1.0", latest: "9.9.9", available: true, canInstall: true, command: "curl", automatic: true, state: "idle" as const };
  const updater = { busy: false, view: async (options?: { check?: boolean }) => { calls.push(options?.check ? "check" : "view"); return view; }, install: async () => { calls.push("install"); return view; } };
  let active = 1;
  const server = startDashboard({ workspace: {} as DashboardWorkspace, port: 0, updater, lifecycle: { home: "/fixture", instanceId: "i", token: "t", activeScans: () => active, shutdown: async () => {} } });
  servers.push(server);
  const url = `http://127.0.0.1:${server.port}/api/update`;
  const headers = { "Content-Type": "application/json", "X-OpenHack-Client": "dashboard" };
  expect(await fetch(url).then(response => response.json())).toEqual({ update: view });
  expect((await fetch(`${url}/check`, { method: "POST", headers, body: "{}" })).status).toBe(200);
  const refused = await fetch(`${url}/install`, { method: "POST", headers, body: "{}" });
  expect(refused.status).toBe(409);
  expect(await refused.json()).toEqual({ error: "A scan or pentest is running. Update when it finishes." });
  expect(calls).not.toContain("install");
  active = 0;
  expect((await fetch(`${url}/install`, { method: "POST", headers, body: "{}" })).status).toBe(202);
  expect(calls).toContain("install");
  // Like every other change, it is refused without the dashboard's own header.
  expect((await fetch(`${url}/install`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" })).status).toBe(403);
  const bare = startDashboard({ workspace: {} as DashboardWorkspace, port: 0 });
  servers.push(bare);
  expect((await fetch(`http://127.0.0.1:${bare.port}/api/update`)).status).toBe(404);
});

test("nothing new starts in the dashboard while an update is installing", async () => {
  const view = { current: "2.1.0", latest: "9.9.9", available: true, canInstall: true, command: "curl", automatic: true, state: "downloading" as const };
  const updater = { busy: true, view: async () => view, install: async () => view };
  let started = 0;
  const workspace = { startScan: async () => { started++; return {}; } } as unknown as DashboardWorkspace;
  const server = startDashboard({ workspace, port: 0, updater });
  servers.push(server);
  const base = `http://127.0.0.1:${server.port}/api`;
  const headers = { "Content-Type": "application/json", "X-OpenHack-Client": "dashboard" };
  // The restart that ends an update would stop a scan started now, so it is refused until then.
  const refused = await fetch(`${base}/scans`, { method: "POST", headers, body: JSON.stringify({ path: "/fixture" }) });
  expect(refused.status).toBe(409);
  expect(await refused.json()).toEqual({ error: "OpenHack is updating. Try again when it has restarted." });
  expect(started).toBe(0);
  // Reading, and following the update itself, still work.
  expect((await fetch(`${base}/update`)).status).toBe(200);
  expect((await fetch(`${base}/health`)).status).not.toBe(409);
  updater.busy = false;
  expect((await fetch(`${base}/scans`, { method: "POST", headers, body: JSON.stringify({ path: "/fixture" }) })).status).not.toBe(409);
});

test("isForkRemoteUrl accepts only MathBorgess/OpenHack GitHub URLs", () => {
  expect(isForkRemoteUrl("https://github.com/MathBorgess/OpenHack.git")).toBe(true);
  expect(isForkRemoteUrl("https://github.com/mathborgess/openhack")).toBe(true);
  expect(isForkRemoteUrl("git@github.com:MathBorgess/OpenHack.git")).toBe(true);
  expect(isForkRemoteUrl("ssh://git@github.com/MathBorgess/OpenHack.git")).toBe(true);
  expect(isForkRemoteUrl("https://github.com/openhackai/OpenHack.git")).toBe(false);
  expect(isForkRemoteUrl("https://evil.example/MathBorgess/OpenHack.git")).toBe(false);
});

test("real git clone updates from MathBorgess/OpenHack main even from a feature branch, wrong origin, or rollback", async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), "openhack-git-update-")));
  roots.push(root);
  const gitSync = (args: string[], cwd: string) => {
    const out = Bun.spawnSync(["git", ...args], {
      cwd,
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: "Test", GIT_AUTHOR_EMAIL: "test@example.com",
        GIT_COMMITTER_NAME: "Test", GIT_COMMITTER_EMAIL: "test@example.com",
      },
    });
    expect(out.exitCode).toBe(0);
    return out.stdout.toString("utf8").trim();
  };

  // Seed bare fork repo (simulating MathBorgess/OpenHack) and an unrelated bare upstream repo.
  const forkBare = join(root, "fork.git");
  const upstreamBare = join(root, "upstream.git");
  const seed = join(root, "seed");
  await mkdir(forkBare); await mkdir(upstreamBare); await mkdir(seed);
  gitSync(["init", "--bare", "--initial-branch=main"], forkBare);
  gitSync(["init", "--bare", "--initial-branch=main"], upstreamBare);
  gitSync(["init", "--initial-branch=main"], seed);
  await writeFile(join(seed, "version.txt"), "v1\n");
  gitSync(["add", "."], seed);
  gitSync(["commit", "-m", "v1"], seed);
  gitSync(["remote", "add", "fork", forkBare], seed);
  gitSync(["remote", "add", "upstream", upstreamBare], seed);
  gitSync(["push", "fork", "main"], seed);
  gitSync(["push", "upstream", "main"], seed);

  // Clone from fork, switch to a feature branch, then advance fork main to v2 (while upstream stays at v1).
  const clone = join(root, "clone");
  gitSync(["clone", forkBare, clone], root);
  gitSync(["checkout", "-b", "feature/work"], clone);
  await writeFile(join(seed, "version.txt"), "v2-from-fork-main\n");
  gitSync(["add", "."], seed);
  gitSync(["commit", "-m", "v2"], seed);
  const forkV2 = gitSync(["rev-parse", "HEAD"], seed);
  gitSync(["push", "fork", "main"], seed);

  // 1. Update from a feature branch when origin is the fork -> switches to main and fast-forwards to v2.
  const built: string[] = [];
  const home1 = join(root, "home1");
  const updater1 = new Updater({
    home: home1, version: "2.1.1", standalone: false, sourceRoot: clone, forkRemote: forkBare,
    run: async (_cmd, args) => { built.push(args.join(" ")); },
  });
  const checked = await updater1.view({ check: true });
  expect(checked).toMatchObject({ available: true, canInstall: true, latest: forkV2.slice(0, 7), branch: "feature/work" });
  await updater1.install();
  expect(gitSync(["rev-parse", "--abbrev-ref", "HEAD"], clone)).toBe("main");
  expect(gitSync(["rev-parse", "HEAD"], clone)).toBe(forkV2);
  expect(await readFile(join(clone, "version.txt"), "utf8")).toBe("v2-from-fork-main\n");
  expect(built).toEqual(["install --frozen-lockfile", "run build"]);

  // 2. Advance fork main to v3, point clone's origin to upstream (v1) -> updater still pulls v3 from forkRemote!
  await writeFile(join(seed, "version.txt"), "v3-from-fork-main\n");
  gitSync(["add", "."], seed);
  gitSync(["commit", "-m", "v3"], seed);
  const forkV3 = gitSync(["rev-parse", "HEAD"], seed);
  gitSync(["push", "fork", "main"], seed);
  gitSync(["remote", "set-url", "origin", upstreamBare], clone);

  // 2a. If build fails, rollback cleanly restores main to forkV2 without leaving detached HEAD.
  const failing = new Updater({
    home: join(root, "home-fail"), version: "2.1.1", standalone: false, sourceRoot: clone, forkRemote: forkBare,
    run: async (_cmd, args) => { if (args.includes("build")) throw new Error("build exploded"); },
  });
  await expect(failing.install()).rejects.toThrow("build exploded");
  expect(gitSync(["rev-parse", "--abbrev-ref", "HEAD"], clone)).toBe("main");
  expect(gitSync(["rev-parse", "HEAD"], clone)).toBe(forkV2);

  // 2b. Succeeding build fast-forwards main to forkV3 from forkRemote, ignoring upstream origin!
  const updater2 = new Updater({
    home: join(root, "home2"), version: "2.1.1", standalone: false, sourceRoot: clone, forkRemote: forkBare,
    run: async () => {},
  });
  expect(await updater2.view({ check: true })).toMatchObject({ available: true, latest: forkV3.slice(0, 7) });
  await updater2.install();
  expect(gitSync(["rev-parse", "--abbrev-ref", "HEAD"], clone)).toBe("main");
  expect(gitSync(["rev-parse", "HEAD"], clone)).toBe(forkV3);
  expect(await readFile(join(clone, "version.txt"), "utf8")).toBe("v3-from-fork-main\n");
});
