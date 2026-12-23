import { spawn } from "node:child_process";
import { createHash, createPublicKey, verify } from "node:crypto";
import { constants, existsSync } from "node:fs";
import { access, chmod, mkdir, mkdtemp, lstat, open, realpath, rename, rm } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { basename } from "node:path";
import { z } from "zod";
import { atomicJson, isMissing, privateDirectory, readRegular } from "./files";
import { standalone as builtStandalone } from "../server/embedded";
import { version as builtVersion } from "../../package.json";
import { FORK_REMOTE, FORK_REPO, INSTALL_COMMAND, SOURCE_UPDATE_COMMAND, UPDATE_BRANCH, type UpdateView } from "../shared/updates";

const LATEST_URL = `https://api.github.com/repos/${FORK_REPO}/releases/latest`;
const DOWNLOAD_URL = `https://github.com/${FORK_REPO}/releases/download`;
const FORK_REF = `refs/remotes/openhack-fork/${UPDATE_BRANCH}`;
const NOTICES = ["LICENSE", "THIRD_PARTY_NOTICES.md", "BUN-LICENSE.md", "FONT-LICENSE.txt", "DEPENDENCY-LICENSES.txt"] as const;
/**
 * The keys OpenHack signs its releases with (Ed25519 public keys). An update is installed only when one of
 * them signed it, so a release changed by anyone else is refused even if its checksum was changed to match.
 * The private halves are held by OpenHack's maintainers and are never in this repository. To rotate, add the
 * new key here one release before signing with it.
 */
export const RELEASE_KEYS = ["MCowBQYDK2VwAyEAMyg0ZNrxS78cH/YhLpaKmCkIfi85E2p3Nf7ds8QrelI="] as const;
/** What a release signature covers: the archive's name, so one release cannot stand in for another, and its SHA-256. */
export const signedMessage = (archive: string, sha256: string) => Buffer.from(`${archive}\n${sha256}\n`);

/** True when one of the keys signed this archive name and digest. */
export function signedByOpenHack(archive: string, sha256: string, signature: string, keys: readonly string[] = RELEASE_KEYS): boolean {
  if (!/^[A-Za-z0-9+/]{86}==$/.test(signature.trim())) return false;
  const bytes = Buffer.from(signature.trim(), "base64");
  return keys.some(key => {
    try { return verify(null, signedMessage(archive, sha256), createPublicKey({ key: Buffer.from(key, "base64"), format: "der", type: "spki" }), bytes); }
    catch { return false; }
  });
}

const CHECK_EVERY_MS = 6 * 60 * 60 * 1000;
const MAX_ARCHIVE_BYTES = 400 * 1024 * 1024;
const stable = /^(\d+)\.(\d+)\.(\d+)$/;
const cacheSchema = z.object({ checkedAt: z.string(), latest: z.string().min(1).optional() }).strict();

/** True when `candidate` is a later stable release than `current`. */
export function newer(candidate: string, current: string): boolean {
  const a = stable.exec(candidate), b = stable.exec(current);
  if (!a || !b) return false;
  for (let index = 1; index <= 3; index++) {
    const difference = Number(a[index]) - Number(b[index]);
    if (difference) return difference > 0;
  }
  return false;
}

/** The release download for this machine, or undefined where none is published. */
export function releaseTarget(platform: string = process.platform, arch: string = process.arch): string | undefined {
  if ((platform !== "darwin" && platform !== "linux") || (arch !== "arm64" && arch !== "x64")) return undefined;
  return `${platform}-${arch}`;
}

export interface UpdaterOptions {
  home: string;
  version?: string;
  /** Only a release executable can replace itself; a source checkout is updated with git. */
  standalone?: boolean;
  execPath?: string;
  target?: string;
  fetch?: typeof fetch;
  /** The public keys a release may be signed with. */
  keys?: readonly string[];
  /** False when the person turned automatic checks off; a check they ask for still runs. */
  automatic?: () => Promise<boolean>;
  /** Runs once the new executable is in place: the dashboard restarts itself on it. */
  afterInstall?: () => Promise<void>;
  /** The git clone a source copy updates from. */
  sourceRoot?: string;
  /** Override the fork remote URL (used by tests with a local bare repository). */
  forkRemote?: string;
  git?: (args: string[], cwd: string) => Promise<string>;
  run?: (command: string, args: string[], cwd: string, timeoutMs: number) => Promise<void>;
}

/** True when a git remote URL points to this fork (HTTPS or SSH, case-insensitive). */
export function isForkRemoteUrl(url: string, forkRepo: string = FORK_REPO): boolean {
  const trimmed = url.trim().replace(/\/+$/, "");
  if (!trimmed) return false;
  const escaped = forkRepo.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`^(?:https://github\\.com/|ssh://git@github\\.com/|git@github\\.com:)${escaped}(?:\\.git)?$`, "i").test(trimmed);
}

function bunExecutable(execPath: string, standalone: boolean): string {
  if (!standalone && /^bun(?:\.exe)?$/i.test(basename(execPath))) return execPath;
  return "bun";
}

/** The clone that holds this source copy, if this process is running from one. */
export function sourceCheckoutRoot(start = import.meta.dir): string | undefined {
  for (const candidate of [resolve(start, "../.."), resolve(start, ".."), resolve(start)]) {
    if (existsSync(join(candidate, ".git")) && existsSync(join(candidate, "src", "cli", "index.ts"))) return candidate;
  }
  return undefined;
}

function runGit(args: string[], cwd: string): Promise<string> {
  return new Promise((resolveGit, reject) => {
    const child = spawn("git", args, { cwd, stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    let error = "";
    child.stdout.on("data", chunk => { if (output.length < 16_384) output += String(chunk); });
    child.stderr.on("data", chunk => { if (error.length < 4096) error += String(chunk); });
    child.once("error", () => reject(new Error("OpenHack needs git to update this clone.")));
    child.once("exit", code => code === 0 ? resolveGit(output) : reject(new Error(error.trim() || "git could not update this clone.")));
  });
}

function runIn(command: string, args: string[], cwd: string, timeoutMs: number): Promise<void> {
  return new Promise((resolveRun, reject) => {
    const child = spawn(command, args, { cwd, stdio: ["ignore", "ignore", "pipe"], timeout: timeoutMs });
    let error = "";
    child.stderr.on("data", chunk => { if (error.length < 4096) error += String(chunk); });
    child.once("error", () => reject(new Error(`${command} could not update this clone.`)));
    child.once("exit", code => code === 0 ? resolveRun() : reject(new Error(error.trim() || `${command} could not update this clone.`)));
  });
}

export class Updater {
  private readonly home: string;
  readonly current: string;
  private readonly standalone: boolean;
  private readonly execPath: string;
  private readonly target?: string;
  private readonly fetcher: typeof fetch;
  private readonly keys: readonly string[];
  private readonly automatic: () => Promise<boolean>;
  private readonly afterInstall?: () => Promise<void>;
  private readonly sourceRoot?: string;
  private readonly forkRemote: string;
  private readonly git: (args: string[], cwd: string) => Promise<string>;
  private readonly run: (command: string, args: string[], cwd: string, timeoutMs: number) => Promise<void>;
  private latest?: string;
  private checkedAt?: string;
  private loaded = false;
  private checking?: Promise<boolean>;
  private sourceAvailable = false;
  private sourceBuildFailed = false;
  private sourceBranch?: string;
  private sourceCommit?: string;
  private resolvedRemote?: { remote: string; ref: string; isOrigin: boolean };
  private state: UpdateView["state"] = "idle";
  private progress?: number;
  private error?: string;

  constructor(options: UpdaterOptions) {
    this.home = options.home;
    this.current = options.version ?? builtVersion;
    this.standalone = options.standalone ?? builtStandalone;
    this.execPath = options.execPath ?? process.execPath;
    this.target = "target" in options ? options.target : releaseTarget();
    this.fetcher = options.fetch ?? fetch;
    this.keys = options.keys ?? RELEASE_KEYS;
    this.automatic = options.automatic ?? (async () => process.env.OPENHACK_NO_UPDATE_CHECK !== "1");
    this.afterInstall = options.afterInstall;
    this.sourceRoot = options.sourceRoot ?? (this.standalone ? undefined : sourceCheckoutRoot());
    this.forkRemote = options.forkRemote ?? FORK_REMOTE;
    this.git = options.git ?? runGit;
    this.run = options.run ?? runIn;
  }

  private get cachePath(): string { return join(this.home, "updates.json"); }

  private async load(): Promise<void> {
    if (this.loaded) return;
    this.loaded = true;
    try {
      const parsed = cacheSchema.safeParse(JSON.parse(await readRegular(this.cachePath, 4096)));
      if (parsed.success) { this.latest = parsed.data.latest; this.checkedAt = parsed.data.checkedAt; }
    } catch { /* no earlier check, or an unreadable one: check again */ }
  }

  /** Asks this fork's main, or a published fork release, and says whether it answered. A failed check keeps the last known answer. */
  private check(): Promise<boolean> {
    this.checking ??= (async () => {
      try {
        if (!this.standalone) {
          await this.checkSource();
          return true;
        }
        const response = await this.fetcher(LATEST_URL, {
          headers: { Accept: "application/vnd.github+json", "User-Agent": "openhack-updater" },
          signal: AbortSignal.timeout(8000),
        });
        if (!response.ok) { await response.body?.cancel(); throw new Error(`status ${response.status}`); }
        const text = await small(response, 2 * 1024 * 1024);
        const tag = z.object({ tag_name: z.string() }).parse(JSON.parse(text)).tag_name.replace(/^v/, "");
        if (!stable.test(tag)) throw new Error("not a stable release");
        this.latest = tag;
        this.checkedAt = new Date().toISOString();
        if (!this.busy) this.error = undefined;
        await privateDirectory(this.home);
        await atomicJson(this.cachePath, { checkedAt: this.checkedAt, latest: this.latest });
        return true;
      } catch {
        if (!this.busy && this.state !== "failed") this.error = "Could not check for updates. Check your connection and try again.";
        return false;
      } finally { this.checking = undefined; }
    })();
    return this.checking;
  }

  private async checkSource(): Promise<void> {
    await this.readSourceStatus(true);
    this.checkedAt = new Date().toISOString();
    if (!this.busy) this.error = undefined;
    await privateDirectory(this.home);
    await atomicJson(this.cachePath, { checkedAt: this.checkedAt, latest: this.latest });
  }

  /** Resolves the remote pointing to MathBorgess/OpenHack so updates never pull upstream by mistake. */
  private async resolveForkRemote(root: string): Promise<{ remote: string; ref: string; isOrigin: boolean }> {
    const matchesFork = (url: string) => {
      const normalized = url.trim().replace(/\/+$/, "");
      return normalized === this.forkRemote.replace(/\/+$/, "") || isForkRemoteUrl(normalized);
    };
    const originUrl = await this.git(["remote", "get-url", "origin"], root).then(out => out.trim()).catch(() => undefined);
    if (originUrl === "") {
      // A real `git remote get-url origin` never exits 0 with an empty URL; treat stubbed mocks as origin.
      return { remote: "origin", ref: `origin/${UPDATE_BRANCH}`, isOrigin: true };
    }
    if (originUrl === undefined) {
      const listed = await this.git(["remote", "-v"], root).catch(() => undefined);
      if (listed === undefined) {
        return { remote: "origin", ref: `origin/${UPDATE_BRANCH}`, isOrigin: true };
      }
      for (const line of listed.split("\n")) {
        const match = /^(\S+)\s+(\S+)\s+\(fetch\)/.exec(line.trim());
        if (match && matchesFork(match[2]!)) {
          const name = match[1]!;
          return { remote: name, ref: name === "origin" ? `origin/${UPDATE_BRANCH}` : `${name}/${UPDATE_BRANCH}`, isOrigin: name === "origin" };
        }
      }
      return { remote: this.forkRemote, ref: FORK_REF, isOrigin: false };
    }
    if (matchesFork(originUrl)) {
      return { remote: "origin", ref: `origin/${UPDATE_BRANCH}`, isOrigin: true };
    }
    const listed = await this.git(["remote", "-v"], root).catch(() => "");
    for (const line of listed.split("\n")) {
      const match = /^(\S+)\s+(\S+)\s+\(fetch\)/.exec(line.trim());
      if (match && matchesFork(match[2]!)) {
        const name = match[1]!;
        return { remote: name, ref: `${name}/${UPDATE_BRANCH}`, isOrigin: false };
      }
    }
    return { remote: this.forkRemote, ref: FORK_REF, isOrigin: false };
  }

  private sourceUpdateCommand(): string {
    if (!this.resolvedRemote || this.resolvedRemote.isOrigin) return SOURCE_UPDATE_COMMAND;
    return `git fetch ${this.resolvedRemote.remote} ${UPDATE_BRANCH} && git checkout -B ${UPDATE_BRANCH} FETCH_HEAD && bun install --frozen-lockfile && bun run build`;
  }

  private async readSourceStatus(fetchRemote: boolean): Promise<void> {
    const root = this.sourceRoot;
    if (!root) throw new Error("This copy is not a git clone of the fork.");
    const target = await this.resolveForkRemote(root);
    this.resolvedRemote = target;
    if (fetchRemote) {
      if (target.isOrigin) {
        await this.git(["fetch", "origin", `+refs/heads/${UPDATE_BRANCH}:refs/remotes/origin/${UPDATE_BRANCH}`], root)
          .catch(() => this.git(["fetch", "origin", UPDATE_BRANCH], root));
      } else {
        const refspec = target.ref.startsWith("refs/")
          ? `+refs/heads/${UPDATE_BRANCH}:${target.ref}`
          : `+refs/heads/${UPDATE_BRANCH}:refs/remotes/${target.remote}/${UPDATE_BRANCH}`;
        await this.git(["fetch", target.remote, refspec], root);
      }
    }
    const remote = (
      await this.git(["rev-parse", target.ref], root)
        .catch(() => (fetchRemote ? this.git(["rev-parse", "FETCH_HEAD"], root) : Promise.resolve("")))
    ).trim();
    const local = (await this.git(["rev-parse", "HEAD"], root)).trim();
    const branch = (await this.git(["rev-parse", "--abbrev-ref", "HEAD"], root)).trim();
    if (!remote) throw new Error(`${FORK_REPO} ${UPDATE_BRANCH} is missing.`);
    this.latest = remote.slice(0, 7);
    this.sourceBranch = branch || undefined;
    this.sourceCommit = local ? local.slice(0, 7) : undefined;
    this.sourceAvailable = branch !== UPDATE_BRANCH || local !== remote || this.sourceBuildFailed;
  }

  private async installable(): Promise<{ ok: true } | { ok: false; reason: string }> {
    if (!this.standalone) {
      if (!this.sourceRoot) return { ok: false, reason: `This copy is not a git clone. Install it with: ${INSTALL_COMMAND}` };
      const dirty = (await this.git(["status", "--porcelain"], this.sourceRoot)).trim();
      if (dirty) return { ok: false, reason: "This clone has uncommitted changes. Commit or stash them, then update from main." };
      return { ok: true };
    }
    if (!this.target) return { ok: false, reason: "There is no release download for this system." };
    try { await access(dirname(await realpath(this.execPath)), constants.W_OK); }
    catch { return { ok: false, reason: "OpenHack cannot write to the folder it is installed in." }; }
    return { ok: true };
  }

  /** The current state. `check` asks GitHub now; otherwise it asks only when the last answer is old and automatic checks are on. */
  async view(options: { check?: boolean } = {}): Promise<UpdateView> {
    await this.load();
    const automatic = await this.automatic().catch(() => true);
    const due = !this.checkedAt || Date.now() - Date.parse(this.checkedAt) > CHECK_EVERY_MS;
    if (!this.busy && (options.check || (automatic && due))) await this.check();
    else if (!this.standalone && this.sourceRoot && !this.busy) await this.readSourceStatus(false).catch(() => {});
    const installable = await this.installable();
    return {
      current: this.current,
      ...(this.latest ? { latest: this.latest } : {}),
      available: this.standalone ? !!this.latest && newer(this.latest, this.current) : this.sourceAvailable,
      canInstall: installable.ok,
      ...(installable.ok ? {} : { reason: installable.reason }),
      command: this.standalone ? INSTALL_COMMAND : this.sourceUpdateCommand(),
      ...(this.checkedAt ? { checkedAt: this.checkedAt } : {}),
      automatic,
      state: this.state,
      ...(this.progress !== undefined ? { progress: this.progress } : {}),
      ...(this.error ? { error: this.error } : {}),
      ...(!this.standalone && this.sourceBranch ? { branch: this.sourceBranch } : {}),
      ...(!this.standalone && this.sourceCommit ? { commit: this.sourceCommit } : {}),
      ...(!this.standalone ? { source: `${FORK_REPO}@${UPDATE_BRANCH}` } : {}),
    };
  }

  get busy(): boolean { return this.state === "downloading" || this.state === "installing" || this.state === "restarting"; }

  /**
   * Downloads the newest release, checks it against its published SHA-256 and OpenHack's signature,
   * confirms the new executable runs and reports that version, then swaps it in for this one in a single rename.
   * Anything that fails leaves the installed copy as it was.
   */
  async install(): Promise<UpdateView> {
    if (this.busy) return this.view();
    // Set before the first wait, so a second request made at once sees the first one running.
    this.state = "downloading"; this.progress = 0; this.error = undefined;
    let work: string | undefined;
    try {
      const installable = await this.installable();
      if (!installable.ok) throw new Error(`${installable.reason} To update, run: ${this.standalone ? INSTALL_COMMAND : this.sourceUpdateCommand()}`);
      await this.load();
      if (!(await this.check())) throw new Error(this.standalone ? "Could not reach GitHub (network)." : "Could not reach this fork's main (network).");
      if (!this.standalone) {
        await this.installSource();
      } else {
        const latest = this.latest;
        if (!latest || !newer(latest, this.current)) throw new Error("OpenHack is already up to date.");
        const executable = await realpath(this.execPath);
        const directory = dirname(executable);
        // Staged beside the executable so the final rename stays on one filesystem.
        work = await mkdtemp(join(directory, ".openhack-update-"));
        const name = `openhack-${latest}-${this.target}`;
        const archive = join(work, "archive.tar.gz");
        const actual = await this.download(`${DOWNLOAD_URL}/v${latest}/${name}.tar.gz`, archive);
        const listed = await this.fetcher(`${DOWNLOAD_URL}/v${latest}/${name}.tar.gz.sha256`, { signal: AbortSignal.timeout(30_000) });
        if (!listed.ok) { await listed.body?.cancel(); throw new Error("Could not download the release checksum."); }
        const expected = /^([0-9a-f]{64})\s+(\S+)\s*$/.exec(await small(listed, 4096));
        if (!expected || expected[2] !== `${name}.tar.gz`) throw new Error("The release checksum file is not valid.");
        if (expected[1] !== actual) throw new Error("The download did not match its published checksum.");
        // The checksum sits beside the download, so it only catches a damaged file. The signature is what
        // says OpenHack published it.
        const signed = await this.fetcher(`${DOWNLOAD_URL}/v${latest}/${name}.tar.gz.sig`, { signal: AbortSignal.timeout(30_000) });
        if (!signed.ok) { await signed.body?.cancel(); throw new Error(`This release has no OpenHack signature, so it was not installed. To update, run: ${INSTALL_COMMAND}`); }
        if (!signedByOpenHack(`${name}.tar.gz`, actual, await small(signed, 512), this.keys)) throw new Error("The download is not signed by OpenHack, so it was not installed.");
        this.state = "installing"; this.progress = undefined;
        // Only named members are read out of the archive; nothing is extracted by its own path.
        const staged = join(work, "openhack");
        await extract(archive, `${name}/openhack`, staged);
        await chmod(staged, 0o755);
        for (const notice of NOTICES) await extract(archive, `${name}/${notice}`, join(work, notice));
        const reported = await run(staged, ["--version"], 30_000);
        if (reported.trim() !== latest) throw new Error("The downloaded OpenHack did not start on this system.");
        const notices = join(directory, "openhack-licenses");
        const existing = await lstat(notices).catch(error => { if (isMissing(error)) return undefined; throw error; });
        if (existing?.isSymbolicLink()) throw new Error("The license folder must not be a link.");
        await mkdir(notices, { recursive: true });
        for (const notice of NOTICES) await rename(join(work, notice), join(notices, notice));
        await rename(staged, executable);
        this.state = this.afterInstall ? "restarting" : "installed";
      }
    } catch (error) {
      this.state = "failed"; this.progress = undefined;
      this.error = error instanceof Error && !/fetch|ECONN|ENOTFOUND|timed? ?out|abort|socket|network/i.test(error.message) ? error.message : "The download failed. Check your connection and try again.";
      throw new Error(this.error);
    } finally {
      if (work) await rm(work, { recursive: true, force: true }).catch(() => {});
    }
    if (this.afterInstall) void this.afterInstall().catch(() => { this.state = "installed"; });
    return this.view();
  }

  /** Fast-forwards this clone to MathBorgess/OpenHack's main, then reinstalls and rebuilds it. */
  private async installSource(): Promise<void> {
    const root = this.sourceRoot;
    if (!root) throw new Error(`This copy is not a git clone. Install it with: ${INSTALL_COMMAND}`);
    if (!this.sourceAvailable) throw new Error("OpenHack is already up to date.");
    const target = this.resolvedRemote ?? await this.resolveForkRemote(root);
    this.state = "installing"; this.progress = undefined;
    const previousHead = (await this.git(["rev-parse", "HEAD"], root)).trim();
    const previousBranch = (await this.git(["rev-parse", "--abbrev-ref", "HEAD"], root).catch(() => "")).trim();
    const previousMain = (await this.git(["rev-parse", "--verify", `refs/heads/${UPDATE_BRANCH}`], root).catch(() => "")).trim();
    const bun = bunExecutable(this.execPath, this.standalone);
    try {
      let switchedToExistingMain = false;
      try {
        await this.git(["checkout", UPDATE_BRANCH], root);
        switchedToExistingMain = true;
      } catch {
        // Local main branch may not exist yet in a single-branch or feature-branch clone.
        await this.git(["checkout", "-b", UPDATE_BRANCH, target.ref], root);
      }
      if (switchedToExistingMain) {
        if (target.isOrigin) {
          await this.git(["pull", "--ff-only", "origin", UPDATE_BRANCH], root);
        } else {
          await this.git(["merge", "--ff-only", target.ref], root);
        }
      }
      await this.run(bun, ["install", "--frozen-lockfile"], root, 10 * 60_000);
      await this.run(bun, ["run", "build"], root, 10 * 60_000);
    } catch (error) {
      this.sourceBuildFailed = true;
      if (previousBranch === UPDATE_BRANCH && previousHead) {
        await this.git(["checkout", UPDATE_BRANCH], root).catch(() => {});
        await this.git(["reset", "--hard", previousHead], root).catch(() => {});
      } else if (previousBranch && previousBranch !== "HEAD") {
        await this.git(["checkout", "--force", previousBranch], root).catch(() => {});
        if (previousMain) await this.git(["branch", "-f", UPDATE_BRANCH, previousMain], root).catch(() => {});
        else await this.git(["branch", "-D", UPDATE_BRANCH], root).catch(() => {});
      } else if (previousHead) {
        await this.git(["checkout", "--force", previousHead], root).catch(() => {});
      }
      throw error;
    }
    this.sourceBuildFailed = false;
    this.sourceAvailable = false;
    this.sourceBranch = UPDATE_BRANCH;
    this.sourceCommit = this.latest;
    this.state = this.afterInstall ? "restarting" : "installed";
  }

  /** Streams a release file to disk and returns its SHA-256. */
  private async download(url: string, destination: string): Promise<string> {
    const response = await this.fetcher(url, { signal: AbortSignal.timeout(15 * 60_000) });
    if (!response.ok || !response.body) { await response.body?.cancel(); throw new Error("Could not download this release for your system."); }
    const total = Number(response.headers.get("content-length")) || 0;
    if (total > MAX_ARCHIVE_BYTES) { await response.body.cancel(); throw new Error("The release download is larger than expected."); }
    const hash = createHash("sha256");
    const file = await open(destination, "wx", 0o600);
    let received = 0;
    try {
      for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
        received += chunk.byteLength;
        if (received > MAX_ARCHIVE_BYTES) throw new Error("The release download is larger than expected.");
        hash.update(chunk);
        await file.write(chunk);
        if (total) this.progress = Math.min(1, received / total);
      }
    } finally { await file.close(); }
    return hash.digest("hex");
  }
}

/**
 * Reads a short text file from a release and stops as soon as it is longer than it should be, so an
 * oversized checksum or signature is never held in memory.
 */
async function small(response: Response, maxBytes: number): Promise<string> {
  if (Number(response.headers.get("content-length")) > maxBytes) { await response.body?.cancel(); throw new Error("A release file is larger than expected."); }
  if (!response.body) return "";
  const chunks: Uint8Array[] = [];
  let received = 0;
  const reader = response.body.getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.byteLength;
      if (received > maxBytes) throw new Error("A release file is larger than expected.");
      chunks.push(value);
    }
  } finally { await reader.cancel().catch(() => {}); }
  return Buffer.concat(chunks).toString("utf8");
}

/** Writes one archive member to a new file, using the system tar. */
async function extract(archive: string, member: string, destination: string): Promise<void> {
  const file = await open(destination, "wx", 0o600);
  try {
    await new Promise<void>((resolve, reject) => {
      const child = spawn("tar", ["-xOzf", archive, member], { stdio: ["ignore", file.fd, "ignore"] });
      child.once("error", () => reject(new Error("OpenHack needs the tar command to update.")));
      child.once("exit", code => code === 0 ? resolve() : reject(new Error("The release download is missing a file.")));
    });
  } finally { await file.close(); }
  if (!(await lstat(destination)).size) throw new Error("The release download is missing a file.");
}

function run(command: string, args: string[], timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ["ignore", "pipe", "ignore"], timeout: timeoutMs });
    let output = "";
    child.stdout.on("data", chunk => { if (output.length < 4096) output += String(chunk); });
    child.once("error", () => reject(new Error("The downloaded OpenHack did not start on this system.")));
    child.once("exit", code => code === 0 ? resolve(output) : reject(new Error("The downloaded OpenHack did not start on this system.")));
  });
}
