import { existsSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { z } from "zod";
import type { LocalWorkspace } from "../core/workspace";
import type { LocalPentests } from "../harnesses/pentest/pentests";
import { readCredentials, type CredentialProvider } from "../core/credentials";
import { defaultKbPath, kbStats, searchKb, syncKb } from "../core/kb";
import { engineRoot as findEngineRoot } from "../harnesses/pentest/engine";
import { DiagnosisChanged } from "../core/mast-diagnosis";
import { diagnosisConsent, diagnosisSelection } from "../shared/mast-diagnosis";
import { AccountError, type OpenHackAccount } from "../core/account";
import { KeyRejectedError } from "../providers/models";
import type { ProviderId, ProviderRef } from "../shared/providers";
import { ctfConfigSchema, engagementInputSchema, engagementPatchSchema, pentestTriagePatchSchema, type EngagementInput, type EngagementPatch } from "../shared/pentest";
import { settingsPatchSchema, projectSettingsPatchSchema, startScanSchema, triagePatchSchema } from "../shared/contracts";
import { chatAskSchema } from "../shared/chat";
import { dashboardFile } from "./static";
import { standalone } from "./embedded";
import { localRequestError, mutationRequestError, securityHeaders } from "./security";
import { DirectoryListingError, directoryListSchema, listDirectories } from "./directories";
import { FolderPickerError, pickNativeFolder, type FolderPicker } from "./folder-picker";
import { openFindingSource, sourceEditors } from "./editors";
import { timingSafeEqual } from "node:crypto";
import { version } from "../../package.json";
import type { Updater } from "../core/updates";

export type DashboardWorkspace = Pick<LocalWorkspace,
  "getSettings" | "updateSettings" | "listScans" | "getScan" | "listFindings" | "listScanFindings" |
  "getFinding" | "updateFinding" | "startScan" | "resumeScan" | "cancelScan" | "recheckScan" |
  "configureCredential" | "removeCredential" | "refreshProviders" | "listModels" | "renewClaudeCodeModels" |
  "listChats" | "getChat" | "createChat" | "sendChatMessage" | "decideChatAction" | "stopChat" | "deleteChat"
> & Partial<Pick<LocalWorkspace, "mastDiagnoses" | "getProjectSettings" | "updateProjectSettings" | "repositoryHosts">> & { pentests?: DashboardPentests; verifyCredential?: LocalWorkspace["verifyCredential"]; account?: DashboardAccount };

export type DashboardAccount = Pick<OpenHackAccount, "view" | "startSignIn" | "signOut">;

export type DashboardPentests = Pick<LocalPentests,
  "list" | "get" | "create" | "update" | "remove" | "runs" | "getRun" | "startRun" | "cancelRun" |
  "findings" | "updateFinding" | "setup" | "startDocker" | "prepare" | "runOrientAudit" | "runMastAudit" | "runLive" | "runPlan" | "runActivity" | "reportMarkdown" | "runFindings" | "resumeRun" | "switchRunModel" |
  "answerSoundwave" | "hitlCommand" | "revertModelFallback" | "reachable"
>;

const reachableSchema = z.object({ address: z.string().trim().min(1).max(2048) }).strict();

/** Pentest forms show the first validation message, which names the field to fix. */
function pentestInput<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (parsed.success) return parsed.data;
  const issue = parsed.error.issues[0];
  const field = issue?.path.join(".");
  throw new HttpError(400, issue ? `${field ? `${field}: ` : ""}${issue.message}` : "Invalid pentest data.");
}

export interface DashboardOptions {
  workspace: DashboardWorkspace;
  port?: number;
  webDir?: string;
  /** Explicit development origins only. Production has no cross-origin access. */
  devOrigins?: readonly string[];
  /** Opens the native folder chooser; tests inject a fake. Defaults to the operating system dialog. */
  pickDirectory?: FolderPicker;
  lifecycle?: { home: string; instanceId: string; token: string; activeScans: () => number; shutdown: () => Promise<void> };
  /** Checks for and installs new versions; absent where the dashboard is embedded in a test. */
  updater?: Pick<Updater, "view" | "install" | "busy">;
}

class HttpError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}

const resumeSchema = z.object({ steps: z.number().int().min(1).max(30).optional() }).strict();
const credentialSchema = z.object({ key: z.string().trim().min(1).max(8192).regex(/^[^\s\u0000-\u001f\u007f]+$/) }).strict();
const emptyBodySchema = z.object({}).strict();
/** Starting a pentest run: nothing, or a model swap, turn cap / worker count override, carryLearnings, and/or CTF mode. */
const startRunSchema = z.object({
  model: z.object({ provider: z.string().trim().min(1).max(200), name: z.string().trim().min(1).max(200) }).strict().optional(),
  maxTurns: z.number().int().min(0).max(200).optional(),
  workers: z.number().int().min(1).max(16).optional(),
  carryLearnings: z.boolean().optional(),
  ctf: ctfConfigSchema.optional(),
}).strict();
/** Resuming a pentest run: nothing, or an optional model swap, turn cap, worker count, recon re-run, and/or CTF mode. */
const resumeRunSchema = z.object({
  model: z.object({ provider: z.string().trim().min(1).max(200), name: z.string().trim().min(1).max(200) }).strict().optional(),
  maxTurns: z.number().int().min(0).max(200).optional(),
  workers: z.number().int().min(1).max(16).optional(),
  // Operator-consented recon re-run on Resume (behind PentestConsentDialog). Absent keeps the continued
  // run byte-identical (recon skipped, mapped routes reused).
  resumeRecon: z.array(z.enum(["all", "katana", "nuclei", "scopesentry"])).max(4).optional(),
  /** Optional CTF mode toggle + flag prefix override applied inside PentestConsentDialog on Resume. */
  ctf: ctfConfigSchema.optional(),
  /** A new task from one that ended, confirmed in the same PentestConsentDialog as this Resume. */
  branch: z.object({
    taskKey: z.string().regex(/^task-[a-f\d]{64}$/), text: z.string().trim().max(2000).optional(),
    priority: z.number().int().min(1).max(10).optional(), confirmed: z.literal(true),
  }).strict().optional(),
}).strict();
/** Switching provider/model during a live run (requires confirmed consent). */
const switchModelSchema = z.object({
  model: z.object({ provider: z.string().trim().min(1).max(200), name: z.string().trim().min(1).max(200) }).strict(),
  confirmed: z.literal(true),
  maxTurns: z.number().int().min(0).max(200).optional(),
  workers: z.number().int().min(1).max(16).optional(),
}).strict();
const revertFallbackSchema = z.object({
  role: z.string().trim().min(1).max(80),
  confirmed: z.literal(true),
}).strict();
const soundwaveAnswerSchema = z.object({ id: z.string().trim().min(3).max(40), answer: z.string().trim().min(1).max(500) }).strict();
// The two operator actions that only NARROW the run — rejecting an allowlist proposal and denying a
// recon-gate path — may arrive without a consent tick. Every other action requires confirmed:true.
const HITL_CONSENT_EXEMPT = new Set(["reject_allowlist", "gate_deny"]);
const hitlCommandSchema = z.object({
  action: z.enum([
    "steer", "kill", "resume", "message", "approve_allowlist", "reject_allowlist",
    "gate_explore", "gate_deny", "gate_chaining", "gate_suggest", "gate_proceed", "gate_rerun_recon",
    "provide_otp", "request_login", "provide_session", "extend_time", "answer_operator_check", "update_invariant",
    "batch_approve", "batch_finish", "review", "branch_from_node",
  ]),
  intent: z.string().trim().min(1).max(200).optional(),
  focus: z.string().trim().max(500).optional(),
  reason: z.string().trim().max(300).optional(),
  text: z.string().trim().max(2000).optional(),
  host: z.string().trim().min(1).max(253).optional(),
  allowlistKind: z.enum(["target_scope", "osint_provider"]).optional(),
  proposalId: z.string().trim().min(1).max(200).startsWith("capability:allowlist:").optional(),
  approvedBy: z.string().trim().min(1).max(200).optional(),
  // Recon-gate decisions: pathId names a candidate capability:reconpath:* node; target is an
  // optional free-text route/class for a denial; priority tunes a seeded intent.
  pathId: z.string().trim().min(1).max(200).optional(),
  target: z.string().trim().max(300).optional(),
  priority: z.number().int().min(0).max(10).optional(),
  // Recon re-run (gate_rerun_recon): which phase the operator chose to run again.
  phase: z.enum(["all", "katana", "nuclei", "scopesentry"]).optional(),
  // provide_otp / request_login / provide_session: login identifier, secret one-time code, or secret
  // raw authenticated HTTP request pasted by the operator. Secret fields never enter the event stream.
  login: z.string().trim().min(1).max(120).optional(),
  code: z.string().trim().min(1).max(32).regex(/^[^\r\n\0]+$/).optional(),
  rawRequest: z.string().min(1).max(32_768).refine(
    (value) => !value.includes("\0") && value.trim().length > 0,
    "rawRequest must be a non-empty HTTP request without NUL bytes.",
  ).optional(),
  // extend_time: consented minutes added to an active run's wall-clock budget.
  minutes: z.number().int().min(5).max(240).optional(),
  // answer_operator_check: operator's external verification reply for a pending capability:operator-check:* node.
  checkId: z.string().trim().min(1).max(200).startsWith("capability:operator-check:").optional(),
  answer: z.string().trim().min(1).max(2000).optional(),
  // update_invariant: operator-consented business-logic invariant enrichment (add/approve/deny).
  op: z.enum(["add", "approve", "deny"]).optional(),
  invariantId: z.string().trim().min(1).max(200).startsWith("capability:invariant:").optional(),
  domain: z.string().trim().min(1).max(60).optional(),
  title: z.string().trim().min(1).max(160).optional(),
  property: z.string().trim().min(1).max(400).optional(),
  cwe: z.string().trim().min(1).max(24).optional(),
  routes: z.array(z.string().trim().min(1).max(160)).max(10).optional(),
  // batch_approve / batch_finish: human-gated exploration batch controls.
  batchId: z.string().trim().min(1).max(100).optional(),
  selectedIds: z.array(z.string().trim().min(1).max(200)).max(20).optional(),
  // review and branch_from_node: from the Tasks page to the running agents. taskKey is the run-scoped public key of the task.
  taskKey: z.string().regex(/^task-[a-f\d]{64}$/).optional(),
  reviewIntent: z.enum(["hint", "correction", "requirement", "priority"]).optional(),
  reviewScope: z.enum(["task", "agent", "run"]).optional(),
  worker: z.string().regex(/^w\d{1,4}$/).optional(),
  confirmed: z.boolean(),
}).strict().superRefine((data, ctx) => {
  if (!HITL_CONSENT_EXEMPT.has(data.action) && data.confirmed !== true) {
    ctx.addIssue({ code: "custom", path: ["confirmed"], message: "Consent confirmation is required." });
  }
  if (data.action === "approve_allowlist") {
    if (!data.host) ctx.addIssue({ code: "custom", path: ["host"], message: "host is required for approve_allowlist." });
    if (!data.allowlistKind) ctx.addIssue({ code: "custom", path: ["allowlistKind"], message: "allowlistKind is required for approve_allowlist." });
  }
  if (data.action === "reject_allowlist" && !data.host && !data.proposalId) {
    ctx.addIssue({ code: "custom", path: ["host"], message: "host or proposalId is required for reject_allowlist." });
  }
  if ((data.action === "gate_explore" || data.action === "gate_chaining") && !data.pathId) {
    ctx.addIssue({ code: "custom", path: ["pathId"], message: "pathId is required for this recon-gate action." });
  }
  if (data.action === "gate_deny" && !data.pathId && !data.target) {
    ctx.addIssue({ code: "custom", path: ["pathId"], message: "pathId or target is required for gate_deny." });
  }
  if (data.action === "gate_suggest" && !data.text) {
    ctx.addIssue({ code: "custom", path: ["text"], message: "text is required for gate_suggest." });
  }
  if (data.action === "gate_rerun_recon" && !data.phase) {
    ctx.addIssue({ code: "custom", path: ["phase"], message: "phase is required for gate_rerun_recon." });
  }
  if (data.action === "provide_otp") {
    if (!data.login) ctx.addIssue({ code: "custom", path: ["login"], message: "login is required for provide_otp." });
    if (!data.code) ctx.addIssue({ code: "custom", path: ["code"], message: "code is required for provide_otp." });
  }
  if (data.action === "request_login" && !data.login) {
    ctx.addIssue({ code: "custom", path: ["login"], message: "login is required for request_login." });
  }
  if (data.action === "provide_session" && !data.rawRequest) {
    ctx.addIssue({ code: "custom", path: ["rawRequest"], message: "rawRequest is required for provide_session." });
  }
  if (data.action === "extend_time" && data.minutes === undefined) {
    ctx.addIssue({ code: "custom", path: ["minutes"], message: "minutes is required for extend_time." });
  }
  if (data.action === "batch_approve" && !data.batchId) {
    ctx.addIssue({ code: "custom", path: ["batchId"], message: "batchId is required for batch_approve." });
  }
});

const kbSyncSchema = z.object({
  sources: z.array(z.enum(["bundled", "cisa_kev", "ghsa", "osv", "notholy_cke", "all"])).max(8).optional(),
  includeNotHolyCke: z.boolean().optional(),
  topics: z.array(z.string().trim().min(2).max(160)).max(6).optional(),
}).strict();

async function body(request: Request): Promise<unknown> {
  const error = mutationRequestError(request);
  if (error) throw new HttpError(403, error);
  try { return await request.json(); }
  catch { throw new HttpError(400, "The request body must be valid JSON."); }
}

function routeId(value: string): string {
  if (!/^[a-zA-Z0-9-]+$/.test(value)) throw new HttpError(400, "Invalid scan or finding ID.");
  return value;
}

function errorStatus(error: Error): number {
  if (error instanceof HttpError) return error.status;
  if (error instanceof DiagnosisChanged) return 409;
  if (error instanceof DirectoryListingError) return error.status;
  if (error instanceof FolderPickerError) return error.status;
  if (error instanceof AccountError) return error.status;
  if (error instanceof z.ZodError) return 400;
  if (/not found|no saved scan/i.test(error.message)) return 404;
  if (/already answering|not answering/i.test(error.message)) return 409;
  if (/action already ran|action was cancelled|action is no longer available|wait for the answer to finish/i.test(error.message)) return 409;
  if (/Docker is not running|Docker is not installed|Install Docker|engine is missing|Stop the running pentest/i.test(error.message)) return 409;
  if (/shutting down/i.test(error.message)) return 503;
  if (/already running|already complete|another process|scan lock|currently running|not running|while this run is active|not waiting|no resumable checkpoint|storage is busy/i.test(error.message)) return 409;
  if (/invalid|must |requires?|cannot |can't |not a directory|no folder at|ENOENT|not resumable|API.key|no source/i.test(error.message)) return 400;
  return 500;
}

function defaultWebDir(): string {
  const bundled = resolve(import.meta.dir, "web");
  return existsSync(bundled) ? bundled : resolve(import.meta.dir, "../../dist/web");
}

export function startDashboard(options: DashboardOptions): Bun.Server<void> {
  const workspace = options.workspace;
  const webDir = options.webDir ?? defaultWebDir();
  const devOrigins = options.devOrigins ?? [];
  for (const origin of devOrigins) {
    const url = new URL(origin);
    if (url.protocol !== "http:" || !["localhost", "127.0.0.1"].includes(url.hostname) || url.origin !== origin) {
      throw new Error("Development origins must be exact local HTTP origins.");
    }
  }
  const pickDirectory = options.pickDirectory ?? pickNativeFolder;
  let picking = false;
  const port = options.port ?? 6969;
  let shutdownRequested = false;
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("Invalid dashboard port.");

  return Bun.serve<void>({
    hostname: "127.0.0.1",
    port,
    maxRequestBodySize: 64 * 1024,
    async fetch(request, server) {
      const headers = new Headers({ ...securityHeaders, "Cache-Control": "no-store" });
      const json = (value: unknown, status = 200) => Response.json(value, { status, headers });
      const requestError = localRequestError(request, server.port!, devOrigins);
      if (requestError) return json({ error: requestError }, 403);
      const origin = request.headers.get("origin");
      if (origin && devOrigins.includes(origin)) {
        headers.set("Access-Control-Allow-Origin", origin);
        headers.set("Vary", "Origin");
        if (request.method === "OPTIONS") {
          headers.set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE");
          headers.set("Access-Control-Allow-Headers", "Content-Type, X-OpenHack-Client");
          return new Response(null, { status: 204, headers });
        }
      }
      try {
        const url = new URL(request.url);
        const path = url.pathname;
        const method = request.method;
        if (path === "/api/health" && method === "GET") {
          const home = options.lifecycle?.home ?? (await workspace.getSettings()).home;
          return json({ app: "openhack", version, home, ...(options.lifecycle ? {instanceId: options.lifecycle.instanceId, activeScans: options.lifecycle.activeScans()} : {}) });
        }
        // An update ends with a restart, which would stop anything started in the meantime.
        if (options.updater?.busy && method !== "GET" && path !== "/api/shutdown" && !path.startsWith("/api/update")) throw new HttpError(409, "OpenHack is updating. Try again when it has restarted.");
        if (path === "/api/shutdown") {
          if (method !== "POST") throw new HttpError(405, "Method not allowed.");
          const input = z.object({ instanceId: z.string() }).strict().parse(await body(request));
          const lifecycle = options.lifecycle;
          const supplied = Buffer.from(request.headers.get("x-openhack-token") ?? "");
          const expected = Buffer.from(lifecycle?.token ?? "");
          if (!lifecycle || input.instanceId !== lifecycle.instanceId || supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
            throw new HttpError(403, "This dashboard can only be stopped by its local owner.");
          }
          if (!shutdownRequested) {
            shutdownRequested = true;
            // Return the acknowledgement before gracefully closing the listening server.
            setTimeout(() => { void lifecycle.shutdown().catch(() => console.error("OpenHack could not finish shutting down cleanly.")); }, 50);
          }
          return json({ stopping: true }, 202);
        }
        if (path === "/api/scans") {
          if (method === "GET") {
            const scans = await workspace.listScans();
            const hosts = await workspace.repositoryHosts?.(scans.map(scan => scan.root));
            return json({ scans, ...(hosts ? { hosts } : {}) });
          }
          if (method === "POST") return json({ scan: await workspace.startScan(startScanSchema.parse(await body(request))) }, 202);
          throw new HttpError(405, "Method not allowed.");
        }
        const scanFindingsRoute = path.match(/^\/api\/scans\/([^/]+)\/findings$/);
        if (scanFindingsRoute) {
          if (method !== "GET") throw new HttpError(405, "Method not allowed.");
          return json({ findings: await workspace.listScanFindings(routeId(decodeURIComponent(scanFindingsRoute[1]!))) });
        }
        const scanRoute = path.match(/^\/api\/scans\/([^/]+)(?:\/(resume|cancel|recheck))?$/);
        if (scanRoute) {
          const id = routeId(decodeURIComponent(scanRoute[1]!));
          const action = scanRoute[2];
          if (!action && method === "GET") return json({ scan: await workspace.getScan(id) });
          if (action && method === "POST") {
            const input = await body(request);
            if (action === "resume") return json({ scan: await workspace.resumeScan(id, resumeSchema.parse(input)) }, 202);
            z.object({}).strict().parse(input);
            if (action === "recheck") return json({ scan: await workspace.recheckScan(id) }, 202);
            return json({ scan: await workspace.cancelScan(id) });
          }
          throw new HttpError(405, "Method not allowed.");
        }
        if (path === "/api/projects/settings") {
          if (!workspace.getProjectSettings || !workspace.updateProjectSettings) throw new HttpError(404, "API route not found.");
          if (method === "GET") {
            const root = url.searchParams.get("root");
            if (!root) throw new HttpError(400, "Choose a project.");
            return json({ project: await workspace.getProjectSettings(root) });
          }
          if (method === "PATCH") {
            const { root, ...settings } = projectSettingsPatchSchema.parse(await body(request));
            return json({ project: await workspace.updateProjectSettings(root, settings) });
          }
          throw new HttpError(405, "Method not allowed.");
        }
        if (path === "/api/findings") {
          if (method === "GET") return json({ findings: await workspace.listFindings() });
          throw new HttpError(405, "Method not allowed.");
        }
        if (path === "/api/editors") {
          if (method !== "GET") throw new HttpError(405, "Method not allowed.");
          return json(await sourceEditors());
        }
        const openRoute = path.match(/^\/api\/findings\/([^/]+)\/open-source$/);
        if (openRoute) {
          if (method !== "POST") throw new HttpError(405, "Method not allowed.");
          // body() enforces the local mutation guard (X-OpenHack-Client) before the editor launches.
          const input = z.object({ editor: z.string().max(80).optional() }).strict().parse(await body(request));
          const parts = decodeURIComponent(openRoute[1]!).split(":");
          if (parts.length !== 2) throw new HttpError(400, "Invalid finding key.");
          const finding = await workspace.getFinding(routeId(parts[0]!), routeId(parts[1]!));
          try { await openFindingSource(finding, input.editor); }
          catch (error) { throw new HttpError(400, error instanceof Error && !("code" in error) ? error.message : "The source file or editor could not be opened."); }
          return json({ opened: true });
        }
        const findingRoute = path.match(/^\/api\/findings\/([^/]+)$/);
        if (findingRoute) {
          const parts = decodeURIComponent(findingRoute[1]!).split(":");
          if (parts.length !== 2) throw new HttpError(400, "Invalid finding key.");
          const scanId = routeId(parts[0]!);
          const findingId = routeId(parts[1]!);
          if (method === "GET") return json({ finding: await workspace.getFinding(scanId, findingId) });
          if (method !== "PATCH") throw new HttpError(405, "Method not allowed.");
          return json({ finding: await workspace.updateFinding(scanId, findingId, triagePatchSchema.parse(await body(request))) });
        }
        if (path === "/api/chats") {
          if (method === "GET") return json({ chats: await workspace.listChats() });
          if (method === "POST") return json({ chat: await workspace.createChat(chatAskSchema.parse(await body(request))) }, 202);
          throw new HttpError(405, "Method not allowed.");
        }
        // An action card's Run / Cancel: POST /api/chats/<id>/actions/<actionId> {decision}.
        const actionRoute = path.match(/^\/api\/chats\/([^/]+)\/actions\/([a-zA-Z0-9-]+)$/);
        if (actionRoute) {
          if (method !== "POST") throw new HttpError(405, "Method not allowed.");
          const id = routeId(decodeURIComponent(actionRoute[1]!));
          return json({ chat: await workspace.decideChatAction(id, actionRoute[2]!, await body(request)) });
        }
        const chatRoute = path.match(/^\/api\/chats\/([^/]+)(?:\/(messages|stop))?$/);
        if (chatRoute) {
          const id = routeId(decodeURIComponent(chatRoute[1]!));
          const action = chatRoute[2];
          if (!action && method === "GET") return json({ chat: await workspace.getChat(id) });
          if (!action && method === "DELETE") {
            if (!emptyBodySchema.safeParse(await body(request)).success) throw new HttpError(400, "Deleting a chat expects an empty JSON object.");
            await workspace.deleteChat(id);
            return json({ deleted: true });
          }
          if (action === "messages" && method === "POST") return json({ chat: await workspace.sendChatMessage(id, chatAskSchema.parse(await body(request))) }, 202);
          if (action === "stop" && method === "POST") {
            if (!emptyBodySchema.safeParse(await body(request)).success) throw new HttpError(400, "Stopping a chat expects an empty JSON object.");
            return json({ chat: await workspace.stopChat(id) });
          }
          throw new HttpError(405, "Method not allowed.");
        }
        if (path === "/api/pentests" || path.startsWith("/api/pentests/")) {
          const pentests = workspace.pentests;
          if (!pentests) throw new HttpError(404, "Pentesting is not available in this install.");
          if (path === "/api/pentests") {
            if (method === "GET") return json({ pentests: await pentests.list() });
            if (method === "POST") {
              // Checked here for a readable error; created from what was sent, so limits left out take the Settings defaults.
              const raw = await body(request);
              pentestInput(engagementInputSchema, raw);
              return json({ pentest: await pentests.create(raw as EngagementInput) }, 201);
            }
            throw new HttpError(405, "Method not allowed.");
          }
          if (path === "/api/pentests/setup") {
            if (method === "GET") return json({ setup: await pentests.setup() });
            throw new HttpError(405, "Method not allowed.");
          }
          if (path === "/api/pentests/reachable") {
            // A POST, so another site cannot use it to probe the network.
            if (method !== "POST") throw new HttpError(405, "Method not allowed.");
            const { address } = pentestInput(reachableSchema, await body(request));
            return json({ reachable: await pentests.reachable(address) });
          }
          if (path === "/api/pentests/docker/start" || path === "/api/pentests/sandbox/prepare") {
            if (method !== "POST") throw new HttpError(405, "Method not allowed.");
            if (!emptyBodySchema.safeParse(await body(request)).success) throw new HttpError(400, "This action expects an empty JSON object.");
            // Starting Docker can take a minute or two; the native app opens meanwhile.
            server.timeout(request, 0);
            if (path === "/api/pentests/docker/start") return json({ setup: await pentests.startDocker() });
            void pentests.prepare().catch(() => {});
            return json({ setup: await pentests.setup() }, 202);
          }
          if (path === "/api/pentests/findings") {
            if (method === "GET") return json({ findings: await pentests.findings() });
            throw new HttpError(405, "Method not allowed.");
          }
          const findingMatch = path.match(/^\/api\/pentests\/findings\/([^/]+)$/);
          if (findingMatch) {
            const key = decodeURIComponent(findingMatch[1]!);
            if (!/^[a-f0-9-]{36}:[a-f0-9-]{36}:[A-Za-z0-9_-]{1,40}$/.test(key)) throw new HttpError(400, "Invalid finding key.");
            if (method !== "PATCH") throw new HttpError(405, "Method not allowed.");
            return json({ finding: await pentests.updateFinding(key, pentestInput(pentestTriagePatchSchema, await body(request))) });
          }
          const diagnosisMatch = path.match(/^\/api\/pentests\/([a-f0-9-]{36})\/runs\/([a-f0-9-]{36})\/mast\/diagnosis$/);
          if (diagnosisMatch) {
            const service = workspace.mastDiagnoses;
            if (!service) throw new HttpError(404, "Diagnosis unavailable in this install.");
            const [, id = "", runId = ""] = diagnosisMatch;
            if (method === "GET") {
              if (!url.search) return json(await service.view(id, runId));
              const query = Object.fromEntries(url.searchParams);
              const choice = diagnosisSelection.safeParse(query);
              if (!choice.success || url.searchParams.size !== 2) throw new HttpError(400, "Invalid diagnosis model.");
              return json(await service.view(id, runId, choice.data));
            }
            if (url.search) throw new HttpError(400, "Use the request body for diagnosis consent.");
            if (method !== "POST") throw new HttpError(405, "Method not allowed.");
            const consent = diagnosisConsent.safeParse(await body(request));
            if (!consent.success) throw new HttpError(400, "Invalid diagnosis request.");
            server.timeout(request, 0);
            return json(await service.generate(id, runId, consent.data));
          }
          const runFileMatch = path.match(/^\/api\/pentests\/([a-f0-9-]{36})\/runs\/([a-f0-9-]{36})\/(activity|orient|mast|live|plan|report|findings)$/);
          if (runFileMatch) {
            const [, id = "", runId = "", what] = runFileMatch;
            if (method !== "GET") throw new HttpError(405, "Method not allowed.");
            if (what === "live") return json(await pentests.runLive(id, runId));
            if (what === "plan") return json({ plan: await pentests.runPlan(id, runId) });
            if (what === "mast") return json(await pentests.runMastAudit(id, runId));
            if (what === "orient") return json(await pentests.runOrientAudit(id, runId));
            if (what === "activity") return json({ activity: await pentests.runActivity(id, runId) });
            if (what === "findings") return json({ findings: await pentests.runFindings(id, runId) });
            return new Response(await pentests.reportMarkdown(id, runId), {
              headers: {
                "Content-Type": "text/markdown; charset=utf-8",
                "Content-Disposition": `attachment; filename="pentest-report-${runId.slice(0, 8)}.md"`,
                "Cache-Control": "no-store",
              },
            });
          }
          const soundwaveMatch = path.match(/^\/api\/pentests\/([a-f0-9-]{36})\/runs\/([a-f0-9-]{36})\/soundwave\/answer$/);
          if (soundwaveMatch) {
            if (method !== "POST") throw new HttpError(405, "Method not allowed.");
            const parsed = soundwaveAnswerSchema.safeParse(await body(request));
            if (!parsed.success) throw new HttpError(400, "A Soundwave answer expects the question id and the answer.");
            return json(await pentests.answerSoundwave(soundwaveMatch[1]!, soundwaveMatch[2]!, parsed.data));
          }
          const hitlMatch = path.match(/^\/api\/pentests\/([a-f0-9-]{36})\/runs\/([a-f0-9-]{36})\/hitl$/);
          if (hitlMatch) {
            if (method !== "POST") throw new HttpError(405, "Method not allowed.");
            const parsed = hitlCommandSchema.safeParse(await body(request));
            if (!parsed.success) {
              const issue = parsed.error.issues[0];
              const detail = issue ? `${issue.path.length ? `${issue.path.join(".")}: ` : ""}${issue.message}` : "";
              throw new HttpError(
                400,
                detail ? `Invalid HITL command (${detail}).` : "A HITL command expects an action and confirmed consent.",
              );
            }
            return json(await pentests.hitlCommand(hitlMatch[1]!, hitlMatch[2]!, parsed.data));
          }
          const runMatch = path.match(/^\/api\/pentests\/([a-f0-9-]{36})\/runs(?:\/([a-f0-9-]{36})(?:\/(cancel|resume|switch-model|revert-fallback))?)?$/);
          if (runMatch) {
            const id = runMatch[1]!, runId = runMatch[2], action = runMatch[3];
            if (!runId && method === "GET") return json({ runs: await pentests.runs(id) });
            if (!runId && method === "POST") {
              const start = startRunSchema.safeParse(await body(request));
              if (!start.success) throw new HttpError(400, "Starting a pentest expects an empty JSON object, or one that names a model.");
              return json({ run: await pentests.startRun(id, start.data) }, 202);
            }
            if (runId && !action && method === "GET") return json({ run: await pentests.getRun(id, runId) });
            if (runId && action === "resume" && method === "POST") {
              const resumed = resumeRunSchema.safeParse(await body(request));
              if (!resumed.success) throw new HttpError(400, "Resuming a pentest expects an empty JSON object, a model choice, a maxTurns override, or a confirmed branch.");
              return json({ run: await pentests.resumeRun(id, runId, resumed.data) }, 202);
            }
            if (runId && action === "switch-model" && method === "POST") {
              const switched = switchModelSchema.safeParse(await body(request));
              if (!switched.success) throw new HttpError(400, "Switching models requires a model choice and confirmed consent.");
              server.timeout(request, 0);
              return json(await pentests.switchRunModel(id, runId, switched.data), 202);
            }
            if (runId && action === "revert-fallback" && method === "POST") {
              const reverted = revertFallbackSchema.safeParse(await body(request));
              if (!reverted.success) throw new HttpError(400, "Reverting a fallback requires a role and confirmed consent.");
              return json({ run: await pentests.revertModelFallback(id, runId, reverted.data) });
            }
            if (runId && action === "cancel" && method === "POST") {
              if (!emptyBodySchema.safeParse(await body(request)).success) throw new HttpError(400, "Stopping a pentest expects an empty JSON object.");
              return json({ run: await pentests.cancelRun(id, runId) });
            }
            throw new HttpError(405, "Method not allowed.");
          }
          const engagementMatch = path.match(/^\/api\/pentests\/([a-f0-9-]{36})$/);
          if (engagementMatch) {
            const id = engagementMatch[1]!;
            if (method === "GET") return json(await pentests.get(id));
            if (method === "PATCH") {
              // Validate for field errors, but pass the raw body: an edit changes only the keys it sends.
              const raw = await body(request);
              pentestInput(engagementPatchSchema, raw);
              return json({ pentest: await pentests.update(id, raw as EngagementPatch) });
            }
            if (method === "DELETE") {
              if (!emptyBodySchema.safeParse(await body(request)).success) throw new HttpError(400, "Deleting a pentest expects an empty JSON object.");
              await pentests.remove(id);
              return json({ deleted: true });
            }
            throw new HttpError(405, "Method not allowed.");
          }
          throw new HttpError(404, "API route not found.");
        }
        if (path === "/api/account" || path.startsWith("/api/account/")) {
          const account = workspace.account;
          if (!account) throw new HttpError(404, "OpenHack sign-in is not available in this install.");
          if (path === "/api/account" && method === "GET") return json({ account: await account.view() });
          if ((path === "/api/account/sign-in" || path === "/api/account/sign-out") && method === "POST") {
            if (!emptyBodySchema.safeParse(await body(request)).success) throw new HttpError(400, "This action expects an empty JSON object.");
            return json({ account: path.endsWith("/sign-in") ? await account.startSignIn() : await account.signOut() });
          }
          if (!["/api/account", "/api/account/sign-in", "/api/account/sign-out"].includes(path)) throw new HttpError(404, "API route not found.");
          throw new HttpError(405, "Method not allowed.");
        }
        if (path === "/api/update" || path.startsWith("/api/update/")) {
          const updater = options.updater;
          if (!updater) throw new HttpError(404, "Not found.");
          if (path === "/api/update" && method === "GET") return json({ update: await updater.view() });
          if ((path === "/api/update/check" || path === "/api/update/install") && method === "POST") {
            if (!emptyBodySchema.safeParse(await body(request)).success) throw new HttpError(400, "This request expects an empty JSON object.");
            if (path === "/api/update/check") return json({ update: await updater.view({ check: true }) });
            if (updater.busy) return json({ update: await updater.view() }, 202);
            // Updating restarts the dashboard, which would stop work in progress.
            if ((options.lifecycle?.activeScans() ?? 0) > 0) throw new HttpError(409, "A scan or pentest is running. Update when it finishes.");
            // The download runs on after this reply; the dashboard reads its progress from GET /api/update.
            void updater.install().catch(() => {});
            return json({ update: await updater.view() }, 202);
          }
          throw new HttpError(405, "Method not allowed.");
        }
        if (path === "/api/settings") {
          if (method === "GET") return json({ settings: await workspace.getSettings() });
          if (method === "PATCH") return json({ settings: await workspace.updateSettings(settingsPatchSchema.parse(await body(request))) });
          throw new HttpError(405, "Method not allowed.");
        }
        if (path === "/api/kb/status") {
          if (method !== "GET") throw new HttpError(405, "Method not allowed.");
          const settings = await workspace.getSettings();
          const creds = await readCredentials(settings.home).catch(() => ({}));
          return json({
            stats: kbStats(defaultKbPath(settings.home)),
            notholyConfigured: Boolean((creds as Record<string, string | undefined>).notholy || process.env.NOTHOLY_API_KEY),
          });
        }
        if (path === "/api/kb/sync") {
          if (method !== "POST") throw new HttpError(405, "Method not allowed.");
          const parsed = kbSyncSchema.parse(await body(request));
          const settings = await workspace.getSettings();
          const dbPath = defaultKbPath(settings.home);
          const engineDir = findEngineRoot();
          const knowledgeDataDir = engineDir ? join(engineDir, "src", "ph4", "assets", "artex", "knowledge", "data") : "";
          const sources = [...(parsed.sources ?? ["bundled", "cisa_kev", "ghsa", "osv"])];
          if (parsed.includeNotHolyCke && !sources.includes("notholy_cke")) sources.push("notholy_cke");
          const creds = sources.includes("notholy_cke") ? await readCredentials(settings.home).catch(() => ({})) : {};
          const notholyApiKey = (creds as Record<string, string | undefined>).notholy ?? process.env.NOTHOLY_API_KEY;
          server.timeout(request, 0);
          const results = await syncKb(dbPath, {
            knowledgeDataDir,
            sources,
            notholyApiKey,
            topics: parsed.topics,
          });
          return json({ results, stats: kbStats(dbPath) });
        }
        if (path === "/api/kb/search") {
          if (method !== "GET") throw new HttpError(405, "Method not allowed.");
          const settings = await workspace.getSettings();
          const q = (url.searchParams.get("q") ?? "").trim().slice(0, 200);
          const source = (url.searchParams.get("source") ?? "").trim().slice(0, 40) || undefined;
          const domain = (url.searchParams.get("domain") ?? "").trim().slice(0, 60) || undefined;
          const limit = Math.max(1, Math.min(20, Number(url.searchParams.get("limit") ?? "8") || 8));
          return json({ hits: searchKb(defaultKbPath(settings.home), q, { source, domain, limit }) });
        }
        if (path === "/api/providers/refresh") {
          if (method !== "POST") throw new HttpError(405, "Method not allowed.");
          if (!emptyBodySchema.safeParse(await body(request)).success) throw new HttpError(400, "Provider refresh expects an empty JSON object.");
          return json({ providers: await workspace.refreshProviders() });
        }
        const modelsRoute = path.match(/^\/api\/providers\/(openai|anthropic|morph|notholy|codex|claude-code|custom:[a-f0-9-]{36})\/models$/);
        if (modelsRoute) {
          if (method !== "GET") throw new HttpError(405, "Method not allowed.");
          const provider = modelsRoute[1] as ProviderRef;
          try { return json({ models: await workspace.listModels(provider, url.searchParams.get("refresh") === "1") }); }
          catch (failure) { throw new HttpError(502, failure instanceof Error ? failure.message : "The provider could not list its models."); }
        }
        if (path === "/api/providers/claude-code/models/renew") {
          if (method !== "POST") throw new HttpError(405, "Method not allowed.");
          if (!emptyBodySchema.safeParse(await body(request)).success) throw new HttpError(400, "Renewing the model list expects an empty JSON object.");
          try { return json({ models: await workspace.renewClaudeCodeModels() }); }
          catch (failure) { throw new HttpError(502, failure instanceof Error ? failure.message : "Claude Code could not renew its models."); }
        }
        const credentialRoute = path.match(/^\/api\/providers\/(openai|anthropic|morph|notholy|custom:[a-f0-9-]{36})\/credentials$/);
        if (credentialRoute) {
          if (method !== "POST" && method !== "DELETE") throw new HttpError(405, "Method not allowed.");
          const provider = credentialRoute[1] as CredentialProvider;
          const input = await body(request);
          if (method === "DELETE") {
            if (!emptyBodySchema.safeParse(input).success) throw new HttpError(400, "Removing saved credentials expects an empty JSON object.");
            try { return json({ settings: await workspace.removeCredential(provider) }); }
            catch { throw new HttpError(500, "Could not finish removing the saved API key. Check the OpenHack data directory and retry."); }
          }
          const parsed = credentialSchema.safeParse(input);
          if (!parsed.success) throw new HttpError(400, "Provide a nonempty API key of at most 8192 characters, without whitespace or control characters.");
          // A key the provider refuses is not saved. The message is OpenHack's own, never the provider's response.
          try { await workspace.verifyCredential?.(provider, parsed.data.key); }
          catch (failure) { throw new HttpError(400, failure instanceof KeyRejectedError ? failure.message : "Could not check the API key. Try again."); }
          try { return json({ settings: await workspace.configureCredential(provider, parsed.data.key) }); }
          catch { throw new HttpError(500, "Could not finish saving the API key. Check the OpenHack data directory and retry."); }
        }
        if (path === "/api/directories/list") {
          if (method !== "POST") throw new HttpError(405, "Method not allowed.");
          return json(await listDirectories(directoryListSchema.parse(await body(request))));
        }
        if (path === "/api/directories/pick") {
          if (method !== "POST") throw new HttpError(405, "Method not allowed.");
          if (!emptyBodySchema.safeParse(await body(request)).success) throw new HttpError(400, "Choosing a folder expects an empty JSON object.");
          if (picking) throw new FolderPickerError(409, "A folder chooser is already open. Finish or cancel it first.");
          picking = true;
          // The user may keep the native dialog open well past the default idle timeout.
          server.timeout(request, 0);
          try {
            const chosen = await pickDirectory(request.signal);
            return json({ path: typeof chosen === "string" && chosen ? chosen : null });
          } finally { picking = false; }
        }
        if (path === "/api" || path.startsWith("/api/")) throw new HttpError(404, "API route not found.");
        if (method !== "GET" && method !== "HEAD") throw new HttpError(405, "Method not allowed.");
        const file = await dashboardFile(webDir, path, standalone && options.webDir === undefined);
        if (!file) {
          if (path === "/" && !existsSync(resolve(webDir, "index.html"))) {
            return new Response("The dashboard has not been built. Run `bun run build`, then start OpenHack again.", { status: 503, headers });
          }
          throw new HttpError(404, "File not found.");
        }
        const asset = Bun.file(file);
        headers.set("Content-Type", asset.type || "application/octet-stream");
        if (extname(file) !== ".html" && path.startsWith("/assets/")) headers.set("Cache-Control", "public, max-age=31536000, immutable");
        return new Response(method === "HEAD" ? null : asset, { headers });
      } catch (value) {
        const error = value instanceof Error ? value : new Error("The local request failed.");
        const status = errorStatus(error);
        const message = error instanceof z.ZodError
          ? "Invalid request data. Check the supplied fields and values."
          : error instanceof URIError ? "The URL is malformed."
          : status >= 500 && !(error instanceof HttpError) && !(error instanceof FolderPickerError) && !(error instanceof AccountError) ? "The local request could not be completed. Check the OpenHack data directory and try again."
          : error.message;
        return json({ error: message }, error instanceof URIError ? 400 : status);
      }
    },
  });
}
