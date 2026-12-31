import { createHash } from "node:crypto";
import { join } from "node:path";
import { z } from "zod";
import type { Settings } from "../shared/contracts";
import type { MastReport } from "../shared/mast";
import type { DiagnosisConsent, DiagnosisSelection, DiagnosisView } from "../shared/mast-diagnosis";
import { customRefId, isCustomRef, providerLabel } from "../shared/providers";
import type { AgentClient } from "../harnesses/code-scanning/openai";
import { diagnosisSample, runDiagnosis, storedResult, validateDiagnosis } from "../harnesses/pentest/mast/diagnosis";
import { atomicJson, isMissing, privateDirectory, processLock, readRegular, regularDirectory } from "./files";

interface Dependencies {
  home: string;
  settings: () => Promise<Settings>;
  client: (settings: Settings) => Promise<AgentClient>;
  read: (id: string, runId: string) => Promise<MastReport>;
}

const digest = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const timeoutMs = 90_000;
const record = z.object({
  key: z.string(), attempt: z.string().uuid(), started: z.number().int(),
  state: z.enum(["pending", "failed", "uncertain", "ready"]),
  reason: z.enum(["configuration", "connection", "invalid", "interrupted"]).optional(),
  result: storedResult.optional(),
}).strict();

function targetOf(settings: Settings): DiagnosisView["target"] {
  const ref = settings.provider;
  const endpoint = isCustomRef(ref) ? settings.customEndpoints?.find(e => e.id === customRefId(ref)) : undefined;
  return {
    id: digest(["mast-diagnosis-v1", ref, settings.model, settings.reasoning, endpoint]),
    provider: ref, label: providerLabel(ref, settings.customEndpoints), model: settings.model,
  };
}

export class DiagnosisChanged extends Error {
  constructor() { super("A run ou o provedor mudou. Atualize a auditoria antes de continuar."); }
}

/** Only an explicit request starts a diagnosis. Source journals and human verdicts are never modified. */
export class MastDiagnoses {
  private pending = new Map<string, Promise<DiagnosisView>>();
  private shutdownSignal = new AbortController();
  constructor(private deps: Dependencies) {}

  async shutdown() {
    this.shutdownSignal.abort();
    await Promise.allSettled(this.pending.values());
  }

  private async snapshot(id: string, runId: string, selection?: DiagnosisSelection) {
    const report = await this.deps.read(id, runId); // validates ownership and terminal status
    const current = await this.deps.settings();
    // A local override is never written to Settings. Reasoning options belong to the default model.
    if (selection && isCustomRef(selection.provider)
        && !current.customEndpoints?.some(e => e.id === customRefId(selection.provider))) throw new DiagnosisChanged();
    const settings = selection && (selection.provider !== current.provider || selection.model !== current.model)
      ? { ...current, provider: selection.provider, model: selection.model, reasoning: undefined }
      : current;
    const target = targetOf(settings);
    const key = digest([id, runId, report.revision, report.outcome, target.id]);
    const sample = diagnosisSample(report);
    const folder = join(this.deps.home, "pentests", id, "mast-reviews");
    const path = join(folder, key + ".json");
    const base: DiagnosisView = {
      target, revision: report.revision, status: sample.entries.length ? "idle" : "empty",
      sampled: sample.entries.length, total: sample.total,
    };
    const read = async (): Promise<DiagnosisView> => {
      try {
        await regularDirectory(folder);
        const item = record.parse(JSON.parse(await readRegular(path, 64 * 1024)));
        if (item.key !== key) throw new Error();
        if (item.state === "ready") return { ...base, status: "ready", result: validateDiagnosis(item.result, sample) };
        if (item.state === "pending") {
          if (Date.now() - item.started < timeoutMs + 10_000) return { ...base, status: "running" };
          return { ...base, status: "uncertain", reason: "interrupted", retry: item.attempt };
        }
        return { ...base, status: item.state, reason: item.reason, retry: item.attempt };
      } catch (error) {
        if (isMissing(error)) return base;
        // An unreadable receipt cannot safely be treated as a fresh request.
        throw new Error("Stored diagnosis is invalid or unavailable.");
      }
    };
    return { key, path, folder, sample, settings, base, read };
  }

  async view(id: string, runId: string, selection?: DiagnosisSelection): Promise<DiagnosisView> {
    const snapshot = await this.snapshot(id, runId, selection);
    return this.pending.has(snapshot.key) ? { ...snapshot.base, status: "running" } : snapshot.read();
  }

  async generate(id: string, runId: string, consent: DiagnosisConsent): Promise<DiagnosisView> {
    const snapshot = await this.snapshot(id, runId, consent.selection);
    const { base, key } = snapshot;
    if (!consent.consent || base.target.id !== consent.target || base.revision !== consent.revision) throw new DiagnosisChanged();
    if (base.status === "empty") return base;
    this.shutdownSignal.signal.throwIfAborted();
    const prior = this.pending.get(key);
    if (prior) return prior;
    const execute = async (): Promise<DiagnosisView> => {
      await privateDirectory(snapshot.folder);
      const release = await processLock(snapshot.path + ".lock");
      try {
        const current = await snapshot.read();
        if (current.status !== "idle" && (!current.retry || current.retry !== consent.retry)) return current;
        if (current.status === "idle" && consent.retry) throw new DiagnosisChanged();
        const assertCurrent = async () => {
          if ((await this.snapshot(id, runId, consent.selection)).key !== key) throw new DiagnosisChanged();
        };
        await assertCurrent();
        const receipt = { key, attempt: crypto.randomUUID(), started: Date.now() };
        const save = (entry: Pick<z.infer<typeof record>, "state" | "reason" | "result">) =>
          atomicJson(snapshot.path, { ...receipt, ...entry }, { durable: true });
        const signal = AbortSignal.any([this.shutdownSignal.signal, AbortSignal.timeout(timeoutMs)]);
        let sent = false;
        let client: AgentClient;
        try { client = await this.deps.client(snapshot.settings); }
        catch {
          await save({ state: "failed", reason: "configuration" });
          return snapshot.read();
        }
        // Write a durable intent before dispatch. A lost response must not cause a second charge.
        await save({ state: "pending" });
        let result: DiagnosisView["result"];
        try {
          result = await runDiagnosis(client, snapshot.sample, signal, async () => {
            if (sent) throw new Error("No automatic retries for a diagnosis.");
            await assertCurrent();
            signal.throwIfAborted();
            sent = true;
          });
          await assertCurrent();
        } catch (error) {
          if (error instanceof DiagnosisChanged) throw error;
          const invalid = error instanceof z.ZodError || (error instanceof Error && error.message.startsWith("Invalid diagnostic"));
          await save({ state: invalid ? "failed" : "uncertain", reason: invalid ? "invalid" : "connection" });
          return snapshot.read();
        }
        await save({ state: "ready", result });
        return { ...base, status: "ready", result };
      } finally { await release(); }
    };
    const pending = execute().finally(() => { this.pending.delete(key); });
    this.pending.set(key, pending);
    return pending;
  }
}
