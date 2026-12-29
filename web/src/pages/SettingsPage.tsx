import { Button } from "../components/controls/Button";
import { Input } from "../components/controls/Input";
import { NumberInput } from "../components/controls/NumberInput";
import { Textarea } from "../components/controls/Textarea";
import { useCallback, useEffect, useRef, useState } from "react";
import { useRequestGate } from "../use-request-gate";
import { RefreshCw } from "../components/nucleo-icons";
import "./settings.css";
import { ProviderSettings, providerModel, type ModelLists } from "../components/ProviderSettings";
import type { SettingsResponse, SettingsView } from "../../../src/shared/contracts";
import {
  providerLabel,
  type ProviderModelsResponse,
  type ProviderRef,
  type ProviderStatus,
} from "../../../src/shared/providers";
import { errorMessage, request } from "../api";
import { routeHash } from "../App";
import { ErrorBanner, Loading, Spinner } from "../components/ui";
import { OpenHackAccountSettings, useOpenHackAccount } from "../components/OpenHackAccount";
import { Checkbox } from "../components/controls/Checkbox";
import { installUpdate, loadUpdate, useUpdate } from "../update";

/** Settings tabs are routes: #/settings (Provider), #/settings/instructions, #/settings/limits, #/settings/hunting, #/settings/workspace, #/settings/account. */
export const SETTINGS_TABS = [
  ["provider", "Provider"],
  ["instructions", "System instructions"],
  ["limits", "Limits"],
  ["hunting", "Hunting & KB"],
  ["workspace", "Workspace"],
  ["account", "OpenHack account"],
] as const;
export type SettingsTab = (typeof SETTINGS_TABS)[number][0];
const tabHref = (tab: SettingsTab) => (tab === "provider" ? routeHash("settings") : routeHash("settings", tab));

export function SettingsPage({ tab: requested }: { tab?: string }) {
  const { available: accountAvailable } = useOpenHackAccount();
  const tabs = SETTINGS_TABS.filter(([key]) => key !== "account" || accountAvailable);
  const tab: SettingsTab = tabs.some(([key]) => key === requested) ? (requested as SettingsTab) : "provider";
  const action = useRequestGate();
  const [settings, setSettings] = useState<SettingsView>();
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [lists, setLists] = useState<ModelLists>({});
  const [listVersion, setListVersion] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    void request<SettingsResponse>("/settings", { signal: controller.signal })
      .then((result) => { if (!controller.signal.aborted) setSettings(result.settings); })
      .catch((failure) => { if (!controller.signal.aborted) setError(errorMessage(failure)); });
    return () => controller.abort();
  }, []);

  /** Save a patch immediately and adopt the returned settings. Provider/instructions autosave. */
  const save = useCallback(async (patch: Record<string, unknown>) => {
    setError(null);
    try {
      const result = await request<SettingsResponse>("/settings", { method: "PATCH", body: JSON.stringify(patch) });
      // Adopt the saved settings, but keep anything the user changed again while this save was in flight.
      setSettings((current) => {
        if (!current) return result.settings;
        const next: Record<string, unknown> = { ...result.settings };
        for (const key of Object.keys(patch)) {
          const local = (current as unknown as Record<string, unknown>)[key];
          if (JSON.stringify(local) !== JSON.stringify(patch[key])) next[key] = local;
        }
        return next as unknown as SettingsView;
      });
    } catch (failure) {
      setError(errorMessage(failure));
    }
  }, []);

  function mergeProviderMetadata(next: SettingsView) {
    setSettings(next);
  }

  function setDefault(ref: ProviderRef) {
    if (!settings) return;
    const model = providerModel(settings, lists, ref) ?? settings.models?.[ref] ?? settings.model;
    setSettings({ ...settings, provider: ref, model, reasoning: ref === settings.provider ? settings.reasoning : undefined });
    void save({ provider: ref, model, models: { ...settings.models, [ref]: model }, reasoning: ref === settings.provider ? settings.reasoning ?? null : null });
  }
  function setModel(ref: ProviderRef, model: string) {
    if (!settings) return;
    const models = { ...settings.models, [ref]: model };
    setSettings({ ...settings, models, ...(ref === settings.provider ? { model } : {}) });
    void save({ models, ...(ref === settings.provider ? { model } : {}) });
  }

  // Live model lists for every connected provider (the API, or the signed-in CLI).
  const readyKey = settings?.providers.filter((item) => item.ready).map((item) => item.id).join(",") ?? "";
  const endpointKey = (settings?.customEndpoints ?? []).map((e) => `${e.id}:${e.baseUrl}:${e.api}:${e.auth}`).join("|");
  useEffect(() => {
    if (!readyKey) return;
    const controller = new AbortController();
    for (const id of readyKey.split(",") as ProviderRef[]) {
      void request<ProviderModelsResponse>(`/providers/${id}/models${listVersion ? "?refresh=1" : ""}`, { signal: controller.signal })
        .then((result) => { if (!controller.signal.aborted) setLists((current) => ({ ...current, [id]: { models: result.models } })); })
        .catch((failure) => { if (!controller.signal.aborted) setLists((current) => ({ ...current, [id]: { error: errorMessage(failure) } })); });
    }
    return () => controller.abort();
  }, [readyKey, endpointKey, listVersion]);

  async function refreshAvailability() {
    const signal = action.begin();
    if (!signal) return;
    setRefreshing(true);
    setError(null);
    try {
      const result = await request<{ providers: ProviderStatus[] }>("/providers/refresh", { method: "POST", body: "{}", signal });
      if (action.owns(signal)) {
        setSettings((current) => (current ? { ...current, providers: result.providers } : current));
        setListVersion((version) => version + 1);
      }
    } catch (failure) {
      if (action.owns(signal)) setError(errorMessage(failure));
    } finally {
      if (action.owns(signal)) setRefreshing(false);
      action.finish(signal);
    }
  }

  const defaultReady = !!settings?.providers.find((item) => item.id === settings.provider)?.ready;

  return (
    <section className="page">
      <div className="pagebar">
        <div className="page-title">
          <h1>Settings</h1>
        </div>
        {tab === "provider" && (
          <div className="actions">
            <Button className="button" onClick={() => void refreshAvailability()} disabled={refreshing}>
              {refreshing ? <Spinner size={12} /> : <RefreshCw size={12} />}
              {refreshing ? "Checking…" : "Check availability"}
            </Button>
          </div>
        )}
      </div>
      <ErrorBanner message={error} />
      {!settings ? (
        !error && <Loading />
      ) : (
        <div className="settings-layout">
          <nav className="view-tabs settings-tabs" aria-label="Settings sections">
            {tabs.map(([key, label]) => (
              <a key={key} href={tabHref(key)} aria-current={tab === key ? "page" : undefined}>
                {label}
              </a>
            ))}
          </nav>
          <div className="settings-scroll">
            <div className="settings-cards">
              {tab === "provider" && (
                <section className="settings-card">
                  {!defaultReady && (
                    <p className="scan-note provider-note">
                      Your default provider, {providerLabel(settings.provider, settings.customEndpoints)}, isn't connected. Make a connected provider the default for new scans.
                    </p>
                  )}
                  <ProviderSettings
                    settings={settings}
                    lists={lists}
                    disabled={refreshing}
                    onDefault={setDefault}
                    onModel={setModel}
                    onReasoning={(effort) => {
                      setSettings({ ...settings, reasoning: (effort || undefined) as SettingsView["reasoning"] });
                      void save({ reasoning: effort || null });
                    }}
                    onModels={(ref, models) => setLists((current) => ({ ...current, [ref]: { models } }))}
                    onCyberAccess={(program) => {
                      setSettings({ ...settings, cyberAccess: (program || undefined) as SettingsView["cyberAccess"] });
                      void save({ cyberAccess: program || null });
                    }}
                    onMetadata={mergeProviderMetadata}
                  />
                </section>
              )}

              {tab === "instructions" && <InstructionsTab settings={settings} onChange={(context) => setSettings({ ...settings, context })} onSave={(context) => void save({ context })} />}

              {tab === "limits" && <LimitsTab settings={settings} onChange={setSettings} onSave={save} />}
              {tab === "hunting" && <HuntingKbTab settings={settings} onChange={setSettings} onSave={save} />}
              {tab === "workspace" && <WorkspaceTab settings={settings} />}
              {tab === "workspace" && <UpdatesCard settings={settings} onChange={setSettings} />}
              {tab === "account" && <OpenHackAccountSettings />}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}

/** System instructions: one textarea, saved shortly after typing stops. */
function InstructionsTab({ settings, onChange, onSave }: { settings: SettingsView; onChange: (value: string) => void; onSave: (value: string) => void }) {
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const pending = useRef<string | undefined>(undefined);
  const save = useRef(onSave);
  save.current = onSave;
  // Leaving the tab with a save still waiting sends it now instead of dropping it.
  useEffect(() => () => {
    clearTimeout(timer.current);
    if (pending.current !== undefined) save.current(pending.current);
  }, []);
  return (
    <section className="settings-card">
      <div className="settings-block">
        <Textarea
          rows={8}
          aria-label="System instructions"
          value={settings.context}
          onChange={(event) => {
            const value = event.target.value;
            onChange(value);
            clearTimeout(timer.current);
            pending.current = value;
            timer.current = setTimeout(() => {
              pending.current = undefined;
              onSave(value);
            }, 700);
          }}
          maxLength={12000}
          placeholder="e.g. Admin routes sit behind the VPN; focus on the public API and webhook handlers."
        />
        <span className="settings-counter">{settings.context.length.toLocaleString()} / 12,000</span>
      </div>
    </section>
  );
}

/**
 * Workspace: the dashboard port and storage directory in a card. The port
 * applies only after a restart, so it has an explicit Save, and once changed
 * from the running port a restart notice stays until the dashboard restarts.
 */
type PentestDefaults = NonNullable<SettingsView["pentestDefaults"]>;
/** What a new pentest and a scan get when Settings leaves a limit unset. */
const PENTEST_FALLBACK = { minutes: 120, usd: 200, maxRequestsPerSecond: 20 };
const SCAN_SPEND_FALLBACK = 50;

/** One limit: a whole or decimal number, saved a moment after it stops changing and only when it is in range. */
function LimitRow({ title, desc, value, min, max, step = 1, digits = 0, suffix, onSave }: {
  title: string; desc: string; value: number; min: number; max: number; step?: number; digits?: number; suffix?: string; onSave: (value: number) => void;
}) {
  const [draft, setDraft] = useState(value);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => setDraft(value), [value]);
  useEffect(() => () => clearTimeout(timer.current), []);
  const valid = Number.isFinite(draft) && draft >= min && draft <= max;
  return (
    <div className="settings-row">
      <div className="settings-row-text">
        <span className="settings-row-title">{title}</span>
        <span className="settings-row-desc">{desc}</span>
        {!valid && <span className="error-text">Enter a value from {min} to {max}.</span>}
      </div>
      <div className="settings-row-control settings-limit-control">
        <NumberInput
          aria-label={title}
          min={min}
          max={max}
          step={step}
          fractionDigits={digits}
          value={draft}
          onValueChange={(next) => {
            setDraft(next);
            clearTimeout(timer.current);
            if (Number.isFinite(next) && next >= min && next <= max && next !== value) timer.current = setTimeout(() => onSave(next), 500);
          }}
        />
        <span className="settings-limit-suffix">{suffix ?? ""}</span>
      </div>
    </div>
  );
}

/**
 * Limits: ceilings, never targets. Scans and pentests use what they need and
 * stop at these. Saved as they change.
 */
function LimitsTab({ settings, onChange, onSave }: { settings: SettingsView; onChange: (next: SettingsView) => void; onSave: (patch: Record<string, unknown>) => Promise<void> }) {
  const pentest = { ...PENTEST_FALLBACK, ...settings.pentestDefaults };
  // Saves fire after a delay from rows rendered earlier: always build on the latest settings,
  // so changing two limits quickly never saves an old value of the other.
  const latest = useRef(settings);
  latest.current = settings;
  const scan = (patch: Partial<Pick<SettingsView, "workers" | "maxScanUsd">>) => {
    latest.current = { ...latest.current, ...patch };
    onChange(latest.current);
    void onSave(patch);
  };
  const setPentest = (patch: PentestDefaults) => {
    const pentestDefaults = { ...latest.current.pentestDefaults, ...patch };
    latest.current = { ...latest.current, pentestDefaults };
    onChange(latest.current);
    void onSave({ pentestDefaults });
  };
  return (
    <>
      <section className="settings-card">
        <div className="settings-card-header">
          <div>
            <h2>Code scans</h2>
            <p>Ceilings, not targets: a scan starts only the agents it has work for and slows down on its own when the provider rate-limits.</p>
          </div>
        </div>
        <div className="settings-rows">
          <LimitRow title="Max agents at once" desc="From 1 to 100. Codex and Claude Code run at most 8, since each agent is a program on this machine." value={settings.workers} min={1} max={100} onSave={(workers) => scan({ workers })} />
          <LimitRow title="Max spend per scan" desc="From $1 to $1,000. The scan stops starting agents at this amount; Resume continues it. Applies where the model's prices are known (Morph, and listed OpenAI models); Codex and Claude Code use your plan." value={settings.maxScanUsd ?? SCAN_SPEND_FALLBACK} min={1} max={1000} step={5} digits={2} suffix="USD" onSave={(maxScanUsd) => scan({ maxScanUsd })} />
        </div>
      </section>
      <section className="settings-card">
        <div className="settings-card-header">
          <div>
            <h2>New pentests</h2>
            <p>The limits a new pentest starts with. Each pentest can change its own in its Settings tab.</p>
          </div>
        </div>
        <div className="settings-rows">
          <LimitRow title="Max time" desc="The whole run: mapping, testing, and checking and proving findings. From 10 minutes to 8 hours." value={pentest.minutes} min={10} max={480} step={10} suffix="min" onSave={(minutes) => setPentest({ minutes })} />
          <LimitRow title="Max spend" desc="Model spend for the whole run. From $0.10 to $1,000." value={pentest.usd} min={0.1} max={1000} step={10} digits={2} suffix="USD" onSave={(usd) => setPentest({ usd })} />
          <LimitRow title="Max requests per second" desc="The most traffic sent to the target. From 0.1 to 100." value={pentest.maxRequestsPerSecond} min={0.1} max={100} step={1} digits={1} suffix="per second" onSave={(maxRequestsPerSecond) => setPentest({ maxRequestsPerSecond })} />
        </div>
      </section>
    </>
  );
}

interface KbStatusPayload {
  stats: {
    exists: boolean;
    path: string;
    totalEntries: number;
    bySource: Record<string, number>;
    kevCount: number;
    cveCount: number;
    stagingPending: number;
    recentSyncs: Array<{ source: string; status: string; accepted: number; rejected: number; ignored: number; sha256?: string; scanned_at?: string }>;
  };
  notholyConfigured: boolean;
}

interface KbSyncResult {
  source: string;
  status: string;
  accepted: number;
  rejected: number;
  ignored: number;
  sha256?: string;
  detail?: string;
}

interface KbSearchHit {
  source: string;
  id: string;
  title: string;
  description: string;
  cwe?: string;
  cve?: string;
  domain?: string;
  kev?: boolean;
}

function HuntingKbTab({
  settings,
  onChange,
  onSave,
}: {
  settings: SettingsView;
  onChange: (next: SettingsView) => void;
  onSave: (patch: Record<string, unknown>) => Promise<void>;
}) {
  const defaults = settings.pentestDefaults ?? {};
  const latest = useRef(settings);
  latest.current = settings;
  const setDefault = (patch: PentestDefaults) => {
    const pentestDefaults = { ...latest.current.pentestDefaults, ...patch };
    latest.current = { ...latest.current, pentestDefaults };
    onChange(latest.current);
    void onSave({ pentestDefaults });
  };

  const [kb, setKb] = useState<KbStatusPayload | null>(null);
  const [kbError, setKbError] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncResults, setSyncResults] = useState<KbSyncResult[]>([]);
  const [query, setQuery] = useState("");
  const [searching, setSearching] = useState(false);
  const [hits, setHits] = useState<KbSearchHit[]>([]);

  const loadKb = useCallback(async () => {
    try {
      const data = await request<KbStatusPayload>("/kb/status");
      setKb(data);
    } catch (failure) {
      setKbError(errorMessage(failure));
    }
  }, []);

  useEffect(() => {
    void loadKb();
  }, [loadKb]);

  async function runSync() {
    setSyncing(true);
    setKbError(null);
    setSyncResults([]);
    try {
      const includeNotHolyCke = Boolean(defaults.notholyCkeEnabled);
      const res = await request<{ results: KbSyncResult[]; stats: KbStatusPayload["stats"] }>("/kb/sync", {
        method: "POST",
        timeoutMs: 120_000,
        body: JSON.stringify({
          sources: ["bundled", "cisa_kev", "ghsa", "osv"],
          includeNotHolyCke,
        }),
      });
      setSyncResults(res.results ?? []);
      setKb((cur) => (cur ? { ...cur, stats: res.stats } : { stats: res.stats, notholyConfigured: includeNotHolyCke }));
    } catch (failure) {
      setKbError(errorMessage(failure));
    } finally {
      setSyncing(false);
    }
  }

  async function runSearch() {
    const q = query.trim();
    if (!q) return;
    setSearching(true);
    setKbError(null);
    try {
      const res = await request<{ hits: KbSearchHit[] }>(`/kb/search?q=${encodeURIComponent(q)}&limit=8`);
      setHits(res.hits ?? []);
    } catch (failure) {
      setKbError(errorMessage(failure));
    } finally {
      setSearching(false);
    }
  }

  return (
    <>
      <section className="settings-card">
        <div className="settings-card-header">
          <div>
            <h2>OpenHack Knowledge Base (SQLite FTS5) &amp; NotHoly CKE 2.0 MCP</h2>
            <p>
              Local offline vulnerability database mounted read-only into pentest containers (CWE, OWASP WSTG,
              MITRE ATT&amp;CK, Business-Logic Invariants, CISA KEV, GHSA, OSV, and optional NotHoly CKE 2.0 MCP).
            </p>
          </div>
          <Button className="button primary" disabled={syncing} onClick={() => void runSync()}>
            {syncing ? <Spinner size={12} /> : <RefreshCw size={12} />}
            {syncing ? "Syncing KB…" : "Sync KB now"}
          </Button>
        </div>
        <div className="settings-rows">
          <div className="settings-row">
            <div className="settings-row-text">
              <label className="settings-row-title" htmlFor="settings-kb-enabled">Enable OpenHack Knowledge Base (`kb.db`)</label>
              <span className="settings-row-desc">
                {kb?.stats.exists
                  ? `${kb.stats.totalEntries.toLocaleString()} entries indexed (${kb.stats.cveCount} CVEs, ${kb.stats.kevCount} CISA KEV, staging ${kb.stats.stagingPending}). Path: ${kb.stats.path}`
                  : "Not synced yet. Click Sync KB now to build ~/.openhack/kb.db on this host."}
              </span>
              {kb?.stats.exists && Object.keys(kb.stats.bySource).length > 0 && (
                <span className="settings-row-desc">
                  Sources: {Object.entries(kb.stats.bySource).map(([k, v]) => `${k}: ${v}`).join(" · ")}
                </span>
              )}
            </div>
            <Checkbox
              id="settings-kb-enabled"
              checked={defaults.kbEnabled !== false}
              onCheckedChange={(checked) => setDefault({ kbEnabled: checked })}
            />
          </div>

          <div className="settings-row">
            <div className="settings-row-text">
              <label className="settings-row-title" htmlFor="settings-notholy-cke">Enable NotHoly CKE 2.0 MCP on KB sync</label>
              <span className="settings-row-desc">
                Queries https://api.notholy.com/mcp on the host using generic vulnerability/domain topics only (never target URLs, cookies, source code, or findings).
                {kb ? (kb.notholyConfigured ? " NotHoly API key detected." : " Configure a NotHoly API key in Settings → Provider first.") : ""}
              </span>
            </div>
            <Checkbox
              id="settings-notholy-cke"
              checked={Boolean(defaults.notholyCkeEnabled)}
              onCheckedChange={(checked) => setDefault({ notholyCkeEnabled: checked })}
            />
          </div>
        </div>

        {syncResults.length > 0 && (
          <div className="settings-block" style={{ marginTop: 10 }}>
            <strong style={{ fontSize: 12 }}>Last sync hygiene report</strong>
            <ul style={{ margin: "6px 0 0", paddingLeft: 18, fontSize: 12 }}>
              {syncResults.map((r) => (
                <li key={r.source}>
                  <code>{r.source}</code> — {r.status} (accepted {r.accepted} / rejected {r.rejected} / ignored {r.ignored}
                  {r.sha256 ? ` · scan ${r.sha256}` : ""}
                  {r.detail ? ` · ${r.detail}` : ""})
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="settings-block" style={{ marginTop: 12 }}>
          <div style={{ display: "flex", gap: 8 }}>
            <Input
              aria-label="Search local knowledge base"
              placeholder="Search local KB (e.g. concurrent playback, CWE-639, Next.js middleware, OAuth)…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); void runSearch(); } }}
            />
            <Button className="button" disabled={searching || !query.trim()} onClick={() => void runSearch()}>
              {searching ? "Searching…" : "Search KB"}
            </Button>
          </div>
          {hits.length > 0 && (
            <ul style={{ margin: "8px 0 0", paddingLeft: 18, fontSize: 12 }}>
              {hits.map((h) => (
                <li key={`${h.source}:${h.id}`} style={{ marginBottom: 4 }}>
                  <strong>[{h.source}{h.kev ? " · KEV" : ""}{h.cwe ? ` · ${h.cwe}` : ""}] {h.id}</strong>: {h.title}
                  <div className="muted">{h.description}</div>
                </li>
              ))}
            </ul>
          )}
        </div>
        <ErrorBanner message={kbError} />
      </section>

      <section className="settings-card">
        <div className="settings-card-header">
          <div>
            <h2>Caido Proxy &amp; Hunting Workflow Defaults</h2>
            <p>Applied by default to new Burst Cognition pentests (can be customized per pentest in its Settings tab).</p>
          </div>
        </div>
        <div className="settings-rows">
          <div className="settings-row">
            <div className="settings-row-text">
              <label className="settings-row-title" htmlFor="settings-caido-enabled">Enable isolated Caido sidecar (`caido/caido:latest`)</label>
              <span className="settings-row-desc">
                Starts a job-scoped headless Caido proxy chained strictly behind OpenHack's marked TLS egress proxy (`proxy:3129`), unlocking `caido_history` and `caido_replay` plus automatic browser traffic capture.
              </span>
            </div>
            <Checkbox
              id="settings-caido-enabled"
              checked={Boolean(defaults.caidoEnabled)}
              onCheckedChange={(checked) => setDefault({ caidoEnabled: checked })}
            />
          </div>

          <div className="settings-row">
            <div className="settings-row-text">
              <label className="settings-row-title" htmlFor="settings-wayback-diff">Pre-recon Wayback CDX + JS-Diff (Past vs Present)</label>
              <span className="settings-row-desc">
                Compares prior-run recon and passive Internet Archive Wayback CDX / JS snapshots against current assets before exploration to highlight added, changed, and removed JS routes.
              </span>
            </div>
            <Checkbox
              id="settings-wayback-diff"
              checked={Boolean(defaults.waybackDiff)}
              onCheckedChange={(checked) => setDefault({ waybackDiff: checked })}
            />
          </div>

          <div className="settings-row">
            <div className="settings-row-text">
              <label className="settings-row-title" htmlFor="settings-batch-mode">Human-gated exploration batches (lock &amp; wait between batches)</label>
              <span className="settings-row-desc">
                Slices discovered surface into focused batches of 5–20 targets, runs dedicated JS analysts first, and pauses after each batch until you approve the next batch via consent dialog.
              </span>
            </div>
            <Checkbox
              id="settings-batch-mode"
              checked={Boolean(defaults.batchMode)}
              onCheckedChange={(checked) => setDefault({ batchMode: checked })}
            />
          </div>

          <LimitRow
            title="Default batch size (vertentes)"
            desc="How many focused routes/invariants each exploration batch contains (5–20)."
            value={defaults.batchSize ?? 10}
            min={5}
            max={20}
            step={1}
            suffix="slices"
            onSave={(batchSize) => setDefault({ batchSize })}
          />

          <LimitRow
            title="Dedicated JS-diff analysts"
            desc="Number of analyst workers dedicated to reading old vs new JS bundles before deep exploitation (0–4)."
            value={defaults.dedicatedJsAnalysts ?? 2}
            min={0}
            max={4}
            step={1}
            suffix="analysts"
            onSave={(dedicatedJsAnalysts) => setDefault({ dedicatedJsAnalysts })}
          />
        </div>
      </section>
    </>
  );
}

/** The installed version, the update button, and the two things OpenHack sends on its own, each with an off switch. */
function UpdatesCard({ settings, onChange }: { settings: SettingsView; onChange: (next: SettingsView) => void }) {
  const { view, target, error, checking } = useUpdate();
  const [saveError, setSaveError] = useState<string | null>(null);
  useEffect(() => { void loadUpdate(); }, []);
  async function save(patch: { updateCheck?: boolean; telemetry?: boolean }) {
    setSaveError(null);
    try {
      const response = await request<SettingsResponse>("/settings", { method: "PATCH", body: JSON.stringify(patch) });
      onChange(response.settings);
      if (patch.updateCheck !== undefined) void loadUpdate();
    } catch (failure) { setSaveError(errorMessage(failure)); }
  }
  const versionLabel = view?.branch && view.commit
    ? `OpenHack ${view.current} (${view.branch} @ ${view.commit})`
    : `OpenHack ${view?.current ?? ""}`;
  const status = !view ? "" : target ? `Updating to ${target}…`
    : view.available ? `${view.source ? `${view.source} (` : "Version "}${view.latest}${view.source ? ")" : ""} is available.`
    : view.latest ? "You have the newest version." : "";
  return (
    <section className="settings-card">
      <div className="settings-card-header">
        <div>
          <h2>Updates</h2>
        </div>
      </div>
      <div className="settings-rows">
        <div className="settings-row">
          <div className="settings-row-text">
            <span className="settings-row-title">{versionLabel}</span>
            <span className="settings-row-desc" role="status">
              {status}
              {view?.available && !view.canInstall ? ` ${view.reason} Run ${view.command} in a terminal.` : ""}
            </span>
          </div>
          <div className="settings-row-control settings-update-actions">
            {view?.available && view.canInstall ? (
              <Button className="button primary" disabled={!!target} onClick={() => void installUpdate()}>
                {target ? <Spinner size={12} /> : null}
                {target ? "Updating…" : `Update to ${view.latest}`}
              </Button>
            ) : (
              <Button className="button" disabled={checking || !view} onClick={() => void loadUpdate(true)}>
                {checking ? <Spinner size={12} /> : <RefreshCw size={12} />}
                {checking ? "Checking…" : "Check for updates"}
              </Button>
            )}
          </div>
        </div>
        <div className="settings-row">
          <div className="settings-row-text">
            <label className="settings-row-title" htmlFor="settings-update-check">Check for updates automatically</label>
            <span className="settings-row-desc">Asks this fork's main a few times a day. Nothing about you or your work is sent.</span>
          </div>
          <Checkbox id="settings-update-check" checked={settings.updateCheck !== false} onCheckedChange={checked => void save({ updateCheck: checked })} />
        </div>
        <div className="settings-row">
          <div className="settings-row-text">
            <label className="settings-row-title" htmlFor="settings-telemetry">Send an anonymous install and update event</label>
            <span className="settings-row-desc">One event when OpenHack is installed and one when it is updated: the version, operating system and processor type, with a random ID. Nothing about your code, targets or findings.</span>
          </div>
          <Checkbox id="settings-telemetry" checked={settings.telemetry !== false} onCheckedChange={checked => void save({ telemetry: checked })} />
        </div>
      </div>
      <ErrorBanner message={saveError ?? error ?? (view?.state === "idle" ? view.error ?? null : null)} />
    </section>
  );
}

function WorkspaceTab({ settings }: { settings: SettingsView }) {
  const [port, setPort] = useState(settings.port);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState<number>();
  const [error, setError] = useState<string | null>(null);
  const runningPort = Number(window.location.port) || settings.port;
  const savedOrCurrent = saved ?? settings.port;
  const changed = port !== savedOrCurrent;
  const needsRestart = savedOrCurrent !== runningPort;

  async function savePort() {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setError("Dashboard port must be a whole number between 1 and 65535.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await request<SettingsResponse>("/settings", { method: "PATCH", body: JSON.stringify({ port }) });
      setSaved(port);
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="settings-card">
      <div className="settings-rows">
        <div className="settings-row">
          <div className="settings-row-text">
            <span className="settings-row-title">Dashboard port</span>
            <span className="settings-row-desc">Applies the next time you start the dashboard.</span>
          </div>
          <div className="settings-row-control">
            <NumberInput id="settings-port" aria-label="Dashboard port" min={1} max={65535} value={port} onValueChange={setPort} required />
          </div>
        </div>
        <div className="settings-row">
          <div className="settings-row-text">
            <span className="settings-row-title">Storage directory</span>
            <span className="settings-row-desc">Scans, findings and saved keys live here.</span>
          </div>
          <code className="settings-path">{settings.home}</code>
        </div>
      </div>
      <ErrorBanner message={error} />
      <div className="settings-section-actions">
        {needsRestart ? (
          <span className="settings-restart" role="status">
            Saved. Restart the dashboard for port {savedOrCurrent}.
            <a className="settings-restart-link" href={`http://127.0.0.1:${savedOrCurrent}/`} target="_blank" rel="noreferrer">Open :{savedOrCurrent}</a>
          </span>
        ) : (
          <span className="muted" role="status">The dashboard runs on port {runningPort}.</span>
        )}
        <Button className="button primary" disabled={saving || !changed} onClick={() => void savePort()}>
          {saving ? "Saving…" : "Save"}
        </Button>
      </div>
    </section>
  );
}
