"use client";

import { useEffect, useState } from "react";
import {
  BrainCircuit,
  Check,
  KeyRound,
  Loader2,
  RefreshCw,
  ServerCog,
  TriangleAlert,
} from "lucide-react";
import {
  getAgentStatus,
  getConfig,
  getHealth,
  listModels,
  reloadConfig,
  setLlmConfig,
  type AgentStatus,
  type BackendHealth,
  type LlmConfig,
  type ModelInfo,
} from "@/lib/api";
import { cn } from "@/lib/cn";
import { BRAND } from "@/lib/brand";
import { Page, Card, TONE } from "@/components/ui/primitives";

export function SettingsView() {
  const [cfg, setCfg] = useState<LlmConfig | null>(null);
  const [models, setModels] = useState<ModelInfo[]>([]);
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [health, setHealth] = useState<BackendHealth | null>(null);
  const [loading, setLoading] = useState(true);

  // Editable fields
  const [model, setModel] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [apiBase, setApiBase] = useState("");
  const [baseChanged, setBaseChanged] = useState(false);
  const [removeKey, setRemoveKey] = useState(false);
  const [saving, setSaving] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);

  async function refresh() {
    setLoading(true);
    const [c, m, s, h] = await Promise.allSettled([getConfig(), listModels(), getAgentStatus(), getHealth()]);
    if (c.status === "fulfilled") {
      setCfg(c.value);
      setModel(c.value.model);
      setApiBase("");
      setBaseChanged(false);
    } else {
      setCfg(null);
      setResult({ok:false,message:"Could not read the current settings. Retry Reload before saving to avoid replacing an unknown configuration."});
    }
    if (m.status === "fulfilled") setModels(m.value);
    setStatus(s.status === "fulfilled" ? s.value : null);
    setHealth(h.status === "fulfilled" ? h.value : null);
    setLoading(false);
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function save() {
    setSaving(true);
    setResult(null);
    try {
      const body: { model?: string; api_key?: string; api_base?: string } = {};
      body.model = model.trim();
      if (apiKey.trim() || removeKey) body.api_key = removeKey ? "" : apiKey.trim();
      if (baseChanged) body.api_base = apiBase.trim();
      const res = await setLlmConfig(body);
      setResult({
        ok: res.usable,
        message: res.usable
          ? `Saved. Active model: ${res.model}.`
          : `Saved, but not usable yet: ${res.reason || "check the model id and key."}`,
      });
      setApiKey("");
      setRemoveKey(false);
      setBaseChanged(false);
      await refresh();
    } catch (e) {
      setResult({ ok: false, message: e instanceof Error ? e.message : "Failed to save." });
    } finally {
      setSaving(false);
    }
  }

  async function doReload() {
    setSaving(true);
    try {
      await reloadConfig();
      await refresh();
      setResult({ ok: true, message: "Reloaded config and tool availability from .env." });
    } catch (e) {
      setResult({ ok: false, message: e instanceof Error ? e.message : "Reload failed." });
    } finally {
      setSaving(false);
    }
  }

  const backendLabel = health?.ready ? "live" : health ? "not ready" : "offline";
  const backendTone = health?.ready ? "text-ok" : health ? "text-warn" : "text-danger";

  return (
    <div className="h-full overflow-y-auto">
      <Page
        title="Settings"
        description={<>Configure the model that drives {BRAND} and check the backend. These settings apply to this local instance and are stored in the project <code className="font-mono text-ink">.env</code>.</>}
        width="max-w-3xl"
      >
        {loading ? (
          <div className="flex items-center gap-2 text-ink-faint">
            <Loader2 size={16} className="animate-spin" /> Loading settings…
          </div>
        ) : (
          <>
            {/* Model card */}
            <Card
              title="Model / LLM provider"
              icon={BrainCircuit}
              actions={
                cfg && (
                  <span
                    className={cn(
                      "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium",
                      status?.model_active ? TONE.ok.soft : TONE.danger.soft,
                    )}
                  >
                    {status?.model_active ? <Check size={11} /> : <TriangleAlert size={11} />}
                    {status?.model_active ? "configured" : "not configured"}
                  </span>
                )
              }
            >
              <p className="mt-1.5 text-[12.5px] text-ink-faint">
                Any LiteLLM model id — e.g. <code className="font-mono">anthropic/claude-sonnet-4</code>,{" "}
                <code className="font-mono">openrouter/meta-llama/llama-3.1-70b-instruct</code>,{" "}
                <code className="font-mono">groq/llama-3.1-8b-instant</code>, or{" "}
                <code className="font-mono">ollama/llama3.1</code> (local).
              </p>

              <label htmlFor="model-id" className="mt-4 block text-[12px] font-medium text-ink-dim">Model id</label>
              <input
                id="model-id"
                list="osprey-models"
                value={model}
                onChange={(e) => setModel(e.target.value)}
                placeholder="provider/model-name"
                className="mt-1 w-full rounded-lg border border-border bg-surface-2 px-3 py-2 font-mono text-[13px] text-ink placeholder:text-ink-faint focus:border-accent/60 focus:shadow-focus focus:outline-none"
              />
              <datalist id="osprey-models">
                {models.map((m) => (
                  <option key={m.name} value={m.name}>
                    {m.provider} — {m.description}
                  </option>
                ))}
              </datalist>

              <label htmlFor="api-key" className="mt-4 block text-[12px] font-medium text-ink-dim">
                API key {cfg?.has_api_key && <span className="text-ink-faint">· currently set</span>}
              </label>
              <div className="mt-1 flex items-center gap-2 rounded-lg border border-border bg-surface-2 px-3 focus-within:border-accent/60">
                <KeyRound size={14} className="text-ink-faint" />
                <input
                  id="api-key"
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder={cfg?.has_api_key ? "•••••••• (leave blank to keep)" : "paste provider API key"}
                  className="w-full bg-transparent py-2 font-mono text-[13px] text-ink placeholder:text-ink-faint focus:outline-none"
                  autoComplete="off"
                />
              </div>
              {cfg?.has_api_key && <label className="mt-2 flex gap-2 text-xs text-ink-dim"><input type="checkbox" checked={removeKey} onChange={(e) => setRemoveKey(e.target.checked)} /> Remove saved key</label>}
              {model.split("/")[0] !== cfg?.model.split("/")[0] && <p className="mt-2 text-xs text-warn">Changing providers clears the previous key and custom URL. Enter credentials for the new provider.</p>}

              <label htmlFor="api-base" className="mt-4 block text-[12px] font-medium text-ink-dim">
                API base URL <span className="text-ink-faint">· optional (proxies / local Ollama)</span>
              </label>
              <input
                id="api-base"
                value={apiBase}
                onChange={(e) => { setApiBase(e.target.value); setBaseChanged(true); }}
                placeholder={cfg?.has_custom_base ? "custom base set — blank keeps it" : "https://… (leave blank for default)"}
                className="mt-1 w-full rounded-lg border border-border bg-surface-2 px-3 py-2 font-mono text-[13px] text-ink placeholder:text-ink-faint focus:border-accent/60 focus:shadow-focus focus:outline-none"
              />
              {cfg?.has_custom_base && <button className="btn-ghost mt-1 text-xs" onClick={() => { setApiBase(""); setBaseChanged(true); }}>Use provider default URL</button>}
              {cfg?.has_api_key && baseChanged && !apiKey.trim() && !removeKey && <p className="mt-2 text-xs text-warn">Changing the API URL clears the saved key. Enter a key for the new URL.</p>}

              <div className="mt-4 flex items-center gap-2">
                <button onClick={save} disabled={saving || !cfg || !model.trim()} className="btn-primary">
                  {saving ? <Loader2 size={14} className="animate-spin" /> : <Check size={14} />} Save & apply
                </button>
                <button onClick={doReload} disabled={saving} className="btn-outline" title="Re-read .env and tools">
                  <RefreshCw size={13} /> Reload from .env
                </button>
              </div>

              {result && (
                <div
                  className={cn(
                    "mt-3 rounded-lg border px-3 py-2 text-[12.5px]",
                    result.ok ? "border-ok/30 bg-ok/10 text-ok" : "border-danger/30 bg-danger/10 text-danger",
                  )}
                >
                  {result.message}
                </div>
              )}

              <p className="mt-3 text-[11.5px] text-ink-faint">
                The key is written to <code className="font-mono">.env</code> on this machine and never shown
                back here. Configuration checks do not verify network access, API-key validity, or tool-calling support. Changes apply to the next message; a running assessment keeps its current model.
              </p>
            </Card>

            {/* Backend & tools card */}
            <Card
              title="Backend & tools"
              icon={ServerCog}
              actions={
                <span className={cn("inline-flex items-center gap-1.5 text-[12px] font-medium", backendTone)}>
                  <span className="h-1.5 w-1.5 rounded-full bg-current" />
                  {backendLabel}
                </span>
              }
            >
              <dl className="mt-3 grid grid-cols-2 gap-3">
                <Stat label="Backend version" value={health?.version || "—"} mono />
                <Stat label="API contract" value={String(health?.api_contract_version ?? "—")} mono />
                <Stat label="Active model" value={status?.model_active ? status.model : "—"} mono />
                <Stat label="Tools available" value={status ? String(status.tools_available) : "—"} />
                <Stat label="Max agent turns" value={cfg ? String(cfg.max_agent_turns) : "—"} />
                <Stat label="Temperature" value={cfg ? String(cfg.temperature) : "—"} />
              </dl>
              <p className="mt-3 text-[11.5px] text-ink-faint">
                Tool availability is cached for the backend process; after starting/stopping the Kali tools
                container, hit <span className="text-ink-dim">Reload from .env</span> above to refresh it.
              </p>
            </Card>
          </>
        )}
      </Page>
    </div>
  );
}

function Stat({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded-lg border border-border bg-surface-2 px-3 py-2">
      <dt className="eyebrow">{label}</dt>
      <dd className={cn("mt-0.5 truncate text-[13px] text-ink", mono && "font-mono")} title={value}>
        {value}
      </dd>
    </div>
  );
}
