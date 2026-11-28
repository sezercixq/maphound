import { useSignal } from '@preact/signals';
import type { AuditRecord, FindingRecord, Severity } from '@/core/db';
import {
  queryLocalLlmFromUi,
  runSafeChecksFromUi,
  updateSiteSettingsFromUi,
} from '@/core/site-client';
import {
  type AuditCategory,
  type AuditFinding,
  type CsrfCandidate,
  generateCsrfRemediationSnippet,
  type HeaderStatus,
  type StackHint,
  type StackHintCategory,
} from '@/engine/audit';
import {
  buildAiContextBundle,
  buildNucleiTemplateYaml,
  DEFAULT_LOCAL_LLM_CONFIG,
  draftAuditReport,
  type LocalLlmConfig,
  sessionHarJson,
  validateLocalLlmUrl,
} from '@/engine/export';
import type { EndpointHit, SinkHit } from '@/engine/intel';
import type { ObservedApiEvent } from '@/engine/runtime';
import type { SafeCheckReport } from '@/engine/verify';
import {
  auditConfidenceTier,
  filterByTriage,
  findingTriageId,
  type TriageRecord,
} from '@/engine/workspace';
import { saveBlob } from '../export-client';
import { AUDIT_CATEGORY_KEYS, SEVERITY_KEYS } from '../format';
import { type MessageKey, t } from '../i18n';
import { highConfidenceOnly, refresh } from '../state';
import { Badge, CopyDraftButton, Section, Toggle } from './primitives';
import { TriageBar, TriageSummaryBar } from './TriageControls';

const STACK_CATEGORY_KEYS: Record<StackHintCategory, MessageKey> = {
  server: 'stackCatServer',
  runtime: 'stackCatRuntime',
  database: 'stackCatDatabase',
  cloud: 'stackCatCloud',
  api: 'stackCatApi',
  'build-os': 'stackCatBuildOs',
};

const STACK_CATEGORY_TONES: Record<StackHintCategory, string> = {
  server: 'bg-sky-500/15 text-sky-300',
  runtime: 'bg-violet-500/15 text-violet-300',
  database: 'bg-emerald-500/15 text-emerald-300',
  cloud: 'bg-cyan-500/15 text-cyan-300',
  api: 'bg-amber-500/15 text-amber-200',
  'build-os': 'bg-zinc-800 text-zinc-300',
};

const SEVERITY_STYLE: Record<Severity, { bar: string; badge: string }> = {
  critical: { bar: 'bg-red-500', badge: 'bg-red-500/15 text-red-300' },
  high: { bar: 'bg-orange-400', badge: 'bg-orange-400/15 text-orange-300' },
  medium: { bar: 'bg-amber-300', badge: 'bg-amber-300/15 text-amber-200' },
  low: { bar: 'bg-sky-400', badge: 'bg-sky-400/15 text-sky-300' },
  info: { bar: 'bg-zinc-600', badge: 'bg-zinc-800 text-zinc-400' },
};

const MATRIX_TONE: Record<HeaderStatus, 'ok' | 'warn' | 'error' | 'muted'> = {
  ok: 'ok',
  weak: 'warn',
  missing: 'error',
  info: 'muted',
};

const MATRIX_KEY: Record<
  HeaderStatus,
  'auditStatusOk' | 'auditStatusWeak' | 'auditStatusMissing' | 'auditStatusInfo'
> = {
  ok: 'auditStatusOk',
  weak: 'auditStatusWeak',
  missing: 'auditStatusMissing',
  info: 'auditStatusInfo',
};

const CATEGORIES: readonly AuditCategory[] = [
  'headers',
  'cookie',
  'storage',
  'supply-chain',
  'oauth',
  'worker-wasm',
];

export function SecurityAuditView({
  audits,
  findings,
  counts,
  stackHints = [],
  safeChecks,
  origin,
  secretFindings = [],
  sinks = [],
  endpoints = [],
  runtimeApi = [],
  csrfCandidates = [],
  localLlm,
  triageRecords = [],
  triageById = new Map(),
}: {
  audits: AuditRecord[];
  findings: AuditFinding[];
  counts: Record<Severity, number>;
  stackHints?: readonly StackHint[];
  safeChecks?: SafeCheckReport;
  origin: string;
  secretFindings?: readonly FindingRecord[];
  sinks?: readonly SinkHit[];
  endpoints?: readonly EndpointHit[];
  runtimeApi?: readonly ObservedApiEvent[];
  csrfCandidates?: readonly CsrfCandidate[];
  localLlm?: LocalLlmConfig;
  triageRecords?: readonly TriageRecord[];
  triageById?: ReadonlyMap<string, TriageRecord>;
}) {
  const activeCategory = useSignal<AuditCategory | 'all'>('all');
  const showDismissed = useSignal(false);
  const selectedAuditId = useSignal<string | null>(null);
  const rawOpen = useSignal(false);
  const rawCopied = useSignal(false);
  const checkingSafe = useSignal(false);
  const copiedTool = useSignal<string | null>(null);
  const llmEndpoint = useSignal(localLlm?.endpoint ?? DEFAULT_LOCAL_LLM_CONFIG.endpoint);
  const llmModel = useSignal(localLlm?.model ?? DEFAULT_LOCAL_LLM_CONFIG.model);
  const llmBusy = useSignal(false);
  const llmOutput = useSignal<string | null>(null);
  const llmError = useSignal<string | null>(null);

  const llmEnabled = Boolean(localLlm?.enabled);
  const llmUrlCheck = validateLocalLlmUrl(llmEndpoint.value);

  const saveLlmConfig = async (enabled: boolean) => {
    const cfg: LocalLlmConfig = {
      enabled,
      endpoint: llmEndpoint.value.trim() || DEFAULT_LOCAL_LLM_CONFIG.endpoint,
      model: llmModel.value.trim() || DEFAULT_LOCAL_LLM_CONFIG.model,
    };
    await updateSiteSettingsFromUi(origin, { localLlm: cfg });
    await refresh();
  };

  const buildContextMd = () =>
    buildAiContextBundle({
      origin,
      generator: 'MapHound 0.9.0',
      exportedAt: new Date().toISOString(),
      findings: secretFindings,
      sinks,
      audits,
    });

  const runLocalLlm = async () => {
    llmError.value = null;
    llmOutput.value = null;
    if (!llmUrlCheck.ok) {
      llmError.value = llmUrlCheck.reason;
      return;
    }
    llmBusy.value = true;
    try {
      const res = await queryLocalLlmFromUi(
        { enabled: true, endpoint: llmUrlCheck.url, model: llmModel.value.trim() || 'llama3.2' },
        buildContextMd(),
      );
      if (res.ok && res.answer) llmOutput.value = res.answer;
      else llmError.value = res.error ?? 'Local LLM error';
    } finally {
      llmBusy.value = false;
    }
  };

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      copiedTool.value = key;
      setTimeout(() => {
        if (copiedTool.value === key) copiedTool.value = null;
      }, 1600);
    } catch {
      // Clipboard needs focus.
    }
  };

  const runChecks = async () => {
    checkingSafe.value = true;
    try {
      await runSafeChecksFromUi(origin);
      await refresh();
    } finally {
      checkingSafe.value = false;
    }
  };

  if (audits.length === 0 && stackHints.length === 0) {
    return <p class="px-1 text-[12px] text-zinc-500">{t('auditEmpty')}</p>;
  }

  const auditTriageKind = (cat: AuditCategory) =>
    cat === 'supply-chain' || cat === 'oauth' ? cat : 'audit';
  const auditTriageId = (f: AuditFinding) =>
    findingTriageId(auditTriageKind(f.category), f.ruleId, f.subject);

  const triaged = filterByTriage(findings, auditTriageId, triageById, showDismissed.value);
  const activeFindings = triaged.visible;

  const currentAudit = audits.find((a) => a.id === selectedAuditId.value) ?? audits[0];
  const filtered = activeFindings.filter(
    (f) =>
      (activeCategory.value === 'all' || f.category === activeCategory.value) &&
      (!highConfidenceOnly.value || auditConfidenceTier(f) === 'high'),
  );

  return (
    <div class="space-y-4">
      <Section title={t('aiBridgeTitle')}>
        <div
          data-testid="ai-bridge-section"
          class="space-y-2 rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5"
        >
          <div class="flex flex-wrap gap-1.5">
            <button
              type="button"
              data-testid="copy-ai-context"
              onClick={() => void copyText('ai', buildContextMd())}
              class="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-[10.5px] font-medium text-emerald-300 hover:bg-emerald-500/20"
            >
              {copiedTool.value === 'ai' ? t('copied') : t('aiCopyContextBtn')}
            </button>
            <button
              type="button"
              data-testid="copy-nuclei-yaml"
              onClick={() =>
                void copyText(
                  'nuclei',
                  buildNucleiTemplateYaml({
                    origin,
                    endpoints,
                    audits,
                    confirmedTriage: triageRecords,
                    generator: 'MapHound 0.9.0',
                  }),
                )
              }
              class="rounded border border-white/[0.08] bg-white/[0.03] px-2 py-1 text-[10.5px] text-zinc-300 hover:bg-white/[0.08]"
            >
              {copiedTool.value === 'nuclei' ? t('copied') : t('exportNucleiBtn')}
            </button>
            <button
              type="button"
              data-testid="download-session-har"
              onClick={() => {
                const har = sessionHarJson({
                  origin,
                  endpoints,
                  observedApi: runtimeApi,
                  version: '0.9.0',
                });
                saveBlob(new Blob([har], { type: 'application/json' }), 'session.har');
              }}
              class="rounded border border-white/[0.08] bg-white/[0.03] px-2 py-1 text-[10.5px] text-zinc-300 hover:bg-white/[0.08]"
            >
              {t('exportHarBtn')}
            </button>
          </div>

          <Toggle
            testId="local-llm-toggle"
            checked={llmEnabled}
            onChange={(checked) => void saveLlmConfig(checked)}
            label={t('localLlmLabel')}
            hint={t('localLlmHint')}
          />

          {llmEnabled && (
            <div class="space-y-1.5 border-t border-white/[0.05] pt-2">
              <div class="flex gap-1.5">
                <input
                  type="text"
                  data-testid="local-llm-url"
                  value={llmEndpoint.value}
                  onInput={(e) => {
                    llmEndpoint.value = e.currentTarget.value;
                  }}
                  placeholder="http://127.0.0.1:11434"
                  class="min-w-0 flex-1 rounded border border-white/[0.08] bg-black/40 px-2 py-1 font-mono text-[10.5px] text-zinc-200 outline-none focus:border-emerald-500/40"
                />
                <input
                  type="text"
                  data-testid="local-llm-model"
                  value={llmModel.value}
                  onInput={(e) => {
                    llmModel.value = e.currentTarget.value;
                  }}
                  placeholder="llama3.2"
                  class="w-24 rounded border border-white/[0.08] bg-black/40 px-2 py-1 font-mono text-[10.5px] text-zinc-200 outline-none focus:border-emerald-500/40"
                />
              </div>
              {!llmUrlCheck.ok && (
                <p data-testid="local-llm-url-error" class="text-[10px] text-red-300">
                  {llmUrlCheck.reason}
                </p>
              )}
              <button
                type="button"
                data-testid="local-llm-run"
                disabled={!llmUrlCheck.ok || llmBusy.value}
                onClick={() => void runLocalLlm()}
                class="w-full rounded border border-emerald-500/30 bg-emerald-500/15 px-2 py-1 text-[11px] font-medium text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50"
              >
                {llmBusy.value ? t('localLlmRunning') : t('localLlmRunBtn')}
              </button>
              {llmError.value && <p class="text-[10px] text-red-300">{llmError.value}</p>}
              {llmOutput.value && (
                <pre
                  data-testid="local-llm-output"
                  class="max-h-48 overflow-auto rounded bg-black/40 p-2 font-mono text-[10px] whitespace-pre-wrap text-zinc-200"
                >
                  {llmOutput.value}
                </pre>
              )}
            </div>
          )}
        </div>
      </Section>

      {currentAudit?.workerWasm && (
        <Section title={t('workerWasmTitle')}>
          <div
            data-testid="worker-wasm-section"
            class="space-y-2 rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5 text-[11px]"
          >
            {currentAudit.workerWasm.serviceWorkers.length > 0 && (
              <div class="space-y-1">
                <p class="text-[10px] font-semibold tracking-wide text-zinc-400 uppercase">
                  Service Workers ({currentAudit.workerWasm.serviceWorkers.length})
                </p>
                {currentAudit.workerWasm.serviceWorkers.map((sw) => (
                  <p key={sw.scriptUrl} class="truncate font-mono text-[10px] text-zinc-200">
                    {sw.scriptUrl} <span class="text-zinc-500">({sw.scope})</span>
                  </p>
                ))}
              </div>
            )}
            {currentAudit.workerWasm.caches.length > 0 && (
              <div class="flex flex-wrap gap-1">
                {currentAudit.workerWasm.caches.map((c) => (
                  <Badge key={c} tone="neutral">
                    Cache: {c}
                  </Badge>
                ))}
              </div>
            )}
            {currentAudit.workerWasm.wasmModules.map((w) => (
              <div
                key={w.url}
                data-testid="wasm-module-card"
                class="space-y-1 rounded border border-white/[0.05] bg-black/25 p-2"
              >
                <p class="truncate font-mono text-[10.5px] font-medium text-cyan-300">{w.url}</p>
                <p class="font-mono text-[9.5px] text-zinc-400">
                  Imports: {w.imports.length} · Exports: {w.exports.length} · URLs: {w.urls.length}
                </p>
                {w.exports.length > 0 && (
                  <p class="truncate font-mono text-[9.5px] text-zinc-300">
                    Exports: {w.exports.slice(0, 8).join(', ')}
                  </p>
                )}
                {w.urls.length > 0 && (
                  <p class="truncate font-mono text-[9.5px] text-amber-300">
                    URLs: {w.urls.slice(0, 4).join(', ')}
                  </p>
                )}
              </div>
            ))}
          </div>
        </Section>
      )}

      <Section title={t('safeChecksTitle')}>
        <div
          data-testid="safe-checks-section"
          class="space-y-2 rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5"
        >
          <p class="text-[11px] leading-relaxed text-zinc-400">{t('safeChecksHint')}</p>
          <button
            type="button"
            data-testid="run-safe-checks-btn"
            disabled={checkingSafe.value}
            onClick={() => void runChecks()}
            class="w-full rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] font-medium text-emerald-300 transition-colors hover:bg-emerald-500/20 disabled:opacity-50"
          >
            {checkingSafe.value ? t('safeChecksRunning') : t('safeChecksRunBtn')}
          </button>
          {safeChecks && safeChecks.items.length > 0 && (
            <ul
              data-testid="safe-checks-list"
              class="divide-y divide-white/[0.05] overflow-hidden rounded border border-white/[0.05] bg-black/20"
            >
              {safeChecks.items.map((item) => (
                <li key={item.id} class="space-y-0.5 px-2 py-1.5">
                  <div class="flex items-center justify-between gap-2">
                    <span class="text-[11px] font-medium text-zinc-100">{item.title}</span>
                    <Badge
                      tone={
                        item.status === 'warn'
                          ? 'warn'
                          : item.status === 'ok'
                            ? 'ok'
                            : item.status === 'error'
                              ? 'error'
                              : 'muted'
                      }
                    >
                      {item.status}
                    </Badge>
                  </div>
                  <p class="text-[10.5px] text-zinc-400">{item.detail}</p>
                  {item.evidence && (
                    <p class="truncate font-mono text-[10px] text-zinc-500">{item.evidence}</p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </Section>

      {stackHints.length > 0 && (
        <Section title={t('stackHintsTitle')} count={stackHints.length}>
          <ul
            data-testid="stack-hints-card"
            class="divide-y divide-white/[0.05] overflow-hidden rounded-lg border border-white/[0.06] bg-white/[0.02]"
          >
            {stackHints.map((hint) => (
              <li
                key={`${hint.category}:${hint.name}`}
                data-testid="stack-hint-row"
                class="flex flex-wrap items-center justify-between gap-1.5 px-2.5 py-2"
              >
                <div class="flex min-w-0 items-center gap-1.5">
                  <span
                    class={`shrink-0 rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase ${STACK_CATEGORY_TONES[hint.category]}`}
                  >
                    {t(STACK_CATEGORY_KEYS[hint.category])}
                  </span>
                  <span class="truncate text-[12px] font-medium text-zinc-100">{hint.name}</span>
                  {hint.version && (
                    <span class="rounded bg-amber-400/15 px-1 font-mono text-[10px] text-amber-200">
                      {hint.version}
                    </span>
                  )}
                </div>
                <Badge tone="neutral">{hint.evidence}</Badge>
              </li>
            ))}
          </ul>
        </Section>
      )}
      {currentAudit && (
        <Section title={t('auditHeadersTitle')} count={audits.length}>
          {audits.length > 1 && (
            <select
              value={currentAudit.id}
              onChange={(event) => {
                selectedAuditId.value = event.currentTarget.value;
              }}
              class="w-full rounded-md border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono text-[11px] text-zinc-200"
            >
              {audits.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.pageUrl}
                </option>
              ))}
            </select>
          )}

          <div
            data-testid="audit-headers"
            class="divide-y divide-white/[0.04] overflow-hidden rounded-lg border border-white/[0.06]"
          >
            {currentAudit.matrix.map((row) => (
              <div key={row.header} class="flex items-center gap-2 px-2.5 py-1.5">
                <div class="min-w-0 flex-1">
                  <p class="truncate font-mono text-[11px] text-zinc-200">{row.header}</p>
                  {row.value && (
                    <p class="truncate font-mono text-[10px] text-zinc-500" title={row.value}>
                      {row.value}
                    </p>
                  )}
                </div>
                <Badge tone={MATRIX_TONE[row.status]}>{t(MATRIX_KEY[row.status])}</Badge>
              </div>
            ))}
            <p class="bg-white/[0.01] px-2.5 py-1 text-[10px] text-zinc-500">
              {t(
                'auditStorageScanned',
                currentAudit.storageKeysChecked,
                currentAudit.cookiesChecked,
              )}
            </p>
          </div>

          {currentAudit.rawHeaders && currentAudit.rawHeaders.length > 0 && (
            <div class="rounded-lg border border-white/[0.06] bg-white/[0.02]">
              <div class="flex items-center justify-between gap-2 px-2.5 py-1.5">
                <button
                  type="button"
                  data-testid="raw-headers-toggle"
                  onClick={() => {
                    rawOpen.value = !rawOpen.value;
                  }}
                  class="flex items-center gap-1.5 text-[11px] font-medium text-zinc-300 hover:text-zinc-100"
                >
                  <span class="font-mono text-[10px] text-zinc-500">
                    {rawOpen.value ? '▾' : '▸'}
                  </span>
                  <span>{t('rawHeadersTitle')}</span>
                  <span class="font-mono text-[10px] text-zinc-500">
                    ({currentAudit.rawHeaders.length})
                  </span>
                </button>
                <button
                  type="button"
                  data-testid="raw-headers-copy"
                  onClick={() => {
                    const text = (currentAudit.rawHeaders ?? [])
                      .map((h) => `${h.name}: ${h.value}`)
                      .join('\n');
                    void navigator.clipboard
                      .writeText(text)
                      .then(() => {
                        rawCopied.value = true;
                        setTimeout(() => {
                          rawCopied.value = false;
                        }, 1500);
                      })
                      .catch(() => {});
                  }}
                  class="rounded px-1.5 py-0.5 text-[10px] text-zinc-400 hover:bg-white/[0.06] hover:text-zinc-200"
                >
                  {rawCopied.value ? t('osintCopiedValue') : t('rawHeadersCopy')}
                </button>
              </div>
              {rawOpen.value && (
                <div
                  data-testid="raw-headers-table"
                  class="max-h-56 divide-y divide-white/[0.04] overflow-auto border-t border-white/[0.06]"
                >
                  {currentAudit.rawHeaders.map((h) => (
                    <div
                      key={h.name}
                      class="flex items-start gap-2 px-2.5 py-1 font-mono text-[10px]"
                    >
                      <span class="w-36 shrink-0 truncate text-emerald-300/90" title={h.name}>
                        {h.name}
                      </span>
                      <span class="min-w-0 flex-1 break-all text-zinc-400">{h.value}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </Section>
      )}

      {currentAudit?.htmlAudit &&
        (currentAudit.htmlAudit.metas.length > 0 || currentAudit.htmlAudit.comments.length > 0) && (
          <Section
            title={t('htmlAuditTitle')}
            count={currentAudit.htmlAudit.metas.length + currentAudit.htmlAudit.comments.length}
          >
            <div
              data-testid="html-audit-card"
              class="space-y-2.5 rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5"
            >
              {currentAudit.htmlAudit.metas.length > 0 && (
                <div class="space-y-1">
                  <p class="text-[10px] font-medium tracking-wider text-zinc-500 uppercase">
                    {t('htmlMetaHeading')}
                  </p>
                  <ul class="space-y-1">
                    {currentAudit.htmlAudit.metas.map((m) => (
                      <li
                        key={`${m.name}:${m.content}`}
                        class="flex items-center gap-2 font-mono text-[11px]"
                      >
                        <Badge tone="neutral">{m.name}</Badge>
                        <span class="truncate text-zinc-200">{m.content}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {currentAudit.htmlAudit.comments.length > 0 && (
                <div class="space-y-1">
                  <p class="text-[10px] font-medium tracking-wider text-zinc-500 uppercase">
                    {t('htmlCommentsHeading')}
                  </p>
                  <ul class="divide-y divide-white/[0.05] overflow-hidden rounded border border-white/[0.05] bg-black/20">
                    {currentAudit.htmlAudit.comments.map((c) => (
                      <li key={c.text} class="space-y-1 px-2 py-1.5">
                        <div class="flex flex-wrap gap-1">
                          {c.tags.map((tag) => (
                            <span
                              key={tag}
                              class={`rounded px-1.5 py-px text-[9px] font-semibold uppercase ${
                                c.level === 'high'
                                  ? 'bg-orange-400/15 text-orange-300'
                                  : c.level === 'medium'
                                    ? 'bg-amber-300/15 text-amber-200'
                                    : 'bg-zinc-800 text-zinc-300'
                              }`}
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                        <p class="font-mono text-[10.5px] break-all text-zinc-300">{c.text}</p>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </Section>
        )}

      {csrfCandidates.length > 0 && (
        <Section title={t('csrfSectionTitle')} count={csrfCandidates.length}>
          <ul
            data-testid="csrf-candidates-list"
            class="divide-y divide-white/[0.04] overflow-hidden rounded-lg border border-orange-400/25 bg-white/[0.02]"
          >
            {csrfCandidates.map((c) => (
              <li key={c.id} class="space-y-1 px-2.5 py-2 text-[11px]">
                <div class="flex items-center gap-1.5">
                  <Badge tone="error">{c.method}</Badge>
                  <span class="min-w-0 flex-1 truncate font-mono text-zinc-100">{c.path}</span>
                  <button
                    type="button"
                    data-testid="csrf-copy-fix"
                    onClick={() => void copyText(`csrf:${c.id}`, generateCsrfRemediationSnippet(c))}
                    class="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300 hover:bg-emerald-500/20"
                  >
                    {copiedTool.value === `csrf:${c.id}` ? t('copied') : t('csrfCopyFixBtn')}
                  </button>
                </div>
                <p class="text-[10px] text-zinc-400">{c.reason}</p>
              </li>
            ))}
          </ul>
        </Section>
      )}

      <Section title={t('auditFindingsTitle')} count={filtered.length}>
        <TriageSummaryBar
          records={triageRecords}
          target={origin}
          dismissedCount={triaged.dismissedCount}
          showDismissed={showDismissed.value}
          onToggleDismissed={() => {
            showDismissed.value = !showDismissed.value;
          }}
        />
        <div class="flex flex-wrap items-center gap-1 px-0.5">
          {(['critical', 'high', 'medium', 'low', 'info'] as const)
            .filter((sev) => counts[sev] > 0)
            .map((sev) => (
              <span
                key={sev}
                class={`rounded px-1.5 py-px font-mono text-[10px] ${SEVERITY_STYLE[sev].badge}`}
              >
                {counts[sev]} {t(SEVERITY_KEYS[sev])}
              </span>
            ))}
        </div>

        <div class="flex flex-wrap gap-1 px-0.5">
          <button
            type="button"
            onClick={() => {
              activeCategory.value = 'all';
            }}
            class={`rounded px-2 py-0.5 text-[10px] font-medium ${
              activeCategory.value === 'all'
                ? 'bg-emerald-500/20 text-emerald-300'
                : 'bg-zinc-900 text-zinc-400 hover:text-zinc-200'
            }`}
          >
            {t('filterAll')} ({findings.length})
          </button>
          {CATEGORIES.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => {
                activeCategory.value = cat;
              }}
              class={`rounded px-2 py-0.5 text-[10px] font-medium ${
                activeCategory.value === cat
                  ? 'bg-emerald-500/20 text-emerald-300'
                  : 'bg-zinc-900 text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {t(AUDIT_CATEGORY_KEYS[cat])}
            </button>
          ))}
        </div>

        {filtered.length === 0 ? (
          <p class="px-1 text-[12px] text-zinc-500">{t('auditNoFindings')}</p>
        ) : (
          <div class="overflow-hidden rounded-lg border border-white/[0.06]">
            <ul class="divide-y divide-white/[0.04]" data-testid="audit-list">
              {filtered.map((finding) => (
                <li
                  key={finding.id}
                  data-testid="audit-row"
                  data-severity={finding.severity}
                  data-category={finding.category}
                  class="relative space-y-1 py-2 pr-2.5 pl-3"
                >
                  <span
                    class={`absolute inset-y-2 left-0 w-0.5 rounded-full ${SEVERITY_STYLE[finding.severity].bar}`}
                  />
                  <div class="flex items-center gap-1.5">
                    <span
                      class={`shrink-0 rounded px-1.5 py-px text-[10px] font-semibold uppercase ${SEVERITY_STYLE[finding.severity].badge}`}
                    >
                      {t(SEVERITY_KEYS[finding.severity])}
                    </span>
                    <Badge tone="neutral">{t(AUDIT_CATEGORY_KEYS[finding.category])}</Badge>
                    <Badge tone={auditConfidenceTier(finding) === 'high' ? 'ok' : 'muted'}>
                      {t('confidenceBadge', auditConfidenceTier(finding).toUpperCase())}
                    </Badge>
                    <div class="flex-1" />
                    <CopyDraftButton
                      testId="audit-draft"
                      buildDraft={() => draftAuditReport(finding, origin)}
                    />
                  </div>
                  <p class="text-[12px] font-medium text-zinc-100">{finding.title}</p>
                  <div class="flex items-center gap-1.5 font-mono text-[10px] text-zinc-400">
                    <span class="truncate">{finding.subject}</span>
                    {finding.preview && (
                      <code class="shrink-0 rounded bg-black/40 px-1 text-amber-200">
                        {finding.preview}
                      </code>
                    )}
                  </div>
                  <p class="text-[11px] leading-4 text-zinc-400">{finding.detail}</p>
                  <p class="text-[10px] leading-4 text-zinc-500">{finding.recommendation}</p>
                  <TriageBar
                    triageId={auditTriageId(finding)}
                    origin={origin}
                    kind={auditTriageKind(finding.category)}
                    title={finding.title}
                    severity={finding.severity}
                    asset={finding.subject}
                    evidence={finding.preview ?? finding.detail}
                    record={triageById.get(auditTriageId(finding))}
                  />
                </li>
              ))}
            </ul>
          </div>
        )}
      </Section>
    </div>
  );
}
