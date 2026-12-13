import { useSignal } from '@preact/signals';
import { useEffect, useRef } from 'preact/hooks';
import { checkProgramScope } from '@/core/program-scope';
import { sendRepeaterFromUi } from '@/core/site-client';
import type { DiscoveryFilesRecord } from '@/engine/audit';
import type { EndpointHit, InjectionParamCandidate, RouteHit } from '@/engine/intel';
import type { ObservedApiEvent } from '@/engine/runtime';
import {
  applySecondSessionToken,
  assessBolaComparison,
  type BolaAssessment,
  buildRepeaterSuggestions,
  diffRepeaterResponses,
  type RepeaterResponse,
  type RepeaterSuggestion,
  type RepeaterSuggestionCategory,
  runAuthzSweep,
  type SweepResult,
  selectSweepTargets,
  stripAuthHeaders,
  validateRepeaterUrl,
} from '@/engine/verify';
import { type MessageKey, t } from '../i18n';
import { repeaterDraft } from '../state';
import { Badge, Section } from './primitives';

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] as const;

const CATEGORY_HEADING: Record<RepeaterSuggestionCategory, MessageKey> = {
  extracted: 'repeaterCatExtracted',
  parameterized: 'repeaterCatParameterized',
  wordlist: 'repeaterCatWordlist',
  preset: 'repeaterCatPresets',
};

function parseHeaderLines(raw: string): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    if (k) headers[k] = v;
  }
  return headers;
}

function formatHeaderLines(headers: Record<string, string>): string {
  return Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
}

export function RepeaterView({
  origin,
  endpoints,
  routes = [],
  runtimeApi,
  discovery,
  injectionCandidates = [],
  wordlistPaths = [],
  programScope,
}: {
  origin: string;
  endpoints: readonly EndpointHit[];
  routes?: readonly RouteHit[];
  runtimeApi: readonly ObservedApiEvent[];
  discovery?: DiscoveryFilesRecord;
  injectionCandidates?: readonly InjectionParamCandidate[];
  wordlistPaths?: readonly string[];
  programScope?: string;
}) {
  const method = useSignal<string>('GET');
  const url = useSignal<string>(runtimeApi[0]?.path ?? endpoints[0]?.value ?? '/');
  const headersText = useSignal<string>('Accept: application/json');
  const bodyText = useSignal<string>('');
  const includeCreds = useSignal<boolean>(false);
  const secondToken = useSignal<string>('');
  const busy = useSignal<boolean>(false);
  const baseline = useSignal<RepeaterResponse | null>(null);
  const modified = useSignal<RepeaterResponse | null>(null);
  const bolaResult = useSignal<BolaAssessment | null>(null);
  const sweep = useSignal<SweepResult[] | null>(null);

  // Smart Combobox state
  const comboOpen = useSignal<boolean>(false);
  const activeIdx = useSignal<number>(0);
  const comboRef = useRef<HTMLDivElement>(null);

  // Apply external "Open in Repeater with Canary" drafts
  const draft = repeaterDraft.value;
  useEffect(() => {
    if (!draft) return;
    method.value = draft.method;
    url.value = draft.path;
    if (draft.headers !== undefined) headersText.value = draft.headers;
    if (draft.body !== undefined) bodyText.value = draft.body;
    comboOpen.value = false;
  }, [draft?.nonce]);

  // Close dropdown on outside click
  useEffect(() => {
    const onDocClick = (ev: MouseEvent) => {
      if (comboRef.current && !comboRef.current.contains(ev.target as Node)) {
        comboOpen.value = false;
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  const allSuggestions = buildRepeaterSuggestions({
    origin,
    endpoints,
    routes,
    runtimeApi,
    discovery,
    injectionCandidates,
    wordlistPaths,
  });

  const query = url.value.trim().toLowerCase();
  const filteredSuggestions =
    !query || query === '/'
      ? allSuggestions
      : allSuggestions.filter(
          (s) =>
            s.path.toLowerCase().includes(query) ||
            s.label.toLowerCase().includes(query) ||
            s.sourceBadge.toLowerCase().includes(query) ||
            s.method.toLowerCase().includes(query),
        );

  const applySuggestion = (item: RepeaterSuggestion) => {
    method.value = item.method;
    if (!item.keepCurrentPath) {
      url.value = item.path;
    }
    if (item.headers) {
      headersText.value = formatHeaderLines(item.headers);
    }
    if (item.body !== undefined) {
      bodyText.value = item.body;
    }
    comboOpen.value = false;
    activeIdx.value = 0;
  };

  // ScopeGuard: nothing is sent when the site is outside the pasted program scope.
  const outOfScope = checkProgramScope(programScope, origin) === 'out';
  const urlCheck = outOfScope
    ? ({ ok: false, reason: t('scopeGuardBlocked') } as const)
    : validateRepeaterUrl(url.value, origin);
  const sweepTargets = selectSweepTargets(allSuggestions);

  const runSweep = async () => {
    busy.value = true;
    sweep.value = [];
    try {
      await runAuthzSweep({
        origin,
        paths: sweepTargets,
        headers: parseHeaderLines(headersText.value),
        secondToken: secondToken.value,
        send: sendRepeaterFromUi,
        onResult: (result) => {
          sweep.value = [...(sweep.value ?? []), result];
        },
      });
    } finally {
      busy.value = false;
    }
  };

  const send = async (slot: 'baseline' | 'modified' | 'unauth' | 'second-session') => {
    if (!urlCheck.ok) return;
    busy.value = true;
    try {
      const parsedHeaders = parseHeaderLines(headersText.value);
      const finalHeaders =
        slot === 'unauth'
          ? stripAuthHeaders(parsedHeaders)
          : slot === 'second-session'
            ? applySecondSessionToken(parsedHeaders, secondToken.value)
            : parsedHeaders;
      const useCreds = slot === 'unauth' ? false : includeCreds.value;

      const res = await sendRepeaterFromUi({
        allowedOrigin: origin,
        url: urlCheck.url,
        method: method.value,
        headers: finalHeaders,
        ...(bodyText.value.trim() ? { body: bodyText.value } : {}),
        includeCredentials: useCreds,
      });

      if (slot === 'baseline' || !baseline.value) {
        baseline.value = res;
        bolaResult.value = null;
      } else {
        modified.value = res;
        if (slot === 'unauth' || slot === 'second-session') {
          bolaResult.value = assessBolaComparison(
            baseline.value,
            res,
            slot === 'unauth' ? 'unauthenticated' : 'second-session',
          );
        } else {
          bolaResult.value = null;
        }
      }
    } finally {
      busy.value = false;
    }
  };

  const diff =
    baseline.value && modified.value ? diffRepeaterResponses(baseline.value, modified.value) : null;

  const grouped: Array<{ cat: RepeaterSuggestionCategory; items: RepeaterSuggestion[] }> = (
    ['extracted', 'parameterized', 'wordlist', 'preset'] as const
  )
    .map((cat) => ({
      cat,
      items: filteredSuggestions.filter((s) => s.category === cat),
    }))
    .filter((g) => g.items.length > 0);

  const flatOrder = grouped.flatMap((g) => g.items);

  return (
    <Section title={t('repeaterTitle')}>
      <div
        data-testid="repeater-view"
        class="space-y-2.5 rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5 text-[11px]"
      >
        <p class="text-[10.5px] text-zinc-400">{t('repeaterHint')}</p>

        {/* Method selector + Context-Aware Path Combobox */}
        <div class="flex gap-1.5">
          <select
            data-testid="repeater-method"
            value={method.value}
            onChange={(e) => {
              method.value = e.currentTarget.value;
            }}
            class="rounded border border-white/[0.08] bg-black/40 px-2 py-1 font-mono text-[11px] font-semibold text-emerald-300 outline-none"
          >
            {METHODS.map((m) => (
              <option key={m} value={m} class="bg-zinc-950">
                {m}
              </option>
            ))}
          </select>

          <div ref={comboRef} class="relative min-w-0 flex-1">
            <div class="flex items-center rounded border border-white/[0.08] bg-black/40 focus-within:border-emerald-500/40">
              <input
                type="text"
                role="combobox"
                aria-expanded={comboOpen.value}
                data-testid="repeater-url"
                value={url.value}
                onFocus={() => {
                  comboOpen.value = true;
                  activeIdx.value = 0;
                }}
                onInput={(e) => {
                  url.value = e.currentTarget.value;
                  comboOpen.value = true;
                  activeIdx.value = 0;
                }}
                onKeyDown={(e) => {
                  if (e.key === 'ArrowDown') {
                    e.preventDefault();
                    comboOpen.value = true;
                    if (flatOrder.length > 0) {
                      activeIdx.value = (activeIdx.value + 1) % flatOrder.length;
                    }
                  } else if (e.key === 'ArrowUp') {
                    e.preventDefault();
                    if (flatOrder.length > 0) {
                      activeIdx.value = (activeIdx.value - 1 + flatOrder.length) % flatOrder.length;
                    }
                  } else if (e.key === 'Enter' && comboOpen.value && flatOrder[activeIdx.value]) {
                    e.preventDefault();
                    applySuggestion(flatOrder[activeIdx.value]!);
                  } else if (e.key === 'Escape') {
                    comboOpen.value = false;
                  }
                }}
                placeholder="/api/v1/profile?id=1"
                class="min-w-0 flex-1 bg-transparent px-2 py-1 font-mono text-[11px] text-zinc-100 outline-none"
              />
              <button
                type="button"
                aria-label={t('repeaterSelectPreset')}
                data-testid="repeater-combo-toggle"
                onClick={() => {
                  comboOpen.value = !comboOpen.value;
                }}
                class="px-2 py-1 text-[10px] text-zinc-400 hover:text-zinc-100"
              >
                ▾
              </button>
            </div>

            {comboOpen.value && flatOrder.length > 0 && (
              <div
                role="listbox"
                data-testid="repeater-combobox-list"
                class="absolute right-0 left-0 z-30 mt-1 max-h-64 overflow-y-auto rounded-lg border border-white/[0.1] bg-[#0e1117] p-1 shadow-xl"
              >
                {grouped.map((group) => (
                  <div key={group.cat} class="mb-1 last:mb-0">
                    <p class="px-2 py-1 text-[9.5px] font-semibold tracking-wider text-zinc-500 uppercase">
                      {t(CATEGORY_HEADING[group.cat])} ({group.items.length})
                    </p>
                    {group.items.map((item) => {
                      const idx = flatOrder.indexOf(item);
                      const highlighted = idx === activeIdx.value;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          role="option"
                          aria-selected={highlighted}
                          data-testid={`repeater-option-${item.id}`}
                          onMouseEnter={() => {
                            activeIdx.value = idx;
                          }}
                          onMouseDown={(e) => {
                            e.preventDefault();
                            applySuggestion(item);
                          }}
                          class={`flex w-full items-center gap-1.5 rounded px-2 py-1 text-left text-[10.5px] ${
                            highlighted
                              ? 'bg-emerald-500/15 text-emerald-200'
                              : 'text-zinc-300 hover:bg-white/[0.05]'
                          }`}
                        >
                          <span class="shrink-0 font-mono text-[9.5px] font-semibold text-emerald-400">
                            {item.method}
                          </span>
                          <span class="min-w-0 flex-1 truncate font-mono">{item.label}</span>
                          <span class="shrink-0 rounded bg-white/[0.06] px-1 py-px text-[8.5px] text-zinc-400 uppercase">
                            {item.sourceBadge}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {!urlCheck.ok && (
          <p data-testid="repeater-url-error" class="text-[10px] text-red-300">
            {urlCheck.reason}
          </p>
        )}

        <textarea
          data-testid="repeater-headers"
          rows={2}
          value={headersText.value}
          onInput={(e) => {
            headersText.value = e.currentTarget.value;
          }}
          placeholder="X-Original-URL: /admin&#10;Accept: application/json"
          class="w-full rounded border border-white/[0.08] bg-black/40 px-2 py-1 font-mono text-[10.5px] text-zinc-200 outline-none focus:border-emerald-500/40"
        />

        {method.value !== 'GET' && method.value !== 'HEAD' && (
          <textarea
            data-testid="repeater-body"
            rows={3}
            value={bodyText.value}
            onInput={(e) => {
              bodyText.value = e.currentTarget.value;
            }}
            placeholder='{"id": 2, "role": "user"}'
            class="w-full rounded border border-white/[0.08] bg-black/40 px-2 py-1 font-mono text-[10.5px] text-zinc-200 outline-none focus:border-emerald-500/40"
          />
        )}

        <div class="flex flex-wrap items-center gap-2">
          <label class="flex cursor-pointer items-center gap-1.5 text-[10.5px] text-zinc-400">
            <input
              type="checkbox"
              checked={includeCreds.value}
              onChange={(e) => {
                includeCreds.value = e.currentTarget.checked;
              }}
              class="accent-emerald-500"
            />
            {t('repeaterIncludeCookies')}
          </label>
          <div class="ml-auto flex flex-wrap gap-1.5">
            <button
              type="button"
              data-testid="repeater-send-baseline"
              disabled={!urlCheck.ok || busy.value}
              onClick={() => void send('baseline')}
              class="rounded border border-white/[0.1] bg-white/[0.04] px-2.5 py-1 text-[10.5px] font-medium text-zinc-200 hover:bg-white/[0.1] disabled:opacity-50"
            >
              {t('repeaterSendBaseline')}
            </button>
            <button
              type="button"
              data-testid="repeater-send-modified"
              disabled={!urlCheck.ok || busy.value || !baseline.value}
              onClick={() => void send('modified')}
              class="rounded border border-emerald-500/30 bg-emerald-500/15 px-2.5 py-1 text-[10.5px] font-medium text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50"
            >
              {t('repeaterSendModified')}
            </button>
          </div>
        </div>

        {/* Two-Session / Unauthenticated BOLA (IDOR) Comparison Controls */}
        <div class="space-y-1.5 rounded border border-white/[0.06] bg-black/25 p-2">
          <p class="text-[9.5px] font-semibold tracking-wide text-zinc-400 uppercase">
            {t('repeaterBolaTitle')}
          </p>
          <div class="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              data-testid="repeater-send-unauth"
              disabled={!urlCheck.ok || busy.value || !baseline.value}
              onClick={() => void send('unauth')}
              class="rounded border border-amber-400/30 bg-amber-500/10 px-2 py-1 text-[10px] font-medium text-amber-200 hover:bg-amber-500/20 disabled:opacity-40"
            >
              {t('repeaterSendUnauth')}
            </button>
            <input
              type="password"
              data-testid="repeater-second-token"
              value={secondToken.value}
              onInput={(e) => {
                secondToken.value = e.currentTarget.value;
              }}
              placeholder={t('repeaterSecondTokenPlaceholder')}
              class="min-w-0 flex-1 rounded border border-white/[0.08] bg-black/40 px-2 py-1 font-mono text-[10px] text-zinc-200 outline-none focus:border-emerald-500/40"
            />
            <button
              type="button"
              data-testid="repeater-send-second-session"
              disabled={!urlCheck.ok || busy.value || !baseline.value || !secondToken.value.trim()}
              onClick={() => void send('second-session')}
              class="rounded border border-sky-400/30 bg-sky-500/10 px-2 py-1 text-[10px] font-medium text-sky-200 hover:bg-sky-500/20 disabled:opacity-40"
            >
              {t('repeaterSendSecondSession')}
            </button>
          </div>
          <button
            type="button"
            data-testid="repeater-sweep"
            disabled={outOfScope || busy.value || sweepTargets.length === 0}
            onClick={() => void runSweep()}
            class="rounded border border-red-400/30 bg-red-500/10 px-2 py-1 text-[10px] font-medium text-red-200 hover:bg-red-500/20 disabled:opacity-40"
          >
            {t('repeaterSweep', sweepTargets.length)}
          </button>
          <p class="text-[9.5px] text-zinc-500">{t('repeaterSweepHint')}</p>
          {sweep.value && (
            <ul data-testid="repeater-sweep-results" class="space-y-0.5 font-mono text-[10px]">
              {sweep.value
                .filter((r) => r.assessment.verdict === 'potential-bola')
                .map((r) => (
                  <li key={`${r.assessment.mode}|${r.path}`} class="text-red-200">
                    {r.path} ({r.assessment.mode}, HTTP {r.assessment.probeStatus})
                  </li>
                ))}
              <li class="text-zinc-400">
                {t(
                  'repeaterSweepSummary',
                  sweep.value.length,
                  sweep.value.filter((r) => r.assessment.verdict === 'potential-bola').length,
                )}
              </li>
            </ul>
          )}
        </div>

        {bolaResult.value && (
          <div
            data-testid="repeater-bola-result"
            class={`rounded border p-2 text-[10.5px] ${
              bolaResult.value.verdict === 'potential-bola'
                ? 'border-red-500/40 bg-red-500/10 text-red-200'
                : bolaResult.value.verdict === 'protected'
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                  : 'border-white/[0.08] bg-white/[0.03] text-zinc-300'
            }`}
          >
            <strong class="uppercase">{bolaResult.value.verdict}: </strong>
            <span>{bolaResult.value.summary}</span>
          </div>
        )}

        {(baseline.value || modified.value) && (
          <div class="grid gap-2 sm:grid-cols-2" data-testid="repeater-responses">
            {baseline.value && (
              <div class="space-y-1 rounded border border-white/[0.06] bg-black/30 p-2">
                <div class="flex items-center justify-between">
                  <span class="text-[10px] font-semibold text-zinc-400 uppercase">Baseline</span>
                  <Badge tone={baseline.value.ok ? 'ok' : 'error'}>
                    {baseline.value.status} ({baseline.value.durationMs}ms)
                  </Badge>
                </div>
                <pre class="max-h-36 overflow-auto font-mono text-[10px] whitespace-pre-wrap text-zinc-300">
                  {baseline.value.error ?? (baseline.value.body.slice(0, 1500) || '(empty)')}
                </pre>
              </div>
            )}
            {modified.value && (
              <div class="space-y-1 rounded border border-emerald-500/20 bg-black/30 p-2">
                <div class="flex items-center justify-between">
                  <span class="text-[10px] font-semibold text-emerald-300 uppercase">Modified</span>
                  <Badge tone={modified.value.ok ? 'ok' : 'error'}>
                    {modified.value.status} ({modified.value.durationMs}ms)
                  </Badge>
                </div>
                <pre class="max-h-36 overflow-auto font-mono text-[10px] whitespace-pre-wrap text-zinc-300">
                  {modified.value.error ?? (modified.value.body.slice(0, 1500) || '(empty)')}
                </pre>
              </div>
            )}
          </div>
        )}

        {diff && (
          <div
            data-testid="repeater-diff"
            class="space-y-1.5 rounded border border-amber-400/25 bg-amber-500/[0.04] p-2"
          >
            <div class="flex items-center gap-2">
              <span class="text-[10px] font-semibold text-amber-200 uppercase">
                {t('repeaterDiffTitle')}
              </span>
              {diff.statusChanged ? (
                <Badge tone="warn">
                  Status: {diff.origStatus} → {diff.modStatus}
                </Badge>
              ) : (
                <Badge tone="neutral">Status: {diff.modStatus} (unchanged)</Badge>
              )}
            </div>
            {diff.jsonKeyDiffs.length > 0 && (
              <ul class="space-y-0.5 font-mono text-[10px]">
                {diff.jsonKeyDiffs.map((d) => (
                  <li key={d.key} class="text-zinc-200">
                    <span class="text-amber-300">{d.key}</span> ({d.change}):{' '}
                    {d.before ? `${d.before} → ` : ''}
                    {d.after ?? '(removed)'}
                  </li>
                ))}
              </ul>
            )}
            {diff.jsonKeyDiffs.length === 0 && diff.bodyChanged && (
              <p class="font-mono text-[10px] text-zinc-300">
                +{diff.addedLines.length} / -{diff.removedLines.length} lines changed
              </p>
            )}
            {!diff.statusChanged && !diff.bodyChanged && diff.headerDiffs.length === 0 && (
              <p class="text-[10px] text-zinc-400">{t('repeaterNoDiff')}</p>
            )}
          </div>
        )}
      </div>
    </Section>
  );
}
