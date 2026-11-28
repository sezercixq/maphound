import { useSignal } from '@preact/signals';
import type { PageIntelRecord } from '@/core/db';
import { updateSiteSettingsFromUi } from '@/core/site-client';
import { draftSinkReport } from '@/engine/export';
import type { HintLevel, SinkCategory, SinkHit } from '@/engine/intel';
import { generateCanaryToken, type ObservedWsEvent, type RuntimeDomEvent } from '@/engine/runtime';
import { generatePostMessageFixSnippet } from '@/engine/verify';
import {
  filterByTriage,
  findingTriageId,
  sinkConfidenceTier,
  type TriageRecord,
} from '@/engine/workspace';
import { formatBytes, HINT_LEVEL_KEYS, NEXT_DATA_REASON_KEYS, SINK_CATEGORY_KEYS } from '../format';
import { t } from '../i18n';
import { highConfidenceOnly, openCodeViewer, refresh } from '../state';
import { Badge, CopyDraftButton, Section, Toggle } from './primitives';
import { TriageBar, TriageSummaryBar } from './TriageControls';

const SINK_CATEGORIES: readonly SinkCategory[] = [
  'taint-flow',
  'dom-xss',
  'code-injection',
  'messaging',
  'redirect',
  'authz-idor',
  'crypto',
  'supply-chain',
  'oauth',
  'worker-wasm',
  'framework',
];

const SINK_LEVELS: readonly HintLevel[] = ['high', 'medium', 'low', 'info'];

const LEVEL_STYLE: Record<HintLevel, { bar: string; badge: string }> = {
  high: { bar: 'bg-orange-400', badge: 'bg-orange-400/15 text-orange-300' },
  medium: { bar: 'bg-amber-300', badge: 'bg-amber-300/15 text-amber-200' },
  low: { bar: 'bg-sky-400', badge: 'bg-sky-400/15 text-sky-300' },
  info: { bar: 'bg-zinc-600', badge: 'bg-zinc-800 text-zinc-400' },
};

const PAGE_LIMIT = 80;

function NextDataCard({ page }: { page: PageIntelRecord }) {
  const showOutline = useSignal(false);
  const nd = page.nextData;
  let pathLabel = page.pageUrl;
  try {
    pathLabel = new URL(page.pageUrl).pathname || '/';
  } catch {
    // keep raw
  }

  return (
    <div
      data-testid="next-data-card"
      class="space-y-2 rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5"
    >
      <div class="flex flex-wrap items-center gap-1.5">
        <p class="min-w-0 flex-1 truncate font-mono text-[12px] font-medium text-zinc-100">
          {nd.page ?? pathLabel}
        </p>
        {nd.buildId && <Badge tone="neutral">{t('nextDataBuild', nd.buildId)}</Badge>}
        <span class="font-mono text-[10px] text-zinc-500">{formatBytes(nd.bytes)}</span>
      </div>

      {nd.dataFetching.length > 0 && (
        <div class="flex flex-wrap gap-1">
          {nd.dataFetching.map((mode) => (
            <Badge key={mode} tone="warn">
              {mode}
            </Badge>
          ))}
        </div>
      )}

      {nd.pageProps.length > 0 && (
        <div class="space-y-1">
          <p class="text-[10px] tracking-wide text-zinc-500 uppercase">{t('nextDataPageProps')}</p>
          <div class="flex flex-wrap gap-1">
            {nd.pageProps.slice(0, 16).map((prop) => (
              <span
                key={prop}
                class="rounded bg-zinc-900 px-1.5 py-px font-mono text-[10px] text-zinc-300"
              >
                {prop}
              </span>
            ))}
          </div>
        </div>
      )}

      {nd.sensitive.length > 0 && (
        <div class="space-y-1">
          <p class="text-[10px] font-semibold tracking-wide text-amber-300 uppercase">
            {t('nextDataSensitive', nd.sensitive.length)}
          </p>
          <ul class="divide-y divide-white/[0.04] rounded border border-amber-500/20 bg-black/25">
            {nd.sensitive.map((item) => (
              <li
                key={item.path}
                data-testid="next-data-sensitive"
                class="flex items-center gap-1.5 px-2 py-1 text-[11px]"
              >
                <Badge tone={item.reason === 'credential' ? 'error' : 'warn'}>
                  {t(
                    NEXT_DATA_REASON_KEYS[item.reason as 'credential' | 'privilege' | 'pii'] ??
                      'nextDataReasonPrivilege',
                  )}
                </Badge>
                <span class="min-w-0 flex-1 truncate font-mono text-zinc-200" title={item.path}>
                  {item.path}
                </span>
                {item.preview && (
                  <code class="shrink-0 font-mono text-[10px] text-zinc-400">{item.preview}</code>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}

      {nd.outline.length > 0 && (
        <div>
          <button
            type="button"
            class="text-[11px] text-zinc-400 hover:text-zinc-200"
            onClick={() => {
              showOutline.value = !showOutline.value;
            }}
          >
            {showOutline.value ? t('nextDataHideOutline') : t('nextDataOutline', nd.outline.length)}
          </button>
          {showOutline.value && (
            <ul class="mt-1.5 max-h-48 space-y-0.5 overflow-auto rounded border border-white/[0.05] bg-black/30 p-2 font-mono text-[10px] text-zinc-400">
              {nd.outline.map((entry) => (
                <li key={entry.path} class="flex justify-between gap-2">
                  <span class="truncate text-zinc-300">{entry.path}</span>
                  <span class="shrink-0 text-zinc-500">{entry.type}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

export function CodeHintsView({
  sinks,
  pages,
  runtimeDom = [],
  runtimeWs = [],
  runtimeGuard = false,
  origin,
  triageRecords = [],
  triageById = new Map(),
}: {
  sinks: SinkHit[];
  pages: PageIntelRecord[];
  runtimeDom?: readonly RuntimeDomEvent[];
  runtimeWs?: readonly ObservedWsEvent[];
  runtimeGuard?: boolean;
  origin: string;
  triageRecords?: readonly TriageRecord[];
  triageById?: ReadonlyMap<string, TriageRecord>;
}) {
  const activeCategory = useSignal<SinkCategory | 'all'>('all');
  const activeLevel = useSignal<HintLevel | 'all'>('all');
  const showDismissed = useSignal(false);
  const limit = useSignal(PAGE_LIMIT);
  const togglingGuard = useSignal(false);
  const copiedFix = useSignal<string | null>(null);
  const canaryToken = useSignal<string>(generateCanaryToken());
  const copiedCanary = useSignal(false);

  const toggleRuntimeGuard = async (checked: boolean) => {
    togglingGuard.value = true;
    try {
      await updateSiteSettingsFromUi(origin, { runtimeGuard: checked });
      await refresh();
    } finally {
      togglingGuard.value = false;
    }
  };

  const sinkTriageKind = (cat: SinkCategory) =>
    cat === 'supply-chain' || cat === 'oauth' ? cat : 'sink';
  const sinkId = (s: SinkHit) =>
    findingTriageId(sinkTriageKind(s.category), s.ruleId, s.location.file, String(s.location.line));

  const triaged = filterByTriage(sinks, sinkId, triageById, showDismissed.value);
  const activeSinks = triaged.visible;

  const presentCategories = SINK_CATEGORIES.filter((cat) =>
    activeSinks.some((sink) => sink.category === cat),
  );
  const presentLevels = SINK_LEVELS.filter((lvl) => activeSinks.some((sink) => sink.level === lvl));
  const filtered = activeSinks.filter(
    (sink) =>
      (activeCategory.value === 'all' || sink.category === activeCategory.value) &&
      (activeLevel.value === 'all' || sink.level === activeLevel.value) &&
      (!highConfidenceOnly.value || sinkConfidenceTier(sink) === 'high'),
  );
  const visible = filtered.slice(0, limit.value);

  return (
    <div class="space-y-4">
      <p class="rounded-md border border-white/[0.06] bg-white/[0.02] px-2.5 py-2 text-[11px] leading-4 text-zinc-400">
        {t('hintsNotice')}
      </p>

      <Section title={t('runtimeGuardTitle')} count={runtimeDom.length + runtimeWs.length}>
        <div class="space-y-2 rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5">
          <Toggle
            testId="runtime-guard-toggle"
            checked={runtimeGuard}
            disabled={togglingGuard.value}
            onChange={(checked) => void toggleRuntimeGuard(checked)}
            label={t('runtimeGuardLabel')}
            hint={t('runtimeGuardHint')}
          />
          <div
            data-testid="canary-tracker-card"
            class="space-y-1.5 rounded border border-white/[0.06] bg-black/25 p-2 text-[10.5px]"
          >
            <div class="flex items-center justify-between gap-1.5">
              <span class="font-semibold text-zinc-200">{t('canaryTitle')}</span>
              <Badge tone="ok">{t('canaryBenignBadge')}</Badge>
            </div>
            <p class="text-[10px] leading-relaxed text-zinc-400">{t('canaryHint')}</p>
            <div class="flex items-center gap-1.5">
              <code
                data-testid="canary-token-value"
                class="flex-1 rounded border border-emerald-500/25 bg-black/40 px-2 py-0.5 font-mono text-[11px] text-emerald-300"
              >
                {canaryToken.value}
              </code>
              <button
                type="button"
                data-testid="canary-copy-btn"
                onClick={() => {
                  void navigator.clipboard
                    .writeText(canaryToken.value)
                    .then(() => {
                      copiedCanary.value = true;
                      setTimeout(() => {
                        copiedCanary.value = false;
                      }, 1500);
                    })
                    .catch(() => {});
                }}
                class="rounded border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-medium text-emerald-300 hover:bg-emerald-500/25"
              >
                {copiedCanary.value ? t('copied') : t('copy')}
              </button>
              <button
                type="button"
                data-testid="canary-regen-btn"
                onClick={() => {
                  canaryToken.value = generateCanaryToken();
                }}
                class="rounded border border-white/[0.08] bg-white/[0.03] px-1.5 py-0.5 text-[10px] text-zinc-400 hover:text-zinc-200"
              >
                ↻
              </button>
            </div>
          </div>
          {runtimeWs.length > 0 && (
            <div class="space-y-1">
              <p class="text-[10px] font-semibold tracking-wide text-cyan-300 uppercase">
                {t('wsFramesTitle', runtimeWs.length)}
              </p>
              <ul
                data-testid="runtime-ws-list"
                class="divide-y divide-white/[0.05] overflow-hidden rounded border border-cyan-500/20 bg-black/25"
              >
                {runtimeWs.slice(0, 30).map((ws) => (
                  <li key={ws.id} data-testid="runtime-ws-row" class="space-y-1 px-2 py-1.5">
                    <div class="flex flex-wrap items-center gap-1.5">
                      <Badge tone="neutral">{ws.protocol}</Badge>
                      <span class="font-mono text-[10.5px] font-medium text-zinc-100">
                        {ws.action}
                      </span>
                      {ws.unauthenticatedRisk && <Badge tone="error">{t('wsUnauthRisk')}</Badge>}
                      <span class="ml-auto font-mono text-[10px] text-zinc-500">{ws.count}×</span>
                    </div>
                    <p class="truncate font-mono text-[10px] text-zinc-400">{ws.url}</p>
                    {ws.channels.length > 0 && (
                      <p class="truncate font-mono text-[9.5px] text-cyan-300/80">
                        {ws.channels.join(', ')}
                      </p>
                    )}
                    {ws.tokenPreview && (
                      <p class="truncate font-mono text-[9.5px] text-amber-300">
                        {ws.tokenPreview}
                      </p>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {runtimeDom.length > 0 && (
            <ul
              data-testid="runtime-dom-list"
              class="divide-y divide-white/[0.05] overflow-hidden rounded border border-white/[0.05] bg-black/25"
            >
              {runtimeDom.slice(0, 30).map((ev) => (
                <li key={ev.id} data-testid="runtime-dom-row" class="space-y-1 px-2 py-1.5">
                  <div class="flex items-center justify-between gap-1.5">
                    <div class="flex items-center gap-1.5">
                      <Badge tone={ev.canaryDangerous ? 'error' : 'warn'}>{ev.kind}</Badge>
                      {ev.canaryContext && (
                        <Badge tone={ev.canaryDangerous ? 'error' : 'ok'}>{ev.canaryContext}</Badge>
                      )}
                    </div>
                    <span class="font-mono text-[10px] text-zinc-500">{ev.count}×</span>
                  </div>
                  <p class="font-mono text-[10.5px] break-all text-zinc-200">{ev.detail}</p>
                  {ev.stack.length > 0 && (
                    <p class="truncate font-mono text-[9.5px] text-zinc-500">{ev.stack[0]}</p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </Section>

      {pages.length > 0 && (
        <Section title={t('nextDataSection')} count={pages.length}>
          <div class="space-y-2">
            {pages.map((page) => (
              <NextDataCard key={page.id} page={page} />
            ))}
          </div>
        </Section>
      )}

      <Section title={t('hintsSectionSinks')} count={filtered.length}>
        <TriageSummaryBar
          records={triageRecords}
          target={origin}
          dismissedCount={triaged.dismissedCount}
          showDismissed={showDismissed.value}
          onToggleDismissed={() => {
            showDismissed.value = !showDismissed.value;
          }}
        />
        {presentCategories.length > 1 && (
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
              {t('filterAll')} ({sinks.length})
            </button>
            {presentCategories.map((cat) => (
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
                {t(SINK_CATEGORY_KEYS[cat])}
              </button>
            ))}
          </div>
        )}
        {presentLevels.length > 1 && (
          <div class="flex flex-wrap gap-1 px-0.5">
            <button
              type="button"
              onClick={() => {
                activeLevel.value = 'all';
              }}
              class={`rounded px-2 py-0.5 text-[10px] font-medium ${
                activeLevel.value === 'all'
                  ? 'bg-emerald-500/20 text-emerald-300'
                  : 'bg-zinc-900 text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {t('filterAll')}
            </button>
            {presentLevels.map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => {
                  activeLevel.value = lvl;
                }}
                class={`rounded px-2 py-0.5 text-[10px] font-medium uppercase ${
                  activeLevel.value === lvl
                    ? 'bg-emerald-500/20 text-emerald-300'
                    : 'bg-zinc-900 text-zinc-400 hover:text-zinc-200'
                }`}
              >
                {t(HINT_LEVEL_KEYS[lvl])}
              </button>
            ))}
          </div>
        )}

        {filtered.length === 0 ? (
          <p class="px-1 text-[12px] text-zinc-500">{t('hintsEmpty')}</p>
        ) : (
          <div class="overflow-hidden rounded-lg border border-white/[0.06]">
            <ul class="divide-y divide-white/[0.04]" data-testid="sink-list">
              {visible.map((sink) => {
                const fileName = sink.location.file.split('/').pop() ?? sink.location.file;
                return (
                  <li
                    key={`${sink.ruleId}:${sink.location.file}:${sink.location.line}`}
                    data-testid="sink-row"
                    data-level={sink.level}
                    data-category={sink.category}
                    class="relative space-y-1 py-2 pr-2.5 pl-3"
                  >
                    <span
                      class={`absolute inset-y-2 left-0 w-0.5 rounded-full ${LEVEL_STYLE[sink.level].bar}`}
                    />
                    <div class="flex items-center gap-1.5">
                      <span
                        class={`shrink-0 rounded px-1.5 py-px text-[10px] font-semibold uppercase ${LEVEL_STYLE[sink.level].badge}`}
                      >
                        {t(HINT_LEVEL_KEYS[sink.level])}
                      </span>
                      <Badge tone="neutral">{t(SINK_CATEGORY_KEYS[sink.category])}</Badge>
                      <p class="min-w-0 flex-1 truncate text-[12px] font-medium text-zinc-100">
                        {sink.title}
                      </p>
                      <CopyDraftButton
                        testId="sink-draft"
                        buildDraft={() => draftSinkReport(sink, origin)}
                      />
                      {(sink.ruleId === 'authz-unvalidated-postmessage' ||
                        sink.category === 'messaging') && (
                        <button
                          type="button"
                          data-testid="sink-copy-fix"
                          onClick={() => {
                            const key = `${sink.ruleId}:${sink.location.line}`;
                            void navigator.clipboard
                              .writeText(generatePostMessageFixSnippet(sink, origin))
                              .then(() => {
                                copiedFix.value = key;
                                setTimeout(() => {
                                  if (copiedFix.value === key) copiedFix.value = null;
                                }, 1500);
                              })
                              .catch(() => {});
                          }}
                          class="shrink-0 rounded px-1.5 py-0.5 text-[10px] text-emerald-300 hover:bg-emerald-500/15"
                        >
                          {copiedFix.value === `${sink.ruleId}:${sink.location.line}`
                            ? t('copied')
                            : t('sinkCopyFix')}
                        </button>
                      )}
                    </div>
                    {sink.trace && (
                      <p
                        data-testid="sink-trace"
                        class="flex flex-wrap items-center gap-1 font-mono text-[10px] text-amber-200"
                      >
                        <span class="rounded bg-amber-400/15 px-1.5 py-px">
                          L{sink.trace.sourceLine} → L{sink.trace.sinkLine}
                        </span>
                        <span class="text-zinc-400">
                          {sink.trace.sourceExpr}
                          {sink.trace.variable ? ` (${sink.trace.variable})` : ''}
                        </span>
                      </p>
                    )}
                    <button
                      type="button"
                      data-testid="sink-location"
                      title={`${t('openInViewer')}: ${sink.location.file}:${sink.location.line}`}
                      onClick={() =>
                        openCodeViewer({
                          origin,
                          file: sink.location.file,
                          line: sink.location.line,
                          column: sink.location.column,
                          kind: sink.location.kind,
                          scriptUrl: sink.location.scriptUrl,
                          mapUrl: sink.location.mapUrl,
                          label: sink.title,
                        })
                      }
                      class="block w-full truncate text-left font-mono text-[11px] text-zinc-400 hover:text-emerald-300"
                    >
                      <span class="text-zinc-200">{fileName}</span>:{sink.location.line}
                      <span class="text-zinc-600"> · {sink.location.file}</span>
                    </button>
                    <pre class="overflow-hidden truncate rounded bg-black/30 px-2 py-1 font-mono text-[10px] text-zinc-300">
                      {sink.snippet}
                    </pre>
                    <TriageBar
                      triageId={sinkId(sink)}
                      origin={origin}
                      kind={sinkTriageKind(sink.category)}
                      title={sink.title}
                      severity={sink.level}
                      asset={`${sink.location.file}:${sink.location.line}`}
                      evidence={sink.snippet}
                      record={triageById.get(sinkId(sink))}
                    />
                  </li>
                );
              })}
            </ul>
            {filtered.length > visible.length && (
              <button
                type="button"
                class="w-full border-t border-white/[0.04] py-1.5 text-[12px] text-zinc-500 hover:text-zinc-300"
                onClick={() => {
                  limit.value += PAGE_LIMIT * 2;
                }}
              >
                {t('showMore', filtered.length - visible.length)}
              </button>
            )}
          </div>
        )}
      </Section>
    </div>
  );
}
