import { useSignal } from '@preact/signals';
import { sendRepeaterFromUi } from '@/core/site-client';
import type { EndpointHit } from '@/engine/intel';
import type { ObservedApiEvent } from '@/engine/runtime';
import { diffRepeaterResponses, type RepeaterResponse, validateRepeaterUrl } from '@/engine/verify';
import { t } from '../i18n';
import { Badge, Section } from './primitives';

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] as const;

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

export function RepeaterView({
  origin,
  endpoints,
  runtimeApi,
}: {
  origin: string;
  endpoints: readonly EndpointHit[];
  runtimeApi: readonly ObservedApiEvent[];
}) {
  const method = useSignal<string>('GET');
  const url = useSignal<string>(runtimeApi[0]?.path ?? endpoints[0]?.value ?? '/');
  const headersText = useSignal<string>('Accept: application/json');
  const bodyText = useSignal<string>('');
  const includeCreds = useSignal<boolean>(false);
  const busy = useSignal<boolean>(false);
  const baseline = useSignal<RepeaterResponse | null>(null);
  const modified = useSignal<RepeaterResponse | null>(null);

  const urlCheck = validateRepeaterUrl(url.value, origin);

  const send = async (slot: 'baseline' | 'modified') => {
    if (!urlCheck.ok) return;
    busy.value = true;
    try {
      const res = await sendRepeaterFromUi({
        allowedOrigin: origin,
        url: urlCheck.url,
        method: method.value,
        headers: parseHeaderLines(headersText.value),
        ...(bodyText.value.trim() ? { body: bodyText.value } : {}),
        includeCredentials: includeCreds.value,
      });
      if (slot === 'baseline' || !baseline.value) {
        baseline.value = res;
      } else {
        modified.value = res;
      }
    } finally {
      busy.value = false;
    }
  };

  const diff =
    baseline.value && modified.value ? diffRepeaterResponses(baseline.value, modified.value) : null;

  const presets = [
    ...runtimeApi
      .slice(0, 10)
      .map((r) => ({ label: `[LIVE] ${r.method} ${r.path}`, method: r.method, path: r.path })),
    ...endpoints.slice(0, 15).map((e) => ({
      label: `${e.methods[0] ?? 'GET'} ${e.value}`,
      method: e.methods[0] ?? 'GET',
      path: e.value,
    })),
  ];

  return (
    <Section title={t('repeaterTitle')}>
      <div
        data-testid="repeater-view"
        class="space-y-2.5 rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5 text-[11px]"
      >
        <p class="text-[10.5px] text-zinc-400">{t('repeaterHint')}</p>

        {presets.length > 0 && (
          <select
            data-testid="repeater-preset"
            onChange={(e) => {
              const idx = Number(e.currentTarget.value);
              const pick = presets[idx];
              if (pick) {
                method.value = pick.method;
                url.value = pick.path;
              }
            }}
            class="w-full rounded border border-white/[0.08] bg-black/40 px-2 py-1 font-mono text-[10.5px] text-zinc-300 outline-none"
          >
            <option value="">{t('repeaterSelectPreset')}</option>
            {presets.map((p, i) => (
              <option key={`${p.method}:${p.path}:${i}`} value={i} class="bg-zinc-950">
                {p.label}
              </option>
            ))}
          </select>
        )}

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
          <input
            type="text"
            data-testid="repeater-url"
            value={url.value}
            onInput={(e) => {
              url.value = e.currentTarget.value;
            }}
            placeholder="/api/v1/profile?id=1"
            class="min-w-0 flex-1 rounded border border-white/[0.08] bg-black/40 px-2 py-1 font-mono text-[11px] text-zinc-100 outline-none focus:border-emerald-500/40"
          />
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
          <div class="ml-auto flex gap-1.5">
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
