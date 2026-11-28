import { useSignal } from '@preact/signals';
import type { Severity } from '@/core/db';
import {
  type AttackChain,
  type AttackGraphResult,
  type AttackNodeKind,
  generateChainReportMarkdown,
} from '@/engine/intel';
import { t } from '../i18n';
import { Badge, Section } from './primitives';

const SEV_STYLE: Record<Severity, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/40',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-400/20 text-amber-200 border-amber-400/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  info: 'bg-zinc-800 text-zinc-400 border-white/[0.08]',
};

const NODE_STYLE: Record<AttackNodeKind, string> = {
  secret: 'border-red-500/40 bg-red-500/10 text-red-200',
  taint: 'border-orange-400/40 bg-orange-500/10 text-orange-200',
  oauth: 'border-amber-400/40 bg-amber-400/10 text-amber-200',
  postmessage: 'border-violet-400/40 bg-violet-500/10 text-violet-200',
  storage: 'border-yellow-400/40 bg-yellow-500/10 text-yellow-200',
  cookie: 'border-sky-400/40 bg-sky-500/10 text-sky-200',
  cors: 'border-pink-400/40 bg-pink-500/10 text-pink-200',
  endpoint: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
  'supply-chain': 'border-cyan-400/40 bg-cyan-500/10 text-cyan-200',
  'worker-ws': 'border-indigo-400/40 bg-indigo-500/10 text-indigo-200',
  impact: 'border-red-500/60 bg-red-500/20 text-red-100 font-semibold',
};

function ChainCard({ chain, origin }: { chain: AttackChain; origin: string }) {
  const copied = useSignal(false);

  const copyReport = async () => {
    const md = generateChainReportMarkdown(chain, {
      target: origin,
      generator: 'MapHound 1.0.0',
      exportedAt: new Date().toISOString(),
    });
    try {
      await navigator.clipboard.writeText(md);
      copied.value = true;
      setTimeout(() => {
        copied.value = false;
      }, 1600);
    } catch {
      // Clipboard needs focus.
    }
  };

  return (
    <div
      data-testid="attack-chain-card"
      data-chain-id={chain.id}
      class="space-y-2.5 rounded-lg border border-white/[0.08] bg-white/[0.02] p-3"
    >
      <div class="flex flex-wrap items-center gap-1.5">
        <span
          class={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${SEV_STYLE[chain.severity]}`}
        >
          {chain.severity} · {chain.score.toFixed(1)}
        </span>
        <h3 class="min-w-0 flex-1 text-[12px] font-semibold text-zinc-100">{chain.title}</h3>
        <button
          type="button"
          data-testid="copy-chain-report"
          onClick={() => void copyReport()}
          class="rounded border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-medium text-emerald-300 hover:bg-emerald-500/25"
        >
          {copied.value ? t('copied') : t('attackGraphCopyReport')}
        </button>
      </div>

      <p class="text-[11px] leading-relaxed text-zinc-400">{chain.summary}</p>

      <div class="flex flex-wrap items-center gap-1.5" data-testid="attack-chain-nodes">
        {chain.nodes.map((node, i) => (
          <div key={node.id} class="flex items-center gap-1.5">
            {i > 0 && <span class="font-mono text-[11px] text-zinc-500">→</span>}
            <div
              class={`rounded-md border px-2 py-1 text-[10.5px] ${NODE_STYLE[node.kind]}`}
              title={node.detail}
            >
              <span class="block text-[8.5px] tracking-wider uppercase opacity-75">
                {node.kind}
              </span>
              <span class="block max-w-[200px] truncate">{node.label}</span>
            </div>
          </div>
        ))}
      </div>

      {chain.remediation.length > 0 && (
        <div class="border-t border-white/[0.05] pt-2">
          <p class="mb-1 text-[9.5px] font-semibold tracking-wide text-zinc-500 uppercase">
            {t('attackGraphRemediation')}
          </p>
          <ul class="space-y-0.5 text-[10.5px] text-zinc-400">
            {chain.remediation.map((rec) => (
              <li key={rec} class="flex gap-1.5">
                <span class="text-emerald-400">•</span>
                <span>{rec}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export function AttackGraphView({ graph, origin }: { graph: AttackGraphResult; origin: string }) {
  return (
    <div class="space-y-3" data-testid="attack-graph-view">
      <div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2 text-[11px]">
        <div class="flex items-center gap-2">
          <Badge tone={graph.chains.length > 0 ? 'error' : 'ok'}>
            {t('attackGraphChainsCount', graph.chains.length)}
          </Badge>
          <span class="font-mono text-[10.5px] text-zinc-400">
            {graph.totalNodes} nodes · {graph.totalEdges} edges
          </span>
        </div>
        {graph.highestScore > 0 && (
          <span class="font-mono text-[11px] font-semibold text-red-300">
            Max Risk: {graph.highestScore.toFixed(1)}/10
          </span>
        )}
      </div>

      <Section title={t('attackGraphTitle')} count={graph.chains.length}>
        {graph.chains.length === 0 ? (
          <p class="px-1 text-[12px] text-zinc-500">{t('attackGraphEmpty')}</p>
        ) : (
          <div class="space-y-2.5">
            {graph.chains.map((chain) => (
              <ChainCard key={chain.id} chain={chain} origin={origin} />
            ))}
          </div>
        )}
      </Section>
    </div>
  );
}
