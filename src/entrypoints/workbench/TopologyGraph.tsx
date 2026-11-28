import { useSignal } from '@preact/signals';
import {
  buildTopologyLayout,
  buildTopologySvg,
  type TopologyColumn,
  type TopologyInput,
  type TopologyNode,
} from '@/engine/export';
import { saveBlob } from '@/ui/export-client';
import { t } from '@/ui/i18n';
import { openCodeViewer, openInRepeater } from '@/ui/state';

const COL_COLOR: Record<TopologyColumn, string> = {
  source: '#38bdf8',
  endpoint: '#10b981',
  external: '#a78bfa',
  risk: '#f87171',
};

export function TopologyGraph({ input }: { input: TopologyInput }) {
  const zoom = useSignal(1);
  const pan = useSignal({ x: 0, y: 0 });
  const dragging = useSignal<{ x: number; y: number } | null>(null);
  const selected = useSignal<TopologyNode | null>(null);

  const layout = buildTopologyLayout(input);
  const byId = new Map(layout.nodes.map((n) => [n.id, n]));

  const downloadSvg = () => {
    const svg = buildTopologySvg(input);
    saveBlob(new Blob([svg], { type: 'image/svg+xml;charset=utf-8' }), 'TOPOLOGY.svg');
  };

  return (
    <div
      data-testid="topology-graph"
      class="space-y-3 rounded-xl border border-white/[0.08] bg-[#0e121a] p-4"
    >
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 class="text-[14px] font-semibold text-zinc-100">{t('topologyTitle')}</h2>
          <p class="text-[11px] text-zinc-400">{t('topologySubtitle')}</p>
        </div>
        <div class="flex items-center gap-1.5">
          <button
            type="button"
            data-testid="topology-zoom-out"
            onClick={() => {
              zoom.value = Math.max(0.5, Number((zoom.value - 0.15).toFixed(2)));
            }}
            class="rounded border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 font-mono text-[11px] text-zinc-300 hover:bg-white/[0.08]"
          >
            −
          </button>
          <span class="font-mono text-[10.5px] text-zinc-400">{Math.round(zoom.value * 100)}%</span>
          <button
            type="button"
            data-testid="topology-zoom-in"
            onClick={() => {
              zoom.value = Math.min(2, Number((zoom.value + 0.15).toFixed(2)));
            }}
            class="rounded border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 font-mono text-[11px] text-zinc-300 hover:bg-white/[0.08]"
          >
            +
          </button>
          <button
            type="button"
            data-testid="topology-reset"
            onClick={() => {
              zoom.value = 1;
              pan.value = { x: 0, y: 0 };
            }}
            class="rounded border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 text-[10.5px] text-zinc-400 hover:text-zinc-200"
          >
            Reset
          </button>
          <button
            type="button"
            data-testid="topology-download-svg"
            onClick={downloadSvg}
            class="rounded border border-emerald-500/30 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300 hover:bg-emerald-500/25"
          >
            {t('topologyDownloadSvg')}
          </button>
        </div>
      </div>

      <div class="grid gap-3 lg:grid-cols-[1fr_260px]">
        <div
          class="relative overflow-hidden rounded-lg border border-white/[0.06] bg-[#090b10]"
          style={{
            height: `${Math.min(440, layout.height)}px`,
            cursor: dragging.value ? 'grabbing' : 'grab',
          }}
          onMouseDown={(e) => {
            dragging.value = { x: e.clientX - pan.value.x, y: e.clientY - pan.value.y };
          }}
          onMouseMove={(e) => {
            if (!dragging.value) return;
            pan.value = { x: e.clientX - dragging.value.x, y: e.clientY - dragging.value.y };
          }}
          onMouseUp={() => {
            dragging.value = null;
          }}
          onMouseLeave={() => {
            dragging.value = null;
          }}
        >
          <svg
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            class="h-full w-full select-none"
            role="img"
            aria-label={t('topologyTitle')}
          >
            <g transform={`translate(${pan.value.x}, ${pan.value.y}) scale(${zoom.value})`}>
              <text x="24" y="34" fill="#38bdf8" font-size="10" font-weight="700">
                SOURCE FILES / CHUNKS
              </text>
              <text x="300" y="34" fill="#10b981" font-size="10" font-weight="700">
                API / GRAPHQL / WS
              </text>
              <text x="576" y="34" fill="#a78bfa" font-size="10" font-weight="700">
                EXTERNAL / CLOUD
              </text>
              <text x="852" y="34" fill="#f87171" font-size="10" font-weight="700">
                RISKS &amp; ATTACK CHAINS
              </text>

              {layout.edges.map((e, i) => {
                const a = byId.get(e.from);
                const b = byId.get(e.to);
                if (!a || !b) return null;
                const x1 = a.x + a.width;
                const y1 = a.y + a.height / 2;
                const x2 = b.x;
                const y2 = b.y + b.height / 2;
                const cx = (x1 + x2) / 2;
                return (
                  <path
                    key={`${e.from}-${e.to}-${i}`}
                    d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`}
                    fill="none"
                    stroke="rgba(148,163,184,0.3)"
                    stroke-width="1.5"
                  />
                );
              })}

              {layout.nodes.map((node) => {
                const isSel = selected.value?.id === node.id;
                const stroke = COL_COLOR[node.column];
                return (
                  <g
                    key={node.id}
                    data-testid="topology-node"
                    style={{ cursor: 'pointer' }}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      selected.value = node;
                    }}
                  >
                    <rect
                      x={node.x}
                      y={node.y}
                      width={node.width}
                      height={node.height}
                      rx="8"
                      fill={isSel ? '#192234' : '#111622'}
                      stroke={stroke}
                      stroke-opacity={isSel ? '1' : '0.55'}
                      stroke-width={isSel ? '2' : '1.2'}
                    />
                    <text
                      x={node.x + 10}
                      y={node.y + 20}
                      fill="#f4f4f5"
                      font-size="11"
                      font-weight="600"
                      font-family="ui-monospace,SFMono-Regular,monospace"
                    >
                      {node.label}
                    </text>
                    <text x={node.x + 10} y={node.y + 37} fill="#94a3b8" font-size="9.5">
                      {node.sublabel}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        </div>

        {/* Node Detail Side Drawer */}
        <div
          data-testid="topology-drawer"
          class="flex flex-col justify-between rounded-lg border border-white/[0.06] bg-black/30 p-3 text-[11px]"
        >
          {!selected.value ? (
            <p class="text-zinc-500">{t('topologySelectHint')}</p>
          ) : (
            <div class="space-y-2">
              <span
                class="inline-block rounded px-1.5 py-0.5 text-[9.5px] font-semibold uppercase"
                style={{
                  color: COL_COLOR[selected.value.column],
                  backgroundColor: 'rgba(255,255,255,0.06)',
                }}
              >
                {selected.value.column}
              </span>
              <p class="font-mono text-[12px] font-semibold break-all text-zinc-100">
                {selected.value.label}
              </p>
              <p class="text-[11px] text-zinc-400">{selected.value.sublabel}</p>

              {selected.value.action?.kind === 'info' && (
                <p class="rounded bg-white/[0.03] p-2 font-mono text-[10px] break-all text-zinc-300">
                  {selected.value.action.detail}
                </p>
              )}

              {selected.value.action?.kind === 'repeater' && (
                <button
                  type="button"
                  data-testid="topology-open-repeater"
                  onClick={() => {
                    if (selected.value?.action?.kind !== 'repeater') return;
                    openInRepeater({
                      method: selected.value.action.method,
                      path: selected.value.action.path,
                    });
                  }}
                  class="w-full rounded border border-emerald-500/30 bg-emerald-500/15 px-2.5 py-1.5 text-[11px] font-medium text-emerald-300 hover:bg-emerald-500/25"
                >
                  {t('injectionOpenRepeaterBtn')}
                </button>
              )}

              {selected.value.action?.kind === 'code' && (
                <button
                  type="button"
                  data-testid="topology-open-code"
                  onClick={() => {
                    if (selected.value?.action?.kind !== 'code') return;
                    openCodeViewer({
                      origin: input.origin,
                      file: selected.value.action.file,
                      line: selected.value.action.line,
                      scriptUrl: selected.value.action.scriptUrl,
                      kind: 'source',
                      label: selected.value.label,
                    });
                  }}
                  class="w-full rounded border border-sky-500/30 bg-sky-500/15 px-2.5 py-1.5 text-[11px] font-medium text-sky-300 hover:bg-sky-500/25"
                >
                  {t('openInViewer')}
                </button>
              )}
            </div>
          )}

          <div class="mt-3 border-t border-white/[0.06] pt-2 font-mono text-[10px] text-zinc-500">
            {layout.nodes.length} nodes · {layout.edges.length} edges
          </div>
        </div>
      </div>
    </div>
  );
}
