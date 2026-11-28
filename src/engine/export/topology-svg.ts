import type { FindingRecord, ScriptRecord } from '@/core/db';
import type { AttackGraphResult, EndpointHit, OsintHit, SinkHit } from '@/engine/intel';
import type { ObservedApiEvent, ObservedWsEvent } from '@/engine/runtime';

export type TopologyColumn = 'source' | 'endpoint' | 'external' | 'risk';

export interface TopologyNode {
  id: string;
  column: TopologyColumn;
  label: string;
  sublabel: string;
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info';
  x: number;
  y: number;
  width: number;
  height: number;
  /** Optional action metadata for Workbench drawer. */
  action?:
    | { kind: 'repeater'; method: string; path: string }
    | { kind: 'code'; file: string; line: number; scriptUrl: string }
    | { kind: 'info'; detail: string };
}

export interface TopologyEdge {
  from: string;
  to: string;
}

export interface TopologyLayout {
  width: number;
  height: number;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}

const COL_X: Record<TopologyColumn, number> = {
  source: 24,
  endpoint: 300,
  external: 576,
  risk: 852,
};

const NODE_W = 228;
const NODE_H = 50;
const ROW_GAP = 14;
const HEADER_H = 54;

function truncate(s: string, max: number): string {
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function escXml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export interface TopologyInput {
  origin: string;
  scripts: readonly ScriptRecord[];
  endpoints: readonly EndpointHit[];
  osint: readonly OsintHit[];
  findings: readonly FindingRecord[];
  sinks: readonly SinkHit[];
  attackGraph: AttackGraphResult;
  runtimeApi?: readonly ObservedApiEvent[];
  runtimeWs?: readonly ObservedWsEvent[];
}

/**
 * Compute deterministic 4-layer attack-surface topology layout:
 * [Source Files / Chunks] -> [API / GraphQL / WS Endpoints] -> [External / Cloud] -> [Risks / Attack Chains]
 */
export function buildTopologyLayout(input: TopologyInput): TopologyLayout {
  const nodes: TopologyNode[] = [];
  const edges: TopologyEdge[] = [];

  const placeColumn = (
    column: TopologyColumn,
    items: Array<Omit<TopologyNode, 'column' | 'x' | 'y' | 'width' | 'height'>>,
  ): TopologyNode[] => {
    const placed: TopologyNode[] = [];
    items.slice(0, 8).forEach((item, idx) => {
      const node: TopologyNode = {
        ...item,
        column,
        x: COL_X[column],
        y: HEADER_H + idx * (NODE_H + ROW_GAP),
        width: NODE_W,
        height: NODE_H,
      };
      nodes.push(node);
      placed.push(node);
    });
    return placed;
  };

  // Column 1: Source Files / Chunks
  const sourceItems = input.scripts.slice(0, 8).map((s, i) => {
    const rawUrl = s.urls[0] ?? s.hash.slice(0, 12);
    const name = rawUrl.split('/').pop() || rawUrl;
    return {
      id: `src-${i}`,
      label: truncate(name, 26),
      sublabel: `${Math.round(s.size / 1024)} KB · ${s.status}`,
      action: { kind: 'info' as const, detail: rawUrl },
    };
  });
  const srcNodes = placeColumn('source', sourceItems);

  // Column 2: API / GraphQL / WebSocket Endpoints
  const epItems: Array<Omit<TopologyNode, 'column' | 'x' | 'y' | 'width' | 'height'>> = [];
  for (const ev of (input.runtimeApi ?? []).slice(0, 4)) {
    epItems.push({
      id: `api-live-${epItems.length}`,
      label: truncate(`${ev.method} ${ev.path}`, 28),
      sublabel: `LIVE · HTTP ${ev.status} (${ev.count}×)`,
      action: { kind: 'repeater', method: ev.method, path: ev.path },
    });
  }
  for (const ws of (input.runtimeWs ?? []).slice(0, 2)) {
    epItems.push({
      id: `ws-${epItems.length}`,
      label: truncate(`WS ${ws.action}`, 28),
      sublabel: `${ws.protocol} · ${truncate(ws.url, 22)}`,
      action: { kind: 'info', detail: `${ws.url} (${ws.protocol})` },
    });
  }
  for (const ep of input.endpoints) {
    if (epItems.length >= 8) break;
    if (epItems.some((x) => x.label.includes(ep.value))) continue;
    const method = ep.methods[0] ?? 'GET';
    epItems.push({
      id: `ep-${epItems.length}`,
      label: truncate(`${method} ${ep.value}`, 28),
      sublabel: `${ep.category.toUpperCase()} endpoint`,
      action: { kind: 'repeater', method, path: ep.value },
    });
  }
  const epNodes = placeColumn('endpoint', epItems);

  // Column 3: External Services / Cloud Storage
  const extItems = input.osint.slice(0, 8).map((o, i) => ({
    id: `ext-${i}`,
    label: truncate(o.value, 28),
    sublabel: `${o.category.toUpperCase()}${o.kind ? ` · ${o.kind}` : ''}`,
    action: { kind: 'info' as const, detail: `${o.category}: ${o.value}` },
  }));
  const extNodes = placeColumn('external', extItems);

  // Column 4: Vulnerabilities & Attack Graph Chains
  const riskItems: Array<Omit<TopologyNode, 'column' | 'x' | 'y' | 'width' | 'height'>> = [];
  for (const c of input.attackGraph.chains.slice(0, 4)) {
    riskItems.push({
      id: `chain-${riskItems.length}`,
      label: truncate(c.title, 28),
      sublabel: `CHAIN · ${c.score.toFixed(1)}/10 (${c.nodes.length} nodes)`,
      severity: c.severity,
      action: { kind: 'info', detail: c.summary },
    });
  }
  for (const f of input.findings.slice(0, 4)) {
    if (riskItems.length >= 8) break;
    riskItems.push({
      id: `sec-${riskItems.length}`,
      label: truncate(f.ruleName, 28),
      sublabel: `${f.severity.toUpperCase()} · ${truncate(f.file, 20)}:${f.line}`,
      severity: f.severity,
      action: {
        kind: 'code',
        file: f.file,
        line: f.line,
        scriptUrl: f.locations[0]?.scriptUrl ?? '',
      },
    });
  }
  for (const s of input.sinks.filter((x) => x.level === 'high' && !x.vendorInternal)) {
    if (riskItems.length >= 8) break;
    riskItems.push({
      id: `sink-${riskItems.length}`,
      label: truncate(s.title, 28),
      sublabel: `${s.category} · ${truncate(s.location.file, 18)}:${s.location.line}`,
      severity: 'high',
      action: {
        kind: 'code',
        file: s.location.file,
        line: s.location.line,
        scriptUrl: s.location.scriptUrl,
      },
    });
  }
  const riskNodes = placeColumn('risk', riskItems);

  // Connect adjacent populated layers cleanly
  const connectLayers = (left: TopologyNode[], right: TopologyNode[]) => {
    if (left.length === 0 || right.length === 0) return;
    left.forEach((l, i) => {
      const target = right[i % right.length]!;
      edges.push({ from: l.id, to: target.id });
    });
    if (right.length > left.length) {
      right.slice(left.length).forEach((r, i) => {
        edges.push({ from: left[i % left.length]!.id, to: r.id });
      });
    }
  };

  connectLayers(srcNodes, epNodes);
  connectLayers(epNodes, extNodes.length > 0 ? extNodes : riskNodes);
  if (extNodes.length > 0) connectLayers(extNodes, riskNodes);

  const maxRows = Math.max(srcNodes.length, epNodes.length, extNodes.length, riskNodes.length, 1);
  const height = Math.max(260, HEADER_H + maxRows * (NODE_H + ROW_GAP) + 24);
  return { width: 1104, height, nodes, edges };
}

const COL_STROKE: Record<TopologyColumn, string> = {
  source: '#38bdf8',
  endpoint: '#10b981',
  external: '#a78bfa',
  risk: '#f87171',
};

/** Render a standalone, high-resolution dark-theme `TOPOLOGY.svg` document. */
export function buildTopologySvg(input: TopologyInput): string {
  const layout = buildTopologyLayout(input);
  const byId = new Map(layout.nodes.map((n) => [n.id, n]));

  const headers = [
    { x: COL_X.source, text: 'SOURCE FILES / CHUNKS', color: '#38bdf8' },
    { x: COL_X.endpoint, text: 'API / GRAPHQL / WS', color: '#10b981' },
    { x: COL_X.external, text: 'EXTERNAL / CLOUD', color: '#a78bfa' },
    { x: COL_X.risk, text: 'RISKS & ATTACK CHAINS', color: '#f87171' },
  ];

  const edgeSvg = layout.edges
    .map((e) => {
      const a = byId.get(e.from);
      const b = byId.get(e.to);
      if (!a || !b) return '';
      const x1 = a.x + a.width;
      const y1 = a.y + a.height / 2;
      const x2 = b.x;
      const y2 = b.y + b.height / 2;
      const cx = (x1 + x2) / 2;
      return `<path d="M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}" fill="none" stroke="rgba(148,163,184,0.35)" stroke-width="1.5"/>`;
    })
    .join('\n  ');

  const nodeSvg = layout.nodes
    .map((n) => {
      const stroke = COL_STROKE[n.column];
      return `<g>
    <rect x="${n.x}" y="${n.y}" width="${n.width}" height="${n.height}" rx="8" fill="#111622" stroke="${stroke}" stroke-opacity="0.55" stroke-width="1.2"/>
    <text x="${n.x + 10}" y="${n.y + 20}" fill="#f4f4f5" font-size="11.5" font-weight="600" font-family="ui-monospace,SFMono-Regular,monospace">${escXml(n.label)}</text>
    <text x="${n.x + 10}" y="${n.y + 37}" fill="#94a3b8" font-size="9.5" font-family="system-ui,sans-serif">${escXml(n.sublabel)}</text>
  </g>`;
    })
    .join('\n  ');

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${layout.width} ${layout.height}" width="${layout.width}" height="${layout.height}">
  <rect width="100%" height="100%" fill="#0b0d11"/>
  <text x="24" y="22" fill="#e4e4e7" font-size="13" font-weight="700" font-family="system-ui,sans-serif">MapHound Attack Surface Topology — ${escXml(input.origin)}</text>
  ${headers.map((h) => `<text x="${h.x}" y="42" fill="${h.color}" font-size="10" font-weight="700" letter-spacing="0.8" font-family="system-ui,sans-serif">${h.text}</text>`).join('\n  ')}
  ${edgeSvg}
  ${nodeSvg}
</svg>
`;
}
