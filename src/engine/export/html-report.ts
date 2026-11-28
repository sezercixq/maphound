import type { AuditRecord, FindingRecord } from '@/core/db';
import type { AttackGraphResult, EndpointHit, SinkHit } from '@/engine/intel';
import { maskSensitiveText } from './ai-context';

function esc(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export interface HtmlReportInput {
  origin: string;
  generator: string;
  exportedAt: string;
  findings: readonly FindingRecord[];
  sinks: readonly SinkHit[];
  endpoints: readonly EndpointHit[];
  audits: readonly AuditRecord[];
  attackGraph: AttackGraphResult;
}

/**
 * Generate a zero-dependency, self-contained, searchable & filterable interactive `REPORT.html`
 * with visual Attack Graph chains. All secrets remain masked.
 */
export function buildStandaloneHtmlReport(input: HtmlReportInput): string {
  const auditFindings = input.audits.flatMap((a) => a.findings);
  const chainsHtml =
    input.attackGraph.chains.length === 0
      ? '<p class="muted">No correlated multi-step attack chains detected on this target.</p>'
      : input.attackGraph.chains
          .map(
            (c) => `
      <div class="card chain-card" data-sev="${esc(c.severity)}" data-text="${esc(`${c.title} ${c.summary}`).toLowerCase()}">
        <div class="row">
          <span class="badge sev-${esc(c.severity)}">${esc(c.severity.toUpperCase())} · ${c.score.toFixed(1)}/10</span>
          <strong>${esc(c.title)}</strong>
        </div>
        <p class="muted">${esc(c.summary)}</p>
        <div class="flow">
          ${c.nodes
            .map(
              (n, i) =>
                `${i > 0 ? '<span class="arrow">→</span>' : ''}<div class="node node-${esc(n.kind)}"><span class="node-k">${esc(n.kind)}</span><span>${esc(n.label)}</span></div>`,
            )
            .join('')}
        </div>
      </div>`,
          )
          .join('');

  const secretsHtml =
    input.findings.length === 0
      ? '<p class="muted">No exposed secrets detected.</p>'
      : input.findings
          .slice(0, 150)
          .map(
            (f) => `
      <div class="card item" data-sev="${esc(f.severity)}" data-text="${esc(`${f.ruleName} ${f.file} ${f.preview}`).toLowerCase()}">
        <div class="row">
          <span class="badge sev-${esc(f.severity)}">${esc(f.severity.toUpperCase())}</span>
          <strong>${esc(f.ruleName)}</strong>
          <code class="loc">${esc(f.file)}:${f.line}</code>
        </div>
        <pre>${esc(maskSensitiveText(f.snippet))}</pre>
      </div>`,
          )
          .join('');

  const sinksHtml =
    input.sinks.length === 0
      ? '<p class="muted">No static code hints or taint flows detected.</p>'
      : input.sinks
          .slice(0, 150)
          .map(
            (s) => `
      <div class="card item" data-sev="${esc(s.level)}" data-text="${esc(`${s.title} ${s.category} ${s.location.file} ${s.snippet}`).toLowerCase()}">
        <div class="row">
          <span class="badge sev-${esc(s.level)}">${esc(s.level.toUpperCase())}</span>
          <span class="badge cat">${esc(s.category)}</span>
          <strong>${esc(s.title)}</strong>
          <code class="loc">${esc(s.location.file)}:${s.location.line}</code>
        </div>
        <pre>${esc(maskSensitiveText(s.snippet))}</pre>
      </div>`,
          )
          .join('');

  const auditHtml =
    auditFindings.length === 0
      ? '<p class="muted">No security audit findings recorded.</p>'
      : auditFindings
          .slice(0, 150)
          .map(
            (a) => `
      <div class="card item" data-sev="${esc(a.severity)}" data-text="${esc(`${a.title} ${a.category} ${a.subject} ${a.detail}`).toLowerCase()}">
        <div class="row">
          <span class="badge sev-${esc(a.severity)}">${esc(a.severity.toUpperCase())}</span>
          <span class="badge cat">${esc(a.category)}</span>
          <strong>${esc(a.title)}</strong>
          <code class="loc">${esc(a.subject)}</code>
        </div>
        <p class="muted">${esc(a.detail)}</p>
      </div>`,
          )
          .join('');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MapHound Security Report — ${esc(input.origin)}</title>
<style>
  :root{--bg:#0b0d11;--panel:#11151d;--border:rgba(255,255,255,.08);--text:#e4e4e7;--muted:#a1a1aa;--accent:#10b981;}
  *{box-sizing:border-box} body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);line-height:1.5;padding:24px}
  .wrap{max-width:1120px;margin:0 auto} h1{margin:0 0 4px;font-size:22px} h2{margin:24px 0 10px;font-size:15px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
  .meta{color:var(--muted);font-size:12px;margin-bottom:16px}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:16px 0}
  .kpi{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px}
  .kpi strong{display:block;font-size:22px;font-family:ui-monospace,monospace} .kpi span{font-size:11px;color:var(--muted);text-transform:uppercase}
  .toolbar{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0;position:sticky;top:0;background:rgba(11,13,17,.94);padding:10px 0;border-bottom:1px solid var(--border);z-index:10}
  input,select{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:7px 10px;font-size:13px}
  input{flex:1;min-width:220px}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px;margin-bottom:10px}
  .row{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
  .loc{margin-left:auto;font-size:11px;color:var(--muted)} .muted{color:var(--muted);font-size:12.5px;margin:6px 0 0}
  pre{background:#07090d;border:1px solid var(--border);border-radius:6px;padding:8px 10px;font-size:11.5px;overflow:auto;margin:8px 0 0;color:#d4d4d8}
  .badge{font-size:10px;font-weight:700;padding:2px 6px;border-radius:5px;text-transform:uppercase}
  .sev-critical{background:rgba(239,68,68,.2);color:#fca5a5} .sev-high{background:rgba(251,146,60,.2);color:#fdba74}
  .sev-medium{background:rgba(251,191,36,.2);color:#fde68a} .sev-low{background:rgba(56,189,248,.2);color:#7dd3fc}
  .sev-info,.cat{background:rgba(255,255,255,.07);color:#d4d4d8}
  .flow{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-top:10px}
  .node{background:#090c12;border:1px solid rgba(16,185,129,.3);border-radius:8px;padding:6px 10px;font-size:12px}
  .node-impact{border-color:rgba(239,68,68,.5)} .node-k{display:block;font-size:9px;text-transform:uppercase;color:var(--accent)}
  .arrow{color:var(--muted);font-weight:700}
</style>
</head>
<body>
<div class="wrap">
  <h1>MapHound Security Report — ${esc(input.origin)}</h1>
  <div class="meta">Generated ${esc(input.exportedAt)} by ${esc(input.generator)} · 100% Local · Secrets Masked</div>
  <div class="kpis">
    <div class="kpi"><strong>${input.attackGraph.chains.length}</strong><span>Attack Chains</span></div>
    <div class="kpi"><strong>${input.findings.length}</strong><span>Secrets</span></div>
    <div class="kpi"><strong>${input.sinks.length}</strong><span>Code Hints / Taint</span></div>
    <div class="kpi"><strong>${input.endpoints.length}</strong><span>Endpoints</span></div>
    <div class="kpi"><strong>${auditFindings.length}</strong><span>Audit Findings</span></div>
  </div>
  <div class="toolbar">
    <input id="q" type="search" placeholder="Search findings, endpoints, files, CWE…">
    <select id="sev">
      <option value="all">All Severities</option>
      <option value="critical">Critical</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
      <option value="info">Info</option>
    </select>
  </div>
  <h2>Attack Graph &amp; Correlated Chains (${input.attackGraph.chains.length})</h2>
  <div id="chains">${chainsHtml}</div>
  <h2>Masked Secrets (${input.findings.length})</h2>
  <div id="secrets">${secretsHtml}</div>
  <h2>Code Hints &amp; Taint Flows (${input.sinks.length})</h2>
  <div id="sinks">${sinksHtml}</div>
  <h2>Security Audit (${auditFindings.length})</h2>
  <div id="audits">${auditHtml}</div>
</div>
<script>
(function(){
  var q=document.getElementById('q'), s=document.getElementById('sev');
  function apply(){
    var term=(q.value||'').toLowerCase(), sev=s.value;
    document.querySelectorAll('.card[data-sev]').forEach(function(el){
      var okS = sev==='all' || el.getAttribute('data-sev')===sev;
      var okQ = !term || (el.getAttribute('data-text')||'').indexOf(term)>=0;
      el.style.display = (okS && okQ) ? '' : 'none';
    });
  }
  q.addEventListener('input', apply); s.addEventListener('change', apply);
})();
</script>
</body>
</html>
`;
}
