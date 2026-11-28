import type { AuditRecord, FindingRecord, Severity } from '@/core/db';
import { type AuditFinding, isWafOrAnalyticsCookie } from '@/engine/audit';
import type { EndpointHit, SinkHit } from '@/engine/intel';
import type { ObservedApiEvent, ObservedWsEvent } from '@/engine/runtime';
import type { SafeCheckReport } from '@/engine/verify';
import { isThirdPartyTrackingPath } from './endpoints';
import { isVendorCodePath } from './sinks';

export type AttackNodeKind =
  | 'secret'
  | 'taint'
  | 'oauth'
  | 'postmessage'
  | 'storage'
  | 'cookie'
  | 'cors'
  | 'endpoint'
  | 'supply-chain'
  | 'worker-ws'
  | 'impact';

export interface AttackNode {
  id: string;
  kind: AttackNodeKind;
  label: string;
  detail: string;
  severity: Severity;
}

export interface AttackEdge {
  from: string;
  to: string;
  relation: string;
}

export interface AttackChain {
  id: string;
  title: string;
  category:
    | 'account-takeover'
    | 'data-exfiltration'
    | 'privilege-escalation'
    | 'supply-chain'
    | 'realtime-worker'
    | 'credential-abuse';
  severity: Severity;
  /** Composite risk score 0.0 - 10.0. */
  score: number;
  summary: string;
  nodes: AttackNode[];
  edges: AttackEdge[];
  remediation: string[];
}

export interface AttackGraphInput {
  origin: string;
  findings: readonly FindingRecord[];
  sinks: readonly SinkHit[];
  endpoints: readonly EndpointHit[];
  audits: readonly AuditRecord[];
  safeChecks?: SafeCheckReport;
  runtimeApi?: readonly ObservedApiEvent[];
  runtimeWs?: readonly ObservedWsEvent[];
}

export interface AttackGraphResult {
  chains: AttackChain[];
  totalNodes: number;
  totalEdges: number;
  highestScore: number;
}

/**
 * Correlate findings across MapHound's static, audit, and runtime layers into composite
 * Attack Chains with visual node/edge graphs and prioritized remediation paths.
 */
export function buildAttackGraph(input: AttackGraphInput): AttackGraphResult {
  const chains: AttackChain[] = [];
  const auditFindings: AuditFinding[] = input.audits.flatMap((a) => a.findings);

  const isFirstPartySink = (s: SinkHit): boolean => {
    if (s.vendorInternal) return false;
    if (s.level === 'info') return false;
    return !isVendorCodePath(s.location.file, s.snippet);
  };

  const isFirstPartyPrivilegedEndpoint = (e: EndpointHit): boolean => {
    if (e.category !== 'admin' && e.category !== 'auth') return false;
    if (isThirdPartyTrackingPath(e.value, input.origin)) return false;
    if (/^https?:\/\//i.test(e.value) && input.origin) {
      try {
        return new URL(e.value).origin === new URL(input.origin).origin;
      } catch {
        return false;
      }
    }
    return true;
  };

  const oauthHits = [
    ...auditFindings.filter((f) => f.category === 'oauth'),
    ...input.sinks.filter((s) => s.category === 'oauth' && isFirstPartySink(s)),
  ];
  const postMsgSinks = input.sinks.filter(
    (s) =>
      isFirstPartySink(s) &&
      (s.category === 'messaging' || s.ruleId === 'authz-unvalidated-postmessage'),
  );
  const storageTokenAudits = auditFindings.filter((f) => f.category === 'storage');
  const cookieAudits = auditFindings.filter(
    (f) =>
      f.category === 'cookie' &&
      f.ruleId !== 'cookie-waf-analytics' &&
      f.severity !== 'info' &&
      !isWafOrAnalyticsCookie(f.subject) &&
      /httponly/i.test(`${f.ruleId} ${f.title}`),
  );
  const corsFindings = [
    ...auditFindings.filter((f) => /cors/i.test(`${f.ruleId} ${f.title}`)),
    ...(input.safeChecks?.items.filter((r) => r.id === 'cors-reflection' && r.status === 'warn') ??
      []),
  ];
  const taintOrXssSinks = input.sinks.filter(
    (s) =>
      isFirstPartySink(s) &&
      (s.category === 'taint-flow' || s.category === 'dom-xss' || s.category === 'code-injection'),
  );
  const adminOrAuthz = [
    ...input.endpoints.filter(isFirstPartyPrivilegedEndpoint),
    ...input.sinks.filter((s) => s.category === 'authz-idor' && isFirstPartySink(s)),
  ];
  const authRuntimeApi = (input.runtimeApi ?? []).filter((ev) => ev.authHeaders.length > 0);
  const supplyChainHits = [
    ...auditFindings.filter((f) => f.category === 'supply-chain'),
    ...input.sinks.filter((s) => s.category === 'supply-chain'),
  ];
  const unauthWs = (input.runtimeWs ?? []).filter((w) => w.unauthenticatedRisk);
  const swAudits = auditFindings.filter(
    (f) => f.category === 'worker-wasm' && f.severity !== 'info',
  );
  const urgentSecrets = input.findings.filter(
    (f) => f.severity === 'critical' || f.severity === 'high',
  );

  // 1. Account Takeover Risk Chain: OAuth weakness + postMessage/Storage Token
  if (oauthHits.length > 0 && (postMsgSinks.length > 0 || storageTokenAudits.length > 0)) {
    const nodes: AttackNode[] = [];
    const edges: AttackEdge[] = [];
    const firstOAuth = oauthHits[0]!;
    nodes.push({
      id: 'ato-oauth',
      kind: 'oauth',
      label: firstOAuth.title,
      detail:
        'subject' in firstOAuth
          ? firstOAuth.subject
          : `${firstOAuth.location.file}:${firstOAuth.location.line}`,
      severity: 'high',
    });
    let prev = 'ato-oauth';
    if (postMsgSinks.length > 0) {
      const pm = postMsgSinks[0]!;
      nodes.push({
        id: 'ato-pm',
        kind: 'postmessage',
        label: pm.title,
        detail: `${pm.location.file}:${pm.location.line}`,
        severity: 'high',
      });
      edges.push({ from: prev, to: 'ato-pm', relation: 'cross-origin token / message relay' });
      prev = 'ato-pm';
    }
    if (storageTokenAudits.length > 0) {
      const st = storageTokenAudits[0]!;
      nodes.push({
        id: 'ato-storage',
        kind: 'storage',
        label: st.title,
        detail: st.subject,
        severity: st.severity,
      });
      edges.push({ from: prev, to: 'ato-storage', relation: 'readable client-side bearer token' });
      prev = 'ato-storage';
    }
    nodes.push({
      id: 'ato-impact',
      kind: 'impact',
      label: 'Account Takeover Risk',
      detail: 'Combined OAuth/messaging/storage exposure elevates session hijack risk.',
      severity: 'critical',
    });
    edges.push({ from: prev, to: 'ato-impact', relation: 'session compromise path' });

    chains.push({
      id: 'chain-account-takeover',
      title: 'Account Takeover Risk Chain (OAuth + Messaging/Storage)',
      category: 'account-takeover',
      severity: 'critical',
      score: postMsgSinks.length > 0 && storageTokenAudits.length > 0 ? 9.6 : 8.9,
      summary:
        'Weak OAuth client configuration correlates with unvalidated cross-origin messaging and/or Web Storage tokens.',
      nodes,
      edges,
      remediation: [
        'Migrate OAuth to Authorization Code Flow with PKCE (S256), strict state/nonce, and exact redirect_uri allowlists.',
        'Validate event.origin against an explicit allowlist in every window message handler.',
        'Store session credentials in HttpOnly, Secure, SameSite cookies instead of Web Storage.',
      ],
    });
  }

  // 2. Cross-Origin Data Exfiltration Risk Chain: CORS Reflection + Authenticated API
  if (corsFindings.length > 0 && (authRuntimeApi.length > 0 || input.endpoints.length > 0)) {
    const apiLabel = authRuntimeApi[0]
      ? `${authRuntimeApi[0].method} ${authRuntimeApi[0].path}`
      : `${input.endpoints[0]!.methods[0] ?? 'GET'} ${input.endpoints[0]!.value}`;
    const corsTitle =
      'title' in corsFindings[0]! ? corsFindings[0]!.title : 'CORS Origin Reflection';
    const nodes: AttackNode[] = [
      {
        id: 'exfil-cors',
        kind: 'cors',
        label: corsTitle,
        detail: input.origin,
        severity: 'high',
      },
      {
        id: 'exfil-api',
        kind: 'endpoint',
        label: apiLabel,
        detail:
          authRuntimeApi[0]?.authHeaders.join(', ') ||
          `${input.endpoints.length} discovered endpoints`,
        severity: 'high',
      },
      {
        id: 'exfil-impact',
        kind: 'impact',
        label: 'Cross-Origin Data Exposure',
        detail:
          'Arbitrary origins may read authenticated API responses if credentials are allowed.',
        severity: 'critical',
      },
    ];
    const edges: AttackEdge[] = [
      { from: 'exfil-cors', to: 'exfil-api', relation: 'cross-origin credentialed read' },
      { from: 'exfil-api', to: 'exfil-impact', relation: 'sensitive response leakage' },
    ];
    chains.push({
      id: 'chain-cors-exfil',
      title: 'Cross-Origin Data Exfiltration Chain (CORS + Authenticated API)',
      category: 'data-exfiltration',
      severity: 'critical',
      score: authRuntimeApi.length > 0 ? 9.1 : 8.2,
      summary:
        'Permissive CORS origin reflection combined with observed authenticated API routes enables cross-origin data exposure.',
      nodes,
      edges,
      remediation: [
        'Replace wildcard or reflected Access-Control-Allow-Origin headers with an exact server-side allowlist.',
        'Never combine reflected origins with Access-Control-Allow-Credentials: true.',
      ],
    });
  }

  // 3. DOM XSS to Privilege/Session Impact Chain: Taint Flow + Missing HttpOnly / Admin Endpoint
  if (
    taintOrXssSinks.length > 0 &&
    (cookieAudits.length > 0 || adminOrAuthz.length > 0 || storageTokenAudits.length > 0)
  ) {
    const sink = taintOrXssSinks[0]!;
    const nodes: AttackNode[] = [
      {
        id: 'xss-sink',
        kind: 'taint',
        label: sink.title,
        detail: `${sink.location.file}:${sink.location.line}`,
        severity: 'high',
      },
    ];
    const edges: AttackEdge[] = [];
    let prev = 'xss-sink';

    if (cookieAudits.length > 0) {
      nodes.push({
        id: 'xss-cookie',
        kind: 'cookie',
        label: cookieAudits[0]!.title,
        detail: cookieAudits[0]!.subject,
        severity: cookieAudits[0]!.severity,
      });
      edges.push({ from: prev, to: 'xss-cookie', relation: 'script-accessible session cookie' });
      prev = 'xss-cookie';
    } else if (storageTokenAudits.length > 0) {
      nodes.push({
        id: 'xss-storage',
        kind: 'storage',
        label: storageTokenAudits[0]!.title,
        detail: storageTokenAudits[0]!.subject,
        severity: storageTokenAudits[0]!.severity,
      });
      edges.push({
        from: prev,
        to: 'xss-storage',
        relation: 'script-accessible Web Storage token',
      });
      prev = 'xss-storage';
    }

    if (adminOrAuthz.length > 0) {
      const target = adminOrAuthz[0]!;
      nodes.push({
        id: 'xss-admin',
        kind: 'endpoint',
        label: 'value' in target ? `Privileged route ${target.value}` : target.title,
        detail:
          'value' in target ? target.category : `${target.location.file}:${target.location.line}`,
        severity: 'high',
      });
      edges.push({ from: prev, to: 'xss-admin', relation: 'same-origin privileged invocation' });
      prev = 'xss-admin';
    }

    nodes.push({
      id: 'xss-impact',
      kind: 'impact',
      label: 'Privilege Escalation / Session Theft Risk',
      detail:
        'Client-side script execution can read unprotected tokens or invoke privileged endpoints.',
      severity: 'critical',
    });
    edges.push({ from: prev, to: 'xss-impact', relation: 'authenticated impact' });

    chains.push({
      id: 'chain-dom-xss-privesc',
      title: 'DOM XSS to Session / Privilege Impact Chain',
      category: 'privilege-escalation',
      severity: 'critical',
      score: cookieAudits.length > 0 && adminOrAuthz.length > 0 ? 9.3 : 8.7,
      summary:
        'Client-side taint/DOM XSS sink correlates with JS-accessible session tokens or privileged admin/auth endpoints.',
      nodes,
      edges,
      remediation: [
        'Eliminate unsafe HTML/eval sinks or sanitize untrusted data strictly with DOMPurify.',
        'Set HttpOnly, Secure, and SameSite=Lax/Strict on all session cookies.',
        'Enforce server-side authorization and strict Content-Security-Policy (CSP) without unsafe-inline.',
      ],
    });
  }

  // 4. Hard-coded Secret to API/Cloud Access Chain
  if (urgentSecrets.length > 0) {
    const sec = urgentSecrets[0]!;
    const nodes: AttackNode[] = [
      {
        id: 'sec-leak',
        kind: 'secret',
        label: `${sec.ruleName} (${sec.preview})`,
        detail: `${sec.file}:${sec.line}`,
        severity: sec.severity,
      },
      {
        id: 'sec-impact',
        kind: 'impact',
        label: 'Unauthorized Service / API Access',
        detail:
          'Exposed client-side credential may grant direct access to backend or third-party APIs.',
        severity: 'critical',
      },
    ];
    chains.push({
      id: 'chain-secret-exposure',
      title: `Exposed Credential Chain (${sec.ruleName})`,
      category: 'credential-abuse',
      severity: sec.severity === 'critical' ? 'critical' : 'high',
      score: sec.severity === 'critical' ? 9.2 : 8.4,
      summary: `High-confidence ${sec.ruleName} detected in client-accessible code (${sec.file}:${sec.line}).`,
      nodes,
      edges: [{ from: 'sec-leak', to: 'sec-impact', relation: 'direct API authentication' }],
      remediation: [
        'Revoke and rotate the exposed credential immediately.',
        'Move secret-bearing API calls behind a server-side proxy and strip secrets from frontend builds.',
      ],
    });
  }

  // 5. Client-Side Supply-Chain Chain
  if (supplyChainHits.length >= 2) {
    const first = supplyChainHits[0]!;
    const second = supplyChainHits[1]!;
    const nodes: AttackNode[] = [
      {
        id: 'sc-1',
        kind: 'supply-chain',
        label: first.title,
        detail:
          'subject' in first ? first.subject : `${first.location.file}:${first.location.line}`,
        severity: 'medium',
      },
      {
        id: 'sc-2',
        kind: 'supply-chain',
        label: second.title,
        detail:
          'subject' in second ? second.subject : `${second.location.file}:${second.location.line}`,
        severity: 'high',
      },
      {
        id: 'sc-impact',
        kind: 'impact',
        label: 'Client-Side Supply-Chain Compromise Risk',
        detail:
          'Unpinned third-party scripts and outdated libraries/exfil patterns elevate Magecart risk.',
        severity: 'high',
      },
    ];
    chains.push({
      id: 'chain-supply-chain',
      title: 'Client-Side Supply-Chain Exposure Chain',
      category: 'supply-chain',
      severity: 'high',
      score: 8.1,
      summary:
        'Multiple client-side supply-chain weaknesses (missing SRI, outdated dependencies, or exfiltration patterns) coexist on this origin.',
      nodes,
      edges: [
        { from: 'sc-1', to: 'sc-2', relation: 'compounding third-party risk' },
        { from: 'sc-2', to: 'sc-impact', relation: 'DOM/form interception surface' },
      ],
      remediation: [
        'Add integrity="sha384-..." and crossorigin="anonymous" to all third-party scripts and stylesheets.',
        'Upgrade vulnerable frontend libraries and enforce strict script-src CSP directives.',
      ],
    });
  }

  // 6. Real-Time WebSocket / Service Worker Chain
  if (unauthWs.length > 0 || swAudits.length > 0) {
    const nodes: AttackNode[] = [];
    const edges: AttackEdge[] = [];
    if (unauthWs.length > 0) {
      nodes.push({
        id: 'rt-ws',
        kind: 'worker-ws',
        label: `WebSocket ${unauthWs[0]!.protocol}: ${unauthWs[0]!.action}`,
        detail: unauthWs[0]!.url,
        severity: 'high',
      });
    }
    if (swAudits.length > 0) {
      nodes.push({
        id: 'rt-sw',
        kind: 'worker-ws',
        label: swAudits[0]!.title,
        detail: swAudits[0]!.subject,
        severity: swAudits[0]!.severity,
      });
      if (unauthWs.length > 0) {
        edges.push({ from: 'rt-ws', to: 'rt-sw', relation: 'persistent client surface' });
      }
    }
    const lastId = nodes[nodes.length - 1]!.id;
    nodes.push({
      id: 'rt-impact',
      kind: 'impact',
      label: 'Real-Time / Persistent Worker Risk',
      detail:
        'Unauthenticated WebSocket actions or insecure Service Worker handlers expand persistence risk.',
      severity: 'high',
    });
    edges.push({ from: lastId, to: 'rt-impact', relation: 'elevated client impact' });

    chains.push({
      id: 'chain-realtime-worker',
      title: 'WebSocket / Service Worker Surface Chain',
      category: 'realtime-worker',
      severity: 'high',
      score: 7.8,
      summary:
        'Sensitive real-time WebSocket frames lacking auth parameters or insecure Service Worker cache/message handlers detected.',
      nodes,
      edges,
      remediation: [
        'Authenticate and authorize every sensitive WebSocket/JSON-RPC/Socket.IO action server-side.',
        'Validate event.origin in Service Worker message listeners and exclude authenticated APIs from Cache Storage.',
      ],
    });
  }

  chains.sort((a, b) => b.score - a.score || a.title.localeCompare(b.title));
  const totalNodes = chains.reduce((s, c) => s + c.nodes.length, 0);
  const totalEdges = chains.reduce((s, c) => s + c.edges.length, 0);
  const highestScore = chains[0]?.score ?? 0;

  return { chains, totalNodes, totalEdges, highestScore };
}

/** Generate a structured HackerOne / Bugcrowd Attack Chain Assessment report in Markdown. */
export function generateChainReportMarkdown(
  chain: AttackChain,
  meta: { target: string; generator: string; exportedAt: string },
): string {
  const lines: string[] = [
    `# [${chain.severity.toUpperCase()} · ${chain.score.toFixed(1)}/10] ${chain.title}`,
    '',
    `- **Target:** \`${meta.target}\``,
    `- **Chain Category:** \`${chain.category}\``,
    `- **Composite Risk Score:** **${chain.score.toFixed(1)} / 10.0**`,
    `- **Generated:** ${meta.exportedAt} (${meta.generator})`,
    '',
    '## Executive Summary',
    '',
    chain.summary,
    '',
    '## Correlated Attack Path',
    '',
  ];

  chain.nodes.forEach((node, i) => {
    lines.push(`${i + 1}. **[${node.kind.toUpperCase()}] ${node.label}** — \`${node.detail}\``);
  });

  if (chain.edges.length > 0) {
    lines.push('', '### Transitions', '');
    for (const edge of chain.edges) {
      const from = chain.nodes.find((n) => n.id === edge.from)?.label ?? edge.from;
      const to = chain.nodes.find((n) => n.id === edge.to)?.label ?? edge.to;
      lines.push(`- ${from} → *${edge.relation}* → ${to}`);
    }
  }

  lines.push(
    '',
    '## Safe Verification Checklist',
    '',
    `1. Confirm each correlated finding on \`${meta.target}\` in an isolated test account.`,
    '2. Verify whether server-side controls (CSP, HttpOnly cookies, strict Origin validation, BOLA checks) independently mitigate the chain.',
    '3. Document masked evidence only; never exfiltrate or modify third-party user data.',
    '',
    '## Prioritized Remediation (Breaking the Chain)',
    '',
  );

  for (const rec of chain.remediation) {
    lines.push(`- ${rec}`);
  }
  lines.push('');

  return lines.join('\n');
}
