import { describe, expect, it } from 'vitest';
import { buildStandaloneHtmlReport } from '@/engine/export';
import { buildAttackGraph, generateChainReportMarkdown } from '@/engine/intel';
import { diffRepeaterResponses, sendRepeaterRequest, validateRepeaterUrl } from '@/engine/verify';
import { getPlaybook, SECURITY_PLAYBOOKS } from '@/engine/workspace';

describe('Attack Graph & Vulnerability Correlation Engine (v1.0.0)', () => {
  it('correlates Account Takeover, CORS Exfiltration and DOM XSS Privilege Escalation chains', () => {
    const graph = buildAttackGraph({
      origin: 'https://app.example.com',
      findings: [],
      sinks: [
        {
          ruleId: 'authz-unvalidated-postmessage',
          title: 'Unvalidated postMessage listener',
          category: 'messaging',
          level: 'high',
          snippet: 'window.addEventListener("message", e => eval(e.data))',
          location: {
            file: 'src/msg.ts',
            line: 12,
            column: 0,
            kind: 'source',
            scriptUrl: 'https://app.example.com/app.js',
          },
        },
        {
          ruleId: 'taint.dom-xss',
          title: 'Source-to-Sink innerHTML taint flow',
          category: 'taint-flow',
          level: 'high',
          snippet: 'el.innerHTML = q',
          location: {
            file: 'src/view.ts',
            line: 24,
            column: 0,
            kind: 'source',
            scriptUrl: 'https://app.example.com/app.js',
          },
        },
      ],
      endpoints: [
        {
          value: '/api/v1/admin/users',
          category: 'admin',
          methods: ['GET'],
          dynamic: false,
          locations: [],
        },
      ],
      audits: [
        {
          id: 'a1',
          origin: 'https://app.example.com',
          pageUrl: 'https://app.example.com/oauth/authorize',
          headers: {},
          matrix: [],
          findings: [
            {
              id: 'oauth|missing-state',
              category: 'oauth',
              ruleId: 'oauth.missing-state',
              title: 'OAuth missing state',
              severity: 'high',
              detail: 'No state param',
              recommendation: 'Add state',
              subject: '/oauth/authorize',
            },
            {
              id: 'storage|jwt',
              category: 'storage',
              ruleId: 'storage.jwt',
              title: 'JWT stored in localStorage',
              severity: 'high',
              detail: 'Token in localStorage',
              recommendation: 'Use HttpOnly cookie',
              subject: 'localStorage:token',
            },
            {
              id: 'cookie|no-httponly',
              category: 'cookie',
              ruleId: 'cookie.missing-httponly',
              title: 'Session cookie missing HttpOnly',
              severity: 'high',
              detail: 'Accessible from JS',
              recommendation: 'Set HttpOnly',
              subject: 'session_id',
            },
          ],
          storageKeysChecked: 1,
          cookiesChecked: 1,
          updatedAt: 1,
        },
      ],
      safeChecks: {
        origin: 'https://app.example.com',
        checkedAt: 1,
        items: [
          {
            id: 'cors-reflection',
            title: 'CORS Origin Reflection',
            status: 'warn',
            detail: 'Reflected arbitrary origin with credentials',
          },
        ],
      },
      runtimeApi: [
        {
          id: 'r1',
          origin: 'https://app.example.com',
          method: 'GET',
          path: '/api/v1/admin/users',
          status: 200,
          authHeaders: ['Authorization'],
          requestKeys: [],
          responseKeys: ['users'],
          count: 1,
          lastSeen: 1,
        },
      ],
    });

    const ids = graph.chains.map((c) => c.id);
    expect(ids).toContain('chain-account-takeover');
    expect(ids).toContain('chain-cors-exfil');
    expect(ids).toContain('chain-dom-xss-privesc');
    expect(graph.highestScore).toBeGreaterThanOrEqual(9.0);

    const md = generateChainReportMarkdown(graph.chains[0]!, {
      target: 'https://app.example.com',
      generator: 'MapHound 1.0.0',
      exportedAt: '2026-11-28T00:00:00Z',
    });
    expect(md).toContain('## Correlated Attack Path');
    expect(md).toContain('## Prioritized Remediation');
  });
});

describe('Controlled Mini Request Repeater & Response Diff (v1.0.0)', () => {
  it('enforces same-origin restriction and computes status/header/JSON diffs', async () => {
    expect(validateRepeaterUrl('/api/v1/me', 'https://app.example.com').ok).toBe(true);
    expect(validateRepeaterUrl('https://evil.test/steal', 'https://app.example.com').ok).toBe(
      false,
    );

    const r1 = await sendRepeaterRequest(
      {
        allowedOrigin: 'https://app.example.com',
        url: '/api/v1/profile?id=1',
        method: 'GET',
        headers: { Accept: 'application/json' },
      },
      (async () =>
        new Response(JSON.stringify({ id: 1, role: 'user', email: 'a@example.test' }), {
          status: 200,
          headers: { 'content-type': 'application/json', 'x-role': 'user' },
        })) as typeof fetch,
    );

    const r2 = await sendRepeaterRequest(
      {
        allowedOrigin: 'https://app.example.com',
        url: '/api/v1/profile?id=2',
        method: 'GET',
        headers: { Accept: 'application/json', 'X-Original-URL': '/admin' },
      },
      (async () =>
        new Response(JSON.stringify({ id: 2, role: 'admin', email: 'admin@example.test' }), {
          status: 200,
          headers: { 'content-type': 'application/json', 'x-role': 'admin' },
        })) as typeof fetch,
    );

    const diff = diffRepeaterResponses(r1, r2);
    expect(diff.statusChanged).toBe(false);
    expect(diff.headerDiffs).toHaveLength(1);
    expect(diff.jsonKeyDiffs.map((d) => d.key)).toEqual(['email', 'id', 'role']);
  });
});

describe('Playbooks & Standalone Interactive REPORT.html (v1.0.0)', () => {
  it('provides all 4 security playbooks and generates a zero-dependency masked REPORT.html', () => {
    expect(SECURITY_PLAYBOOKS.map((p) => p.id)).toEqual([
      'all',
      'bug-bounty',
      'ctf-lab',
      'enterprise',
    ]);
    expect(getPlaybook('bug-bounty').defaultTab).toBe('attack-graph');

    const fakeSecret = ['sk', 'live', 'abcdef1234567890abcdef'].join('_');
    const html = buildStandaloneHtmlReport({
      origin: 'https://app.example.com',
      generator: 'MapHound 1.0.0',
      exportedAt: '2026-11-28T00:00:00Z',
      findings: [
        {
          id: 'f1',
          ruleId: 'stripe-secret',
          ruleName: 'Stripe Secret Key',
          severity: 'critical',
          confidence: 'high',
          origin: 'https://app.example.com',
          scriptHash: 'h1',
          file: 'src/pay.ts',
          line: 4,
          column: 2,
          locationKind: 'source',
          preview: 'sk_l…cdef',
          snippet: `const key = "${fakeSecret}";`,
          secretHash: 'sh1',
          secret: fakeSecret,
          occurrences: 1,
          locations: [],
          references: [],
          createdAt: 1,
          updatedAt: 1,
        },
      ],
      sinks: [],
      endpoints: [],
      audits: [],
      attackGraph: { chains: [], totalNodes: 0, totalEdges: 0, highestScore: 0 },
    });

    expect(html).toContain('<!doctype html>');
    expect(html).toContain('MapHound Security Report');
    expect(html).not.toContain(fakeSecret);
    expect(html).not.toContain('https://cdn.');
  });
});
