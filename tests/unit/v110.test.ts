import { describe, expect, it } from 'vitest';
import { auditCsrfCandidates, generateCsrfRemediationSnippet } from '@/engine/audit';
import { extractInjectionSurface } from '@/engine/intel';
import {
  applySecondSessionToken,
  assessBolaComparison,
  buildRepeaterSuggestions,
  stripAuthHeaders,
} from '@/engine/verify';
import { auditConfidenceTier, secretConfidenceTier, sinkConfidenceTier } from '@/engine/workspace';

describe('Injection & Redirect Parameter Hunter (v1.1.0)', () => {
  it('extracts SSRF, Open Redirect, Host Header & IDOR candidates with benign canary paths', () => {
    const candidates = extractInjectionSurface({
      endpoints: [
        {
          value: '/api/v1/proxy?url=https://a.test',
          category: 'api',
          methods: ['GET'],
          dynamic: false,
          locations: [],
        },
        {
          value: '/login?next=/dashboard',
          category: 'auth',
          methods: ['GET'],
          dynamic: false,
          locations: [],
        },
        {
          value: '/api/v1/orders/{orderId}',
          category: 'api',
          methods: ['GET'],
          dynamic: true,
          locations: [],
        },
      ],
      routes: [],
      runtimeApi: [
        {
          id: 'r1',
          origin: 'https://app.example.com',
          method: 'POST',
          path: '/api/v1/webhooks',
          status: 200,
          authHeaders: [],
          requestKeys: ['callback', 'host'],
          responseKeys: ['ok'],
          count: 1,
          lastSeen: 1,
        },
      ],
    });

    expect(candidates.some((c) => c.kind === 'ssrf' && c.param === 'url')).toBe(true);
    expect(candidates.some((c) => c.kind === 'open-redirect' && c.param === 'next')).toBe(true);
    expect(candidates.some((c) => c.kind === 'host-header' && c.param === 'host')).toBe(true);
    expect(candidates.some((c) => c.kind === 'idor' && c.param === 'orderId')).toBe(true);
    const redirectCand = candidates.find((c) => c.param === 'next');
    expect(redirectCand?.canaryPath).toContain('mhcanary.example');
  });
});

describe('Smart Repeater Combobox Presets & BOLA Comparison Matrix (v1.1.0)', () => {
  it('builds grouped suggestions across extracted, parameterized & 1-click security presets', () => {
    const suggestions = buildRepeaterSuggestions({
      origin: 'https://app.example.com',
      endpoints: [
        {
          value: '/api/v1/me',
          category: 'api',
          methods: ['GET'],
          dynamic: false,
          locations: [],
        },
      ],
      discovery: {
        origin: 'https://app.example.com',
        checkedAt: 1,
        robots: {
          found: true,
          status: 200,
          disallow: ['/internal/admin'],
          allow: [],
          sitemaps: [],
        },
        sitemap: { found: true, status: 200, urls: ['https://app.example.com/pricing'] },
      },
      injectionCandidates: [
        {
          id: 'p1',
          param: 'next',
          kind: 'open-redirect',
          path: '/login?next=/',
          method: 'GET',
          source: 'endpoint',
          confidence: 'high',
          canaryPath: '/login?next=https%3A%2F%2Fmhcanary.example%2Fverify',
        },
      ],
    });

    expect(suggestions.some((s) => s.category === 'extracted' && s.path === '/api/v1/me')).toBe(
      true,
    );
    expect(
      suggestions.some((s) => s.category === 'extracted' && s.path === '/internal/admin'),
    ).toBe(true);
    expect(suggestions.some((s) => s.category === 'parameterized')).toBe(true);
    expect(suggestions.some((s) => s.id === 'preset|graphql-introspection')).toBe(true);
    expect(suggestions.some((s) => s.id === 'preset|host-header-canary')).toBe(true);
    expect(suggestions.some((s) => s.id === 'preset|403-header-check')).toBe(true);
    expect(suggestions.some((s) => s.id === 'preset|cors-origin-check')).toBe(true);
  });

  it('strips auth headers, applies second test token, and assesses potential BOLA vs protected', () => {
    const stripped = stripAuthHeaders({
      Accept: 'application/json',
      Authorization: 'Bearer secret',
      'X-CSRF-Token': 'abc',
    });
    expect(stripped).toEqual({ Accept: 'application/json' });

    const second = applySecondSessionToken({ Authorization: 'Bearer user1' }, 'user2-token');
    expect(second.Authorization).toBe('Bearer user2-token');

    const baseline = {
      ok: true,
      status: 200,
      statusText: 'OK',
      durationMs: 10,
      headers: {},
      body: JSON.stringify({ id: 1, email: 'alice@example.test' }),
      truncated: false,
    };
    const leaked = { ...baseline };
    const blocked = { ...baseline, status: 403, body: '{"error":"forbidden"}' };

    expect(assessBolaComparison(baseline, leaked, 'unauthenticated').verdict).toBe(
      'potential-bola',
    );
    expect(assessBolaComparison(baseline, blocked, 'second-session').verdict).toBe('protected');
  });
});

describe('CSRF Auditor & Confidence Scoring (v1.1.0)', () => {
  it('flags state-changing requests lacking CSRF token alongside weak SameSite cookies', () => {
    const { candidates, findings } = auditCsrfCandidates(
      [
        {
          id: 'e1',
          origin: 'https://app.example.com',
          method: 'POST',
          path: '/api/v1/profile/email',
          status: 200,
          authHeaders: [],
          requestKeys: ['email'],
          responseKeys: ['ok'],
          count: 1,
          lastSeen: 1,
        },
        {
          id: 'e2',
          origin: 'https://app.example.com',
          method: 'POST',
          path: '/api/v1/protected',
          status: 200,
          authHeaders: ['X-CSRF-Token'],
          requestKeys: ['name'],
          responseKeys: ['ok'],
          count: 1,
          lastSeen: 1,
        },
      ],
      [
        {
          id: 'a1',
          origin: 'https://app.example.com',
          pageUrl: 'https://app.example.com/settings',
          headers: {},
          matrix: [],
          findings: [
            {
              id: 'cookie:no-samesite:sid',
              category: 'cookie',
              ruleId: 'cookie-missing-samesite',
              title: 'Cookie "sid" omits SameSite attribute',
              severity: 'medium',
              subject: 'sid',
              detail: 'No SameSite',
              recommendation: 'Set SameSite=Lax',
            },
          ],
          storageKeysChecked: 0,
          cookiesChecked: 1,
          updatedAt: 1,
        },
      ],
    );

    expect(candidates).toHaveLength(1);
    expect(candidates[0]?.path).toBe('/api/v1/profile/email');
    expect(candidates[0]?.confidence).toBe('high');
    expect(findings[0]?.ruleId).toBe('csrf-verified-candidate');

    const fixMd = generateCsrfRemediationSnippet(candidates[0]!);
    expect(fixMd).toContain('SameSite=Lax');
    expect(fixMd).toContain('x-csrf-token');
  });

  it('scores confidence tiers consistently across secrets, sinks and audits', () => {
    expect(secretConfidenceTier({ confidence: 'verified-format' })).toBe('high');
    expect(secretConfidenceTier({ confidence: 'low' })).toBe('low');

    expect(
      sinkConfidenceTier({
        ruleId: 'taint.xss',
        title: 'Taint',
        category: 'taint-flow',
        level: 'high',
        snippet: 'el.innerHTML = q',
        trace: { sourceExpr: 'location.search', sourceLine: 1, sinkLine: 2 },
        location: { file: 'src/a.ts', line: 2, column: 0, kind: 'source', scriptUrl: 'a.js' },
      }),
    ).toBe('high');

    expect(
      auditConfidenceTier({
        id: 'w1',
        category: 'cookie',
        ruleId: 'cookie-waf-analytics',
        title: 'WAF cookie',
        severity: 'info',
        subject: 'incap_ses_1',
        detail: '',
        recommendation: '',
      }),
    ).toBe('low');
  });
});
