import { describe, expect, it } from 'vitest';
import { auditCookies, isWafOrAnalyticsCookie } from '@/engine/audit';
import {
  buildAttackGraph,
  classifyPath,
  extractSinks,
  isThirdPartyTrackingPath,
  isVendorCodePath,
  LineIndex,
  lex,
} from '@/engine/intel';
import {
  CANARY_TOKEN_RE,
  classifyCanaryReflection,
  extractCanaryToken,
  generateCanaryToken,
} from '@/engine/runtime';

describe('Field False-Positive Calibration (v1.0.1)', () => {
  it('isolates vendor/library new Function() (Bluebird, node_modules, ~/) as Info / Vendor Internal and excludes from Attack Graph', () => {
    const bluebirdCode = 'var fn = new Function("a", "return a;"); // bluebird optimization\n';
    const lexed = lex(bluebirdCode, { needCode: true });
    const lines = new LineIndex(bluebirdCode);

    const vendorHits = extractSinks(bluebirdCode, lexed, lines, {
      file: 'webpack:///~/bluebird/js/release/util.js',
      kind: 'source',
      scriptUrl: 'https://airline.example.com/vendor.js',
    });

    expect(vendorHits).toHaveLength(1);
    expect(vendorHits[0]?.level).toBe('info');
    expect(vendorHits[0]?.vendorInternal).toBe(true);
    expect(vendorHits[0]?.title).toContain('Vendor Internal');
    expect(isVendorCodePath('node_modules/lodash/index.js')).toBe(true);
    expect(isVendorCodePath('src/checkout/payment.ts')).toBe(false);

    // Ensure vendor sink + real session cookie does NOT fabricate a DOM XSS Privilege Escalation chain
    const graph = buildAttackGraph({
      origin: 'https://airline.example.com',
      findings: [],
      sinks: vendorHits,
      endpoints: [
        {
          value: '/api/v1/admin/bookings',
          category: 'admin',
          methods: ['GET'],
          dynamic: false,
          locations: [],
        },
      ],
      audits: [
        {
          id: 'a1',
          origin: 'https://airline.example.com',
          pageUrl: 'https://airline.example.com/',
          headers: {},
          matrix: [],
          findings: [
            {
              id: 'cookie:no-httponly:session_id',
              category: 'cookie',
              ruleId: 'cookie-missing-httponly',
              title: 'Sensitive cookie "session_id" lacks HttpOnly',
              severity: 'high',
              subject: 'session_id',
              detail: 'Accessible from JS',
              recommendation: 'Set HttpOnly',
            },
          ],
          storageKeysChecked: 0,
          cookiesChecked: 1,
          updatedAt: 1,
        },
      ],
    });
    expect(graph.chains.some((c) => c.id === 'chain-dom-xss-privesc')).toBe(false);
  });

  it('classifies WAF/bot & analytics cookies (incap_ses_*, datadome, cf_clearance, _abck, _ga) outside session cookies and Attack Graph', () => {
    for (const name of [
      'incap_ses_1234_567890',
      'visid_incap_567890',
      'datadome',
      'cf_clearance',
      '__cf_bm',
      '_abck',
      'bm_sz',
      '_ga',
      '_gid',
      '_gcl_au',
    ]) {
      expect(isWafOrAnalyticsCookie(name)).toBe(true);
    }
    expect(isWafOrAnalyticsCookie('session_token')).toBe(false);

    const findings = auditCookies(
      [
        { name: 'incap_ses_721_123456', value: 'abc', fromDocumentCookie: true },
        { name: 'visid_incap_123456', value: 'xyz', fromDocumentCookie: true },
        { name: 'datadome', value: 'dd', fromDocumentCookie: true },
        { name: '_gcl_au', value: '1.1', fromDocumentCookie: true },
      ],
      'https://airline.example.com/',
    );

    expect(findings.every((f) => f.severity === 'info')).toBe(true);
    expect(findings.every((f) => f.ruleId === 'cookie-waf-analytics')).toBe(true);

    // Even with a real first-party DOM XSS sink, WAF cookies alone must not build a session-theft chain
    const graph = buildAttackGraph({
      origin: 'https://airline.example.com',
      findings: [],
      sinks: [
        {
          ruleId: 'dom-xss-inner-html',
          title: 'DOM innerHTML assignment',
          category: 'dom-xss',
          level: 'high',
          snippet: 'el.innerHTML = userInput;',
          location: {
            file: 'src/search.ts',
            line: 14,
            column: 2,
            kind: 'source',
            scriptUrl: 'https://airline.example.com/app.js',
          },
        },
      ],
      endpoints: [],
      audits: [
        {
          id: 'a2',
          origin: 'https://airline.example.com',
          pageUrl: 'https://airline.example.com/',
          headers: {},
          matrix: [],
          findings,
          storageKeysChecked: 0,
          cookiesChecked: 4,
          updatedAt: 1,
        },
      ],
    });
    expect(graph.chains.some((c) => c.id === 'chain-dom-xss-privesc')).toBe(false);
  });

  it('excludes GTM /debug/bootstrap and GA /g/collect from privileged first-party Admin routes', () => {
    expect(isThirdPartyTrackingPath('/debug/bootstrap?id=GTM-1234')).toBe(true);
    expect(
      isThirdPartyTrackingPath('https://www.googletagmanager.com/debug/bootstrap?id=GTM-1'),
    ).toBe(true);
    expect(isThirdPartyTrackingPath('https://www.google-analytics.com/g/collect?v=2')).toBe(true);
    expect(classifyPath('/debug/bootstrap?id=GTM-1234')).toBe('external');
    expect(classifyPath('/api/v1/admin/users')).toBe('admin');

    const graph = buildAttackGraph({
      origin: 'https://airline.example.com',
      findings: [],
      sinks: [
        {
          ruleId: 'dom-xss-inner-html',
          title: 'DOM innerHTML assignment',
          category: 'dom-xss',
          level: 'high',
          snippet: 'el.innerHTML = userInput;',
          location: {
            file: 'src/search.ts',
            line: 14,
            column: 2,
            kind: 'source',
            scriptUrl: 'https://airline.example.com/app.js',
          },
        },
      ],
      endpoints: [
        {
          value: '/debug/bootstrap?id=GTM-1234',
          category: 'admin',
          methods: ['GET'],
          dynamic: false,
          locations: [],
        },
        {
          value: 'https://www.google-analytics.com/g/collect',
          category: 'admin',
          methods: ['POST'],
          dynamic: false,
          locations: [],
        },
      ],
      audits: [],
    });
    expect(graph.chains.some((c) => c.id === 'chain-dom-xss-privesc')).toBe(false);
  });
});

describe('Benign Canary DOM XSS Tracker (v1.0.1)', () => {
  it('generates purely alphanumeric zero-payload canaries and classifies reflection contexts', () => {
    const token = generateCanaryToken();
    expect(token).toMatch(CANARY_TOKEN_RE);
    expect(token).toMatch(/^mhcanary[a-z0-9]{6}$/);
    expect(extractCanaryToken(`https://example.com/?q=${token}`)).toBe(token);

    const rawHtml = classifyCanaryReflection({
      canary: token,
      sinkName: 'innerHTML',
      snippet: `<div>${token}</div>`,
    });
    expect(rawHtml.context).toBe('raw-html');
    expect(rawHtml.dangerous).toBe(true);
    expect(rawHtml.title).toContain('Confirmed Unsanitized Canary Reflection');

    const jsSink = classifyCanaryReflection({ canary: token, sinkName: 'eval' });
    expect(jsSink.context).toBe('js-sink');
    expect(jsSink.dangerous).toBe(true);

    const attrHref = classifyCanaryReflection({
      canary: token,
      sinkName: 'a',
      attributeName: 'href',
    });
    expect(attrHref.context).toBe('attribute');
    expect(attrHref.dangerous).toBe(true);

    const safeText = classifyCanaryReflection({ canary: token, sinkName: 'textNode' });
    expect(safeText.context).toBe('escaped-text');
    expect(safeText.dangerous).toBe(false);
  });
});
