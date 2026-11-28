import { describe, expect, it } from 'vitest';
import { buildTargetWordlist, buildTopologyLayout, buildTopologySvg } from '@/engine/export';
import { analyzeSourceFile, decodeEscapes, deobfuscateSource } from '@/engine/intel';
import { buildRepeaterSuggestions } from '@/engine/verify';

describe('Static Deobfuscation & Constant Folding Engine (v1.2.0)', () => {
  it('folds string concatenations, const propagation, template literals, atob, escapes, fromCharCode and bracket sinks', () => {
    expect(decodeEscapes('\\x2fapi\\u002fv2')).toBe('/api/v2');

    const obfuscated = [
      'const base = "/internal";',
      'const ep1 = "/api/" + "v2/" + "admin";',
      'const ep2 = base + "/debug-panel";',
      'const ep3 = `${base}/metrics`;',
      'const ep4 = atob("L2FwaS92Mi9zZWNyZXQtZXhwb3J0");',
      'const fn = String.fromCharCode(101, 118, 97, 108);',
      'const hexPath = "\\x2fapi\\x2fv3\\x2fbilling";',
      'window["ev" + "al"](payload);',
      'fetch(ep1); fetch(ep2); fetch(ep3); fetch(ep4); fetch(hexPath);',
    ].join('\n');

    const folded = deobfuscateSource(obfuscated);
    expect(folded.foldedCount).toBeGreaterThanOrEqual(6);
    expect(folded.code).toContain('"/api/v2/admin"');
    expect(folded.code).toContain('"/internal/debug-panel"');
    expect(folded.code).toContain('"/internal/metrics"');
    expect(folded.code).toContain('"/api/v2/secret-export"');
    expect(folded.code).toContain('"eval"');
    expect(folded.code).toContain('"/api/v3/billing"');
    expect(folded.code).toContain('eval(payload)');

    // Verify analyzeSourceFile extracts the deobfuscated endpoints & eval sink
    const intel = analyzeSourceFile(
      obfuscated,
      { file: 'src/obf.ts', kind: 'source', scriptUrl: 'https://app.example.com/app.js' },
      { siteOrigin: 'https://app.example.com' },
    );
    const eps = intel.endpoints.map((e) => e.value);
    expect(eps).toContain('/api/v2/admin');
    expect(eps).toContain('/internal/debug-panel');
    expect(eps).toContain('/api/v2/secret-export');
    expect(intel.sinks.some((s) => s.ruleId === 'code-eval')).toBe(true);
  });
});

describe('Interactive Topology Layout & TOPOLOGY.svg Generator (v1.2.0)', () => {
  it('computes 4-layer nodes/edges and renders valid standalone TOPOLOGY.svg', () => {
    const input = {
      origin: 'https://shop.example.com',
      scripts: [
        {
          hash: 'h1',
          urls: ['https://shop.example.com/app.js'],
          origin: 'https://shop.example.com',
          size: 20480,
          sourceMapRef: null,
          status: 'scanned' as const,
          lastAccess: 1,
        },
      ],
      endpoints: [
        {
          value: '/api/v2/admin',
          category: 'admin' as const,
          methods: ['POST' as const],
          dynamic: false,
          locations: [],
        },
      ],
      osint: [
        {
          category: 'cloud' as const,
          value: 'acme-bucket.s3.amazonaws.com',
          kind: 'AWS S3',
          locations: [],
        },
      ],
      findings: [],
      sinks: [],
      attackGraph: {
        chains: [
          {
            id: 'c1',
            title: 'Test Risk Chain',
            category: 'data-exfiltration' as const,
            severity: 'critical' as const,
            score: 9.1,
            summary: 'Summary',
            nodes: [],
            edges: [],
            remediation: [],
          },
        ],
        totalNodes: 2,
        totalEdges: 1,
        highestScore: 9.1,
      },
    };

    const layout = buildTopologyLayout(input);
    expect(layout.nodes).toHaveLength(4);
    expect(layout.edges.length).toBeGreaterThanOrEqual(3);

    const svg = buildTopologySvg(input);
    expect(svg).toContain('<svg xmlns="http://www.w3.org/2000/svg"');
    expect(svg).toContain('app.js');
    expect(svg).toContain('/api/v2/admin');
    expect(svg).toContain('acme-bucket.s3.amazonaws.com');
    expect(svg).toContain('Test Risk Chain');
  });
});

describe('Target-Contextual Smart Wordlist (v1.2.0)', () => {
  it('builds TARGET_WORDLIST.txt from endpoints, HTML comments & robots.txt and feeds Repeater', () => {
    const wl = buildTargetWordlist({
      origin: 'https://shop.example.com',
      endpoints: [
        {
          value: '/api/v2/checkout',
          category: 'api',
          methods: ['POST'],
          dynamic: false,
          locations: [],
        },
      ],
      discovery: {
        origin: 'https://shop.example.com',
        checkedAt: 1,
        robots: {
          found: true,
          status: 200,
          disallow: ['/internal/billing'],
          allow: [],
          sitemaps: [],
        },
        sitemap: { found: false, status: 404, urls: [] },
      },
    });

    expect(wl.paths).toContain('/api/v2/checkout');
    expect(wl.paths).toContain('/internal/billing');
    expect(wl.keywords).toContain('v2');
    expect(wl.keywords).toContain('internal');
    expect(wl.text).toContain('# MapHound Target Wordlist');

    const suggestions = buildRepeaterSuggestions({
      origin: 'https://shop.example.com',
      endpoints: [],
      wordlistPaths: wl.paths,
    });
    expect(
      suggestions.some((s) => s.category === 'wordlist' && s.path === '/internal/billing'),
    ).toBe(true);
  });
});
