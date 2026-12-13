import { describe, expect, it } from 'vitest';
import { checkProgramScope } from '@/core/program-scope';
import {
  type RepeaterSuggestion,
  runAuthzSweep,
  type SweepResult,
  selectSweepTargets,
} from '@/engine/verify';

describe('ScopeGuard', () => {
  const scope = '*.example.com, shop.io\n!blog.example.com\n# note';
  it.each([
    ['https://api.example.com/x', 'in'],
    ['https://example.com', 'out'],
    ['https://blog.example.com', 'out'],
    ['https://shop.io:8443', 'in'],
    ['https://evilexample.com', 'out'],
    ['https://example.com.evil.net', 'out'],
  ])('%s is %s', (url, verdict) => {
    expect(checkProgramScope(scope, url)).toBe(verdict);
  });

  it('is unset without entries', () => {
    expect(checkProgramScope('  \n', 'https://a.test')).toBe('unset');
  });
});

describe('access sweep', () => {
  const get = (path: string, method = 'GET'): RepeaterSuggestion => ({
    id: `${method}|${path}`,
    category: 'extracted',
    label: path,
    sourceBadge: 'API',
    method,
    path,
  });

  it('never picks writes, placeholders or state-changing GETs', () => {
    const targets = selectSweepTargets([
      get('/api/me'),
      get('/api/logout'),
      get('/api/items/{id}'),
      get('/api/account/delete'),
      get('/api/orders', 'POST'),
    ]);
    expect(targets).toEqual(['/api/me']);
  });

  it('flags an endpoint that answers without authentication', async () => {
    const results: SweepResult[] = [];
    await runAuthzSweep({
      origin: 'https://a.test',
      paths: ['/open', '/closed'],
      headers: {},
      secondToken: '',
      send: async (req) => {
        const status = req.url === '/closed' && !req.includeCredentials ? 401 : 200;
        return {
          ok: true,
          status,
          statusText: '',
          durationMs: 0,
          headers: {},
          body: '{"email":"x"}',
          truncated: false,
        };
      },
      onResult: (r) => results.push(r),
    });
    expect(results.map((r) => [r.path, r.assessment.verdict])).toEqual([
      ['/open', 'potential-bola'],
      ['/closed', 'protected'],
    ]);
  });
});
