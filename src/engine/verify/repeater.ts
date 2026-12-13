import type { DiscoveryFilesRecord } from '@/engine/audit';
import type { EndpointHit, InjectionParamCandidate, RouteHit } from '@/engine/intel';
import type { ObservedApiEvent } from '@/engine/runtime';

export const MAX_REPEATER_BODY_CHARS = 200_000;
export const REPEATER_TIMEOUT_MS = 10_000;

export interface RepeaterRequest {
  /** Enabled site origin; target URL must strictly match this origin. */
  allowedOrigin: string;
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: string;
  includeCredentials?: boolean;
}

export interface RepeaterResponse {
  ok: boolean;
  status: number;
  statusText: string;
  durationMs: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
  error?: string;
}

export interface JsonKeyDiff {
  key: string;
  change: 'added' | 'removed' | 'changed';
  before?: string;
  after?: string;
}

export interface ResponseDiffResult {
  statusChanged: boolean;
  origStatus: number;
  modStatus: number;
  headerDiffs: Array<{ header: string; before: string | null; after: string | null }>;
  jsonKeyDiffs: JsonKeyDiff[];
  bodyChanged: boolean;
  addedLines: string[];
  removedLines: string[];
}

/**
 * Strictly enforce that Mini Repeater requests stay within the user-enabled site's origin.
 * Prevents using the extension as an arbitrary third-party request proxy.
 */
export function validateRepeaterUrl(
  targetUrl: string,
  allowedOrigin: string,
): { ok: true; url: string } | { ok: false; reason: string } {
  let allowed: URL;
  let target: URL;
  try {
    allowed = new URL(allowedOrigin);
    target = new URL(targetUrl, allowedOrigin);
  } catch {
    return { ok: false, reason: 'Invalid target URL.' };
  }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') {
    return { ok: false, reason: 'Only http:// and https:// URLs are permitted.' };
  }
  if (target.origin !== allowed.origin) {
    return {
      ok: false,
      reason: `Blocked cross-origin replay (${target.origin}). Repeater is restricted to ${allowed.origin}.`,
    };
  }
  return { ok: true, url: target.href };
}

/** Execute one user-triggered HTTP request scoped to the enabled origin. */
export async function sendRepeaterRequest(
  req: RepeaterRequest,
  fetchImpl: typeof fetch = fetch,
): Promise<RepeaterResponse> {
  const check = validateRepeaterUrl(req.url, req.allowedOrigin);
  if (!check.ok) {
    return {
      ok: false,
      status: 0,
      statusText: 'Blocked',
      durationMs: 0,
      headers: {},
      body: '',
      truncated: false,
      error: check.reason,
    };
  }

  const method = (req.method || 'GET').toUpperCase();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REPEATER_TIMEOUT_MS);
  const started = Date.now();

  try {
    const canHaveBody = method !== 'GET' && method !== 'HEAD';
    const res = await fetchImpl(check.url, {
      method,
      headers: req.headers,
      credentials: req.includeCredentials ? 'include' : 'omit',
      ...(canHaveBody && req.body ? { body: req.body } : {}),
      signal: controller.signal,
    });
    const rawText = await res.text();
    const truncated = rawText.length > MAX_REPEATER_BODY_CHARS;
    const body = truncated ? rawText.slice(0, MAX_REPEATER_BODY_CHARS) : rawText;
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    return {
      ok: true,
      status: res.status,
      statusText: res.statusText || String(res.status),
      durationMs: Math.max(0, Date.now() - started),
      headers,
      body,
      truncated,
    };
  } catch (error) {
    return {
      ok: false,
      status: 0,
      statusText: 'Error',
      durationMs: Math.max(0, Date.now() - started),
      headers: {},
      body: '',
      truncated: false,
      error: error instanceof Error ? error.message : 'Request failed',
    };
  } finally {
    clearTimeout(timer);
  }
}

function tryParseJsonObject(text: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/** Compare baseline vs modified responses (status, headers, JSON keys, and line diffs). */
export function diffRepeaterResponses(
  baseline: RepeaterResponse,
  modified: RepeaterResponse,
): ResponseDiffResult {
  const allHeaders = new Set([...Object.keys(baseline.headers), ...Object.keys(modified.headers)]);
  const headerDiffs: Array<{ header: string; before: string | null; after: string | null }> = [];
  for (const h of [...allHeaders].sort()) {
    const b = baseline.headers[h] ?? null;
    const m = modified.headers[h] ?? null;
    if (b !== m) headerDiffs.push({ header: h, before: b, after: m });
  }

  const jsonKeyDiffs: JsonKeyDiff[] = [];
  const bJson = tryParseJsonObject(baseline.body);
  const mJson = tryParseJsonObject(modified.body);
  if (bJson && mJson) {
    const keys = new Set([...Object.keys(bJson), ...Object.keys(mJson)]);
    for (const k of [...keys].sort()) {
      const hasB = k in bJson;
      const hasM = k in mJson;
      if (!hasB && hasM) {
        jsonKeyDiffs.push({
          key: k,
          change: 'added',
          after: JSON.stringify(mJson[k]).slice(0, 120),
        });
      } else if (hasB && !hasM) {
        jsonKeyDiffs.push({
          key: k,
          change: 'removed',
          before: JSON.stringify(bJson[k]).slice(0, 120),
        });
      } else {
        const bv = JSON.stringify(bJson[k]);
        const mv = JSON.stringify(mJson[k]);
        if (bv !== mv) {
          jsonKeyDiffs.push({
            key: k,
            change: 'changed',
            before: bv.slice(0, 120),
            after: mv.slice(0, 120),
          });
        }
      }
    }
  }

  const bLines = baseline.body.split(/\r?\n/);
  const mLines = modified.body.split(/\r?\n/);
  const bSet = new Set(bLines);
  const mSet = new Set(mLines);
  const addedLines = mLines.filter((l) => l.trim() && !bSet.has(l)).slice(0, 40);
  const removedLines = bLines.filter((l) => l.trim() && !mSet.has(l)).slice(0, 40);

  return {
    statusChanged: baseline.status !== modified.status,
    origStatus: baseline.status,
    modStatus: modified.status,
    headerDiffs,
    jsonKeyDiffs,
    bodyChanged: baseline.body !== modified.body,
    addedLines,
    removedLines,
  };
}

export type RepeaterSuggestionCategory = 'extracted' | 'parameterized' | 'wordlist' | 'preset';

export interface RepeaterSuggestion {
  id: string;
  category: RepeaterSuggestionCategory;
  label: string;
  sourceBadge: string;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
  /** When true, applying this preset preserves the user's current path instead of overwriting it. */
  keepCurrentPath?: boolean;
}

const GRAPHQL_INTROSPECTION_BODY = JSON.stringify(
  {
    query: 'query IntrospectionCheck { __schema { queryType { name } mutationType { name } } }',
  },
  null,
  2,
);

/**
 * Build context-aware Combobox suggestions for the Mini Repeater across 3 categories:
 * 1. Extracted endpoints, routes, live APIs & discovery files (`robots.txt`/`sitemap.xml`)
 * 2. Parameterized IDOR / SSRF / Open Redirect candidates with benign canary values
 * 3. 1-click non-destructive Security Test Presets (GraphQL, Host Header, 403 Headers, CORS, Discovery)
 */
export function buildRepeaterSuggestions(input: {
  origin: string;
  endpoints: readonly EndpointHit[];
  routes?: readonly RouteHit[];
  runtimeApi?: readonly ObservedApiEvent[];
  discovery?: DiscoveryFilesRecord;
  injectionCandidates?: readonly InjectionParamCandidate[];
  wordlistPaths?: readonly string[];
}): RepeaterSuggestion[] {
  const items: RepeaterSuggestion[] = [];
  const seen = new Set<string>();

  const pushExtracted = (method: string, rawPath: string, sourceBadge: string) => {
    let path = rawPath.trim();
    if (!path) return;
    if (/^https?:\/\//i.test(path)) {
      try {
        const u = new URL(path);
        if (u.origin !== new URL(input.origin).origin) return;
        path = `${u.pathname}${u.search}`;
      } catch {
        return;
      }
    }
    if (!path.startsWith('/')) path = `/${path}`;
    const key = `ext|${method}|${path}`;
    if (seen.has(key)) return;
    seen.add(key);
    items.push({
      id: key,
      category: 'extracted',
      label: path,
      sourceBadge,
      method,
      path,
    });
  };

  for (const ev of (input.runtimeApi ?? []).slice(0, 20)) {
    pushExtracted(ev.method, ev.path, 'LIVE');
  }
  for (const ep of input.endpoints.slice(0, 30)) {
    pushExtracted(ep.methods[0] ?? 'GET', ep.value, ep.category.toUpperCase());
  }
  for (const rt of (input.routes ?? []).slice(0, 15)) {
    pushExtracted('GET', rt.path, 'ROUTE');
  }
  for (const p of (input.discovery?.robots.disallow ?? []).slice(0, 10)) {
    pushExtracted('GET', p, 'ROBOTS');
  }
  for (const u of (input.discovery?.sitemap.urls ?? []).slice(0, 10)) {
    pushExtracted('GET', u, 'SITEMAP');
  }

  for (const cand of (input.injectionCandidates ?? []).slice(0, 20)) {
    items.push({
      id: `param|${cand.id}`,
      category: 'parameterized',
      label: `${cand.canaryPath}`,
      sourceBadge: cand.kind.toUpperCase(),
      method: cand.method,
      path: cand.canaryPath,
    });
  }

  for (const wp of (input.wordlistPaths ?? []).slice(0, 20)) {
    if (seen.has(`ext|GET|${wp}`)) continue;
    items.push({
      id: `wl|${wp}`,
      category: 'wordlist',
      label: wp,
      sourceBadge: 'WORDLIST',
      method: 'GET',
      path: wp,
    });
  }

  const presets: RepeaterSuggestion[] = [
    {
      id: 'preset|graphql-introspection',
      category: 'preset',
      label: 'GraphQL Introspection Schema Query (/graphql)',
      sourceBadge: 'PRESET',
      method: 'POST',
      path: '/graphql',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: GRAPHQL_INTROSPECTION_BODY,
    },
    {
      id: 'preset|host-header-canary',
      category: 'preset',
      label: 'Host Header Poisoning / Canary Reflection',
      sourceBadge: 'PRESET',
      method: 'GET',
      path: '/',
      keepCurrentPath: true,
      headers: { Accept: 'application/json', 'X-Forwarded-Host': 'mhcanary.example' },
    },
    {
      id: 'preset|403-header-check',
      category: 'preset',
      label: '403 / Access Control Header Check',
      sourceBadge: 'PRESET',
      method: 'GET',
      path: '/admin',
      keepCurrentPath: true,
      headers: {
        Accept: 'application/json',
        'X-Original-URL': '/admin',
        'X-Forwarded-For': '127.0.0.1',
      },
    },
    {
      id: 'preset|cors-origin-check',
      category: 'preset',
      label: 'CORS Origin Reflection Check',
      sourceBadge: 'PRESET',
      method: 'GET',
      path: '/',
      keepCurrentPath: true,
      headers: { Accept: 'application/json', Origin: 'https://mhcanary.example' },
    },
    {
      id: 'preset|discovery-robots',
      category: 'preset',
      label: '/robots.txt (Discovery File)',
      sourceBadge: 'DISCOVERY',
      method: 'GET',
      path: '/robots.txt',
      headers: { Accept: 'text/plain' },
    },
    {
      id: 'preset|discovery-sitemap',
      category: 'preset',
      label: '/sitemap.xml (Discovery File)',
      sourceBadge: 'DISCOVERY',
      method: 'GET',
      path: '/sitemap.xml',
      headers: { Accept: 'application/xml' },
    },
    {
      id: 'preset|discovery-security-txt',
      category: 'preset',
      label: '/.well-known/security.txt',
      sourceBadge: 'DISCOVERY',
      method: 'GET',
      path: '/.well-known/security.txt',
      headers: { Accept: 'text/plain' },
    },
    {
      id: 'preset|discovery-openid',
      category: 'preset',
      label: '/.well-known/openid-configuration',
      sourceBadge: 'DISCOVERY',
      method: 'GET',
      path: '/.well-known/openid-configuration',
      headers: { Accept: 'application/json' },
    },
  ];

  return [...items, ...presets];
}

const AUTH_HEADER_STRIP_RE =
  /^(?:authorization|cookie|x-api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|api-key|apikey)$/i;

/** Strip all authentication & CSRF headers for 1-click Unauthenticated BOLA testing. */
export function stripAuthHeaders(headers: Record<string, string>): Record<string, string> {
  const cleaned: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (!AUTH_HEADER_STRIP_RE.test(k.trim())) cleaned[k] = v;
  }
  return cleaned;
}

/**
 * Apply a user-supplied second test account credential for two-session BOLA/IDOR comparison.
 * Accepts a bearer/API token by default, or a raw session Cookie header when prefixed with
 * "Cookie: " (e.g. "Cookie: sessionid=abc123") — many apps key authz off the session cookie,
 * not an Authorization header, so token-only replay missed those.
 */
export function applySecondSessionToken(
  headers: Record<string, string>,
  token: string,
): Record<string, string> {
  const next = stripAuthHeaders(headers);
  const trimmed = token.trim();
  if (!trimmed) return next;
  const cookieValue = /^cookie:\s*(.+)$/i.exec(trimmed)?.[1];
  if (cookieValue) {
    next.Cookie = cookieValue;
    return next;
  }
  next.Authorization = /^(?:Bearer|Token|Basic)\s+/i.test(trimmed) ? trimmed : `Bearer ${trimmed}`;
  return next;
}

export interface BolaAssessment {
  mode: 'unauthenticated' | 'second-session';
  verdict: 'potential-bola' | 'protected' | 'inconclusive';
  summary: string;
  baselineStatus: number;
  probeStatus: number;
  sharedJsonKeys: string[];
}

/**
 * Compare an authenticated baseline response against an unauthenticated or second-session
 * probe response to highlight potential BOLA / Broken Access Control.
 */
export function assessBolaComparison(
  baseline: RepeaterResponse,
  probe: RepeaterResponse,
  mode: 'unauthenticated' | 'second-session',
): BolaAssessment {
  const bOk = baseline.status >= 200 && baseline.status < 300;
  const pOk = probe.status >= 200 && probe.status < 300;
  const bJson = tryParseJsonObject(baseline.body);
  const pJson = tryParseJsonObject(probe.body);
  const sharedJsonKeys =
    bJson && pJson
      ? Object.keys(bJson)
          .filter((k) => k in pJson)
          .sort()
      : [];

  if (probe.status === 401 || probe.status === 403) {
    return {
      mode,
      verdict: 'protected',
      summary: `Protected: ${mode === 'unauthenticated' ? 'Unauthenticated' : 'Second-session'} request was rejected with HTTP ${probe.status}.`,
      baselineStatus: baseline.status,
      probeStatus: probe.status,
      sharedJsonKeys,
    };
  }

  if (
    bOk &&
    pOk &&
    (sharedJsonKeys.length > 0 || (probe.body.trim().length > 0 && probe.body === baseline.body))
  ) {
    return {
      mode,
      verdict: 'potential-bola',
      summary:
        mode === 'unauthenticated'
          ? `Potential Broken Access Control: Unauthenticated request returned HTTP ${probe.status} with ${sharedJsonKeys.length > 0 ? `${sharedJsonKeys.length} matching JSON keys` : 'matching response body'}.`
          : `Potential BOLA / IDOR: Second-session request returned HTTP ${probe.status} with ${sharedJsonKeys.length > 0 ? `${sharedJsonKeys.length} matching JSON keys` : 'matching response body'}.`,
      baselineStatus: baseline.status,
      probeStatus: probe.status,
      sharedJsonKeys,
    };
  }

  return {
    mode,
    verdict: 'inconclusive',
    summary: `Baseline HTTP ${baseline.status} vs ${mode} HTTP ${probe.status}. Review response diff manually.`,
    baselineStatus: baseline.status,
    probeStatus: probe.status,
    sharedJsonKeys,
  };
}

/**
 * declarativeNetRequest session rule that overrides the "Cookie" header for one exact URL.
 * Chrome's fetch() silently drops a user-set Cookie header (a forbidden header name), so a
 * second-session cookie from the AuthZ Replayer must be injected this way instead.
 */
export interface CookieOverrideRule {
  id: number;
  priority: 1;
  condition: { urlFilter: string; resourceTypes: ['xmlhttprequest'] };
  action: {
    type: 'modifyHeaders';
    requestHeaders: [{ header: 'Cookie'; operation: 'set'; value: string }];
  };
}

/** Build a rule scoped to exactly `url` (anchored both ends) so the cookie never leaks elsewhere. */
export function buildCookieOverrideRule(
  url: string,
  cookie: string,
  ruleId: number,
): CookieOverrideRule {
  return {
    id: ruleId,
    priority: 1,
    condition: { urlFilter: `|${url}|`, resourceTypes: ['xmlhttprequest'] },
    action: {
      type: 'modifyHeaders',
      requestHeaders: [{ header: 'Cookie', operation: 'set', value: cookie }],
    },
  };
}

/** Remove any Cookie header before the real fetch, since the DNR rule supplies it instead. */
export function stripCookieHeader(headers: Record<string, string>): Record<string, string> {
  const next = { ...headers };
  delete next.Cookie;
  delete next.cookie;
  return next;
}

export const MAX_SWEEP_TARGETS = 25;
/** GET endpoints that look like they change state are never replayed automatically. */
const STATE_CHANGING_PATH =
  /log-?out|sign-?out|delete|remove|destroy|revoke|unsubscribe|cancel|disable|deactivate|reset/i;

/** Extracted GET endpoints that are safe to replay without the user choosing each one. */
export function selectSweepTargets(suggestions: readonly RepeaterSuggestion[]): string[] {
  const paths = suggestions
    .filter((s) => s.category === 'extracted' && s.method === 'GET')
    .map((s) => s.path)
    .filter((path) => !path.includes('{') && !path.includes('/:'))
    .filter((path) => !STATE_CHANGING_PATH.test(path));
  return [...new Set(paths)].slice(0, MAX_SWEEP_TARGETS);
}

export interface SweepResult {
  path: string;
  assessment: BolaAssessment;
}

/**
 * Replay each path with the user's cookies, then without any authentication (and with the
 * second test account's token when given). One request at a time. Only paths whose
 * authenticated baseline succeeds are compared.
 */
export async function runAuthzSweep(input: {
  origin: string;
  paths: readonly string[];
  headers: Record<string, string>;
  secondToken: string;
  send: (request: RepeaterRequest) => Promise<RepeaterResponse>;
  onResult: (result: SweepResult) => void;
}): Promise<void> {
  const request = (url: string, headers: Record<string, string>, includeCredentials: boolean) =>
    input.send({
      allowedOrigin: input.origin,
      url,
      method: 'GET',
      headers,
      includeCredentials,
    });
  for (const path of input.paths) {
    const baseline = await request(path, input.headers, true);
    if (baseline.status < 200 || baseline.status >= 300) continue;
    const unauth = await request(path, stripAuthHeaders(input.headers), false);
    input.onResult({
      path,
      assessment: assessBolaComparison(baseline, unauth, 'unauthenticated'),
    });
    if (!input.secondToken.trim()) continue;
    const second = await request(
      path,
      applySecondSessionToken(input.headers, input.secondToken),
      false,
    );
    input.onResult({
      path,
      assessment: assessBolaComparison(baseline, second, 'second-session'),
    });
  }
}
