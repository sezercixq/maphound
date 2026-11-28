import type { ObservedApiEvent } from '@/engine/runtime';
import type { EndpointHit, RouteHit } from './types';

export type InjectionCandidateKind = 'open-redirect' | 'ssrf' | 'host-header' | 'idor';

export interface InjectionParamCandidate {
  id: string;
  param: string;
  kind: InjectionCandidateKind;
  path: string;
  method: string;
  source: 'endpoint' | 'route' | 'runtime';
  confidence: 'high' | 'medium' | 'low';
  /** Suggested benign canary URL/path for safe Mini Repeater verification. */
  canaryPath: string;
}

const REDIRECT_PARAMS = new Set([
  'next',
  'redirect',
  'redirect_uri',
  'redirecturl',
  'return',
  'returnto',
  'return_url',
  'dest',
  'destination',
  'continue',
  'goto',
  'target',
]);

const SSRF_PARAMS = new Set([
  'url',
  'uri',
  'webhook',
  'callback',
  'callback_url',
  'fetch',
  'endpoint',
  'proxy',
  'image_url',
  'avatar_url',
  'feed',
]);

const HOST_PARAMS = new Set(['host', 'domain', 'origin', 'subdomain', 'tenant']);

const IDOR_PARAMS = new Set([
  'id',
  'userid',
  'user_id',
  'accountid',
  'account_id',
  'orderid',
  'order_id',
  'orgid',
  'org_id',
  'invoiceid',
  'invoice_id',
  'profileid',
]);

function classifyParam(rawName: string): InjectionCandidateKind | null {
  const lower = rawName.trim().toLowerCase();
  if (REDIRECT_PARAMS.has(lower)) return 'open-redirect';
  if (SSRF_PARAMS.has(lower)) return 'ssrf';
  if (HOST_PARAMS.has(lower)) return 'host-header';
  if (IDOR_PARAMS.has(lower)) return 'idor';
  return null;
}

function buildCanaryPath(path: string, param: string, kind: InjectionCandidateKind): string {
  const basePath = path.split('?')[0] ?? '/';
  if (kind === 'idor') {
    if (basePath.includes(`{${param}}`)) return basePath.replace(`{${param}}`, '2');
    if (basePath.includes(`:${param}`)) return basePath.replace(`:${param}`, '2');
    return `${basePath}?${encodeURIComponent(param)}=2`;
  }
  const canaryVal = kind === 'host-header' ? 'mhcanary.example' : 'https://mhcanary.example/verify';
  return `${basePath}?${encodeURIComponent(param)}=${encodeURIComponent(canaryVal)}`;
}

/**
 * Passively extract SSRF, Open Redirect, Host Header, and IDOR parameter candidates from
 * discovered endpoints, frontend routes, and observed live runtime API traffic.
 */
export function extractInjectionSurface(input: {
  endpoints: readonly EndpointHit[];
  routes: readonly RouteHit[];
  runtimeApi?: readonly ObservedApiEvent[];
}): InjectionParamCandidate[] {
  const out = new Map<string, InjectionParamCandidate>();

  const register = (
    param: string,
    path: string,
    method: string,
    source: InjectionParamCandidate['source'],
  ) => {
    const kind = classifyParam(param);
    if (!kind) return;
    const cleanPath = path.startsWith('/') || /^https?:\/\//i.test(path) ? path : `/${path}`;
    const id = `${kind}|${cleanPath.split('?')[0]}|${param.toLowerCase()}`;
    if (out.has(id) || out.size >= 80) return;
    out.set(id, {
      id,
      param,
      kind,
      path: cleanPath,
      method,
      source,
      confidence: source === 'runtime' ? 'high' : kind === 'idor' ? 'medium' : 'high',
      canaryPath: buildCanaryPath(cleanPath, param, kind),
    });
  };

  const scanPathParams = (
    rawPath: string,
    method: string,
    source: InjectionParamCandidate['source'],
  ) => {
    // Query parameters (?next=..., ?url=...)
    const qIdx = rawPath.indexOf('?');
    if (qIdx >= 0) {
      const qs = new URLSearchParams(rawPath.slice(qIdx + 1));
      for (const key of qs.keys()) register(key, rawPath, method, source);
    }
    // Dynamic template or router params (/users/{id}, /orders/:orderId)
    for (const m of rawPath.matchAll(/\{([A-Za-z0-9_]+)\}|:([A-Za-z0-9_]+)/g)) {
      const p = m[1] ?? m[2];
      if (p) register(p, rawPath, method, source);
    }
  };

  for (const ev of input.runtimeApi ?? []) {
    scanPathParams(ev.path, ev.method, 'runtime');
    for (const k of ev.requestKeys) {
      register(k, ev.path, ev.method, 'runtime');
    }
  }

  for (const ep of input.endpoints) {
    scanPathParams(ep.value, ep.methods[0] ?? 'GET', 'endpoint');
  }

  for (const rt of input.routes) {
    scanPathParams(rt.path, 'GET', 'route');
  }

  const kindOrder: Record<InjectionCandidateKind, number> = {
    ssrf: 4,
    'open-redirect': 3,
    'host-header': 2,
    idor: 1,
  };

  return [...out.values()].sort(
    (a, b) => kindOrder[b.kind] - kindOrder[a.kind] || a.path.localeCompare(b.path),
  );
}
