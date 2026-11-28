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
