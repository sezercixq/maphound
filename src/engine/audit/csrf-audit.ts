import type { AuditRecord } from '@/core/db';
import type { ObservedApiEvent } from '@/engine/runtime';
import type { AuditFinding } from './types';

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const CSRF_HEADER_RE = /csrf|xsrf/i;
const CSRF_KEY_RE = /^(?:_?csrf|_?xsrf|csrf_?token|xsrf_?token|authenticity_token)$/i;

export interface CsrfCandidate {
  id: string;
  method: string;
  path: string;
  origin: string;
  weakCookies: string[];
  reason: string;
  confidence: 'high' | 'medium';
}

/**
 * Correlate live observed state-changing requests (`POST`/`PUT`/`PATCH`/`DELETE`) with active
 * page cookie `SameSite` flags (`SameSite=None` or missing `SameSite`) and absence of CSRF
 * headers/body tokens to identify Verified CSRF Candidates.
 */
export function auditCsrfCandidates(
  runtimeApi: readonly ObservedApiEvent[],
  audits: readonly AuditRecord[],
): { candidates: CsrfCandidate[]; findings: AuditFinding[] } {
  const weakCookies = new Set<string>();
  for (const audit of audits) {
    for (const f of audit.findings) {
      if (
        f.category === 'cookie' &&
        (f.ruleId === 'cookie-samesite-none-insecure' ||
          f.ruleId === 'cookie-missing-samesite' ||
          /samesite/i.test(f.title))
      ) {
        weakCookies.add(f.subject);
      }
    }
  }

  const candidates: CsrfCandidate[] = [];
  const findings: AuditFinding[] = [];
  const seen = new Set<string>();

  for (const ev of runtimeApi) {
    if (!STATE_CHANGING_METHODS.has(ev.method)) continue;
    const hasCsrfHeader = ev.authHeaders.some((h) => CSRF_HEADER_RE.test(h));
    const hasBearerHeader = ev.authHeaders.some((h) => /^authorization$/i.test(h));
    const hasCsrfBodyKey = ev.requestKeys.some((k) => CSRF_KEY_RE.test(k));
    if (hasCsrfHeader || hasCsrfBodyKey) continue;

    // If the request relies solely on cookies (no Authorization header) and weak SameSite cookies exist
    const hasWeakCookies = weakCookies.size > 0;
    if (!hasWeakCookies && hasBearerHeader) continue;

    const key = `${ev.method}|${ev.path}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const cookieList = [...weakCookies].slice(0, 5);
    const confidence: 'high' | 'medium' = hasWeakCookies && !hasBearerHeader ? 'high' : 'medium';
    const reason = hasWeakCookies
      ? `${ev.method} ${ev.path} lacks X-CSRF-Token/body CSRF field while cookies (${cookieList.join(', ')}) omit strict SameSite protection.`
      : `${ev.method} ${ev.path} observed without an explicit X-CSRF-Token header or CSRF body parameter.`;

    candidates.push({
      id: `csrf|${ev.method}|${ev.path}`,
      method: ev.method,
      path: ev.path,
      origin: ev.origin,
      weakCookies: cookieList,
      reason,
      confidence,
    });

    findings.push({
      id: `csrf:candidate:${ev.method}:${ev.path}`,
      category: 'cookie',
      ruleId: 'csrf-verified-candidate',
      title: `Verified CSRF Candidate: ${ev.method} ${ev.path}`,
      severity: confidence === 'high' ? 'high' : 'medium',
      confidence,
      subject: `${ev.method} ${ev.path}`,
      detail: reason,
      recommendation:
        'Enforce SameSite=Lax/Strict on session cookies and require a server-validated anti-CSRF token (e.g. X-CSRF-Token) on all state-changing endpoints.',
    });
  }

  return { candidates, findings };
}

/**
 * Generate a defensive CSRF remediation & verification checklist snippet for a candidate endpoint
 * (never emits an auto-submitting cross-origin exploit form).
 */
export function generateCsrfRemediationSnippet(candidate: CsrfCandidate): string {
  return [
    `# CSRF Protection Fix & Verification — ${candidate.method} ${candidate.path}`,
    '',
    '## 1. Harden Session Cookie Attributes',
    '```http',
    'Set-Cookie: session_id=<opaque>; Path=/; HttpOnly; Secure; SameSite=Lax',
    '```',
    '',
    '## 2. Require Anti-CSRF Token Validation Server-Side',
    '```ts',
    `// Middleware for ${candidate.method} ${candidate.path}`,
    'export function verifyCsrf(req: Request) {',
    "  const headerToken = req.headers.get('x-csrf-token');",
    '  const sessionToken = getSessionCsrfToken(req);',
    '  if (!headerToken || !timingSafeEqual(headerToken, sessionToken)) {',
    '    return new Response("Invalid CSRF token", { status: 403 });',
    '  }',
    '}',
    '```',
    '',
    '## 3. Safe Verification Checklist',
    `- Confirm \`${candidate.method} ${candidate.origin}${candidate.path}\` rejects requests missing \`X-CSRF-Token\` or carrying a cross-site \`Origin\` header.`,
    candidate.weakCookies.length > 0
      ? `- Verify cookies (${candidate.weakCookies.join(', ')}) are updated to \`SameSite=Lax\` or \`SameSite=Strict\`.`
      : '- Verify all authentication cookies carry `SameSite=Lax` or `SameSite=Strict`.',
    '',
  ].join('\n');
}
