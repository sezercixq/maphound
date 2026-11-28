import type { AuditRecord } from '@/core/db';
import type { EndpointHit } from '@/engine/intel';
import type { ObservedApiEvent } from '@/engine/runtime';
import type { TriageRecord } from '@/engine/workspace';

function yamlEscape(value: string): string {
  return JSON.stringify(value.replace(/\r?\n/g, ' ').trim());
}

/**
 * Generate a strictly passive, non-destructive `nuclei-template.yaml` verification draft
 * from discovered public paths, missing security headers, and confirmed triage items.
 * Never emits injection payloads or destructive requests.
 */
export function buildNucleiTemplateYaml(input: {
  origin: string;
  endpoints: readonly EndpointHit[];
  audits?: readonly AuditRecord[];
  confirmedTriage?: readonly TriageRecord[];
  generator: string;
}): string {
  let hostSlug = 'target';
  try {
    hostSlug = new URL(input.origin).hostname.replace(/[^a-z0-9-]+/gi, '-').toLowerCase();
  } catch {
    // keep default
  }

  const paths = new Set<string>(['/']);
  for (const ep of input.endpoints) {
    if (ep.value.startsWith('/') && !ep.value.includes('{') && paths.size < 12) {
      paths.add(ep.value);
    }
  }

  const missingHeaders = new Set<string>();
  for (const audit of input.audits ?? []) {
    for (const entry of audit.matrix) {
      if (entry.status === 'missing') missingHeaders.add(entry.header.toLowerCase());
    }
  }

  const confirmedCount = (input.confirmedTriage ?? []).filter(
    (r) => r.status === 'confirmed',
  ).length;

  const lines: string[] = [
    `id: maphound-passive-${hostSlug}`,
    '',
    'info:',
    `  name: ${yamlEscape(`MapHound Passive Surface Check — ${input.origin}`)}`,
    `  author: ${yamlEscape(input.generator)}`,
    '  severity: info',
    `  description: ${yamlEscape(`Non-destructive passive verification template generated from ${paths.size} observed routes and ${confirmedCount} confirmed findings.`)}`,
    '  tags: maphound,passive,surface,headers',
    '',
    'http:',
    '  - method: GET',
    '    path:',
  ];

  for (const p of paths) {
    lines.push(`      - "{{BaseURL}}${p}"`);
  }

  lines.push(
    '    stop-at-first-match: false',
    '    matchers-condition: and',
    '    matchers:',
    '      - type: status',
    '        status:',
    '          - 200',
  );

  if (missingHeaders.size > 0) {
    lines.push(
      '      - type: word',
      '        part: header',
      '        negative: true',
      '        condition: or',
      '        words:',
    );
    for (const h of [...missingHeaders].slice(0, 5)) {
      lines.push(`          - ${yamlEscape(`${h}:`)}`);
    }
  }

  lines.push('');
  return lines.join('\n');
}

export interface HarEntry {
  startedDateTime: string;
  time: number;
  request: {
    method: string;
    url: string;
    httpVersion: string;
    headers: Array<{ name: string; value: string }>;
    queryString: Array<{ name: string; value: string }>;
    cookies: never[];
    headersSize: number;
    bodySize: number;
    postData?: { mimeType: string; text: string };
  };
  response: {
    status: number;
    statusText: string;
    httpVersion: string;
    headers: Array<{ name: string; value: string }>;
    cookies: never[];
    content: { size: number; mimeType: string; text?: string };
    redirectURL: string;
    headersSize: number;
    bodySize: number;
  };
  cache: Record<string, never>;
  timings: { send: number; wait: number; receive: number };
  comment?: string;
}

export interface HarLog {
  log: {
    version: '1.2';
    creator: { name: 'MapHound'; version: string };
    entries: HarEntry[];
  };
}

/**
 * Export passively observed API traffic and extracted static endpoints as a standard
 * HTTP Archive 1.2 (`session.har`) file for direct import into Burp Suite or OWASP ZAP.
 * Authentication header values are always redacted (`<REDACTED>`).
 */
export function buildSessionHar(input: {
  origin: string;
  endpoints: readonly EndpointHit[];
  observedApi?: readonly ObservedApiEvent[];
  version: string;
  exportedAt?: string;
}): HarLog {
  const timestamp = input.exportedAt ?? new Date().toISOString();
  const entries: HarEntry[] = [];
  const seen = new Set<string>();

  const toAbsolute = (pathOrUrl: string): string | null => {
    try {
      const u = new URL(pathOrUrl, input.origin);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
      return u.href;
    } catch {
      return null;
    }
  };

  for (const ev of input.observedApi ?? []) {
    const abs = toAbsolute(ev.path);
    if (!abs) continue;
    const key = `${ev.method}|${abs}`;
    seen.add(key);

    const reqBody =
      ev.requestKeys.length > 0
        ? JSON.stringify(Object.fromEntries(ev.requestKeys.map((k) => [k, ''])), null, 2)
        : undefined;
    const resBody =
      ev.responseKeys.length > 0
        ? JSON.stringify(Object.fromEntries(ev.responseKeys.map((k) => [k, ''])), null, 2)
        : '';

    entries.push({
      startedDateTime: new Date(ev.lastSeen || Date.now()).toISOString(),
      time: 1,
      request: {
        method: ev.method,
        url: abs,
        httpVersion: 'HTTP/1.1',
        headers: ev.authHeaders.map((name) => ({ name, value: '<REDACTED>' })),
        queryString: [],
        cookies: [],
        headersSize: -1,
        bodySize: reqBody ? reqBody.length : 0,
        ...(reqBody ? { postData: { mimeType: 'application/json', text: reqBody } } : {}),
      },
      response: {
        status: ev.status || 200,
        statusText: ev.status >= 400 ? 'Error' : 'OK',
        httpVersion: 'HTTP/1.1',
        headers: [{ name: 'content-type', value: 'application/json' }],
        cookies: [],
        content: {
          size: resBody.length,
          mimeType: 'application/json',
          ...(resBody ? { text: resBody } : {}),
        },
        redirectURL: '',
        headersSize: -1,
        bodySize: resBody.length,
      },
      cache: {},
      timings: { send: 0, wait: 1, receive: 0 },
      comment: ev.graphql?.operationName
        ? `Live Observed GraphQL ${ev.graphql.operationType}: ${ev.graphql.operationName}`
        : 'Live Observed API traffic',
    });
  }

  for (const ep of input.endpoints) {
    if (entries.length >= 250) break;
    const abs = toAbsolute(ep.value);
    if (!abs) continue;
    const method = ep.methods[0] ?? 'GET';
    const key = `${method}|${abs}`;
    if (seen.has(key)) continue;
    seen.add(key);

    entries.push({
      startedDateTime: timestamp,
      time: 0,
      request: {
        method,
        url: abs,
        httpVersion: 'HTTP/1.1',
        headers: [],
        queryString: [],
        cookies: [],
        headersSize: -1,
        bodySize: 0,
      },
      response: {
        status: 0,
        statusText: 'Discovered Static Endpoint',
        httpVersion: 'HTTP/1.1',
        headers: [],
        cookies: [],
        content: { size: 0, mimeType: 'application/json' },
        redirectURL: '',
        headersSize: -1,
        bodySize: 0,
      },
      cache: {},
      timings: { send: 0, wait: 0, receive: 0 },
      comment: `Static endpoint (${ep.category})`,
    });
  }

  return {
    log: {
      version: '1.2',
      creator: { name: 'MapHound', version: input.version || '0.9.0' },
      entries,
    },
  };
}

export function sessionHarJson(input: {
  origin: string;
  endpoints: readonly EndpointHit[];
  observedApi?: readonly ObservedApiEvent[];
  version: string;
  exportedAt?: string;
}): string {
  return `${JSON.stringify(buildSessionHar(input), null, 2)}\n`;
}
