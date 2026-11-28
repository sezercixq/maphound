import type { AuditRecord, FindingRecord } from '@/core/db';
import type { SinkHit } from '@/engine/intel';

export interface LocalLlmConfig {
  enabled: boolean;
  /** Strictly `http://127.0.0.1:...` or `http://localhost:...`. Default: `http://127.0.0.1:11434`. */
  endpoint: string;
  model: string;
}

export const DEFAULT_LOCAL_LLM_CONFIG: LocalLlmConfig = {
  enabled: false,
  endpoint: 'http://127.0.0.1:11434',
  model: 'llama3.2',
};

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

/**
 * Strictly enforce that a Local LLM endpoint points ONLY to loopback (`127.0.0.1` / `localhost` / `[::1]`).
 * Never allows external cloud hosts or embedded credentials.
 */
export function validateLocalLlmUrl(
  raw: string,
): { ok: true; url: string } | { ok: false; reason: string } {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return { ok: false, reason: 'Endpoint URL is required.' };
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: 'Invalid URL format.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: 'Only http:// or https:// loopback URLs are allowed.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'Credentials in URL are not allowed.' };
  }
  if (!LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    return {
      ok: false,
      reason: `Blocked non-local host "${parsed.hostname}". Only 127.0.0.1 / localhost endpoints are permitted.`,
    };
  }
  return { ok: true, url: `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '') };
}

const RAW_SECRET_MASK_RE =
  /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g;

/** Ensure raw tokens/secrets never leak unmasked into AI context prompts. */
export function maskSensitiveText(text: string): string {
  return text.replace(RAW_SECRET_MASK_RE, (match) =>
    match.length > 10 ? `${match.slice(0, 4)}…${match.slice(-4)}` : '***',
  );
}

export interface AiContextInput {
  origin: string;
  generator: string;
  exportedAt: string;
  findings?: readonly FindingRecord[];
  sinks?: readonly SinkHit[];
  audits?: readonly AuditRecord[];
}

/**
 * Build a self-contained, automatically masked `CONTEXT_BUNDLE.md` prompt package combining
 * selected findings, code snippets, taint traces, and HTTP/CSP posture for offline or local LLM review.
 */
export function buildAiContextBundle(input: AiContextInput): string {
  const lines: string[] = [
    `# AI Security Audit Context Bundle — ${input.origin}`,
    '',
    `- **Target:** \`${input.origin}\``,
    `- **Generator:** ${input.generator}`,
    `- **Generated:** ${input.exportedAt}`,
    '- **Privacy Notice:** All detected secret values and tokens are automatically masked.',
    '',
    '## Audit Objective',
    '',
    'Analyze the client-side findings, taint flows, and HTTP security header posture below. For each high-priority item, explain the root cause, verify potential false-positive conditions, and provide a minimal defensive code patch.',
    '',
  ];

  // 1. HTTP / CSP Context
  const latestAudit = input.audits?.[0];
  if (latestAudit) {
    lines.push('## HTTP & Browser Security Context', '');
    for (const entry of latestAudit.matrix.slice(0, 10)) {
      lines.push(
        `- **${entry.header}** (${entry.status}): \`${maskSensitiveText(entry.value ?? 'missing')}\``,
      );
    }
    lines.push('');
  }

  // 2. Masked Secret Findings
  const findings = (input.findings ?? []).slice(0, 15);
  if (findings.length > 0) {
    lines.push(`## Masked Secret Findings (${findings.length})`, '');
    for (const f of findings) {
      lines.push(
        `### [${f.severity.toUpperCase()}] ${f.ruleName}`,
        `- **Location:** \`${f.file}:${f.line}\` (${f.confidence})`,
        `- **Masked Preview:** \`${f.preview}\``,
        '```js',
        maskSensitiveText(f.snippet),
        '```',
        '',
      );
    }
  }

  // 3. Static Sinks & Taint Flows
  const sinks = (input.sinks ?? []).slice(0, 20);
  if (sinks.length > 0) {
    lines.push(`## Code Hints & Taint Flows (${sinks.length})`, '');
    for (const s of sinks) {
      lines.push(
        `### [${s.level.toUpperCase()}] ${s.title} (\`${s.category}\`)`,
        `- **Location:** \`${s.location.file}:${s.location.line}\``,
      );
      if (s.trace) {
        lines.push(
          `- **Taint Flow:** \`${s.trace.sourceExpr}\` (L${s.trace.sourceLine}) -> L${s.trace.sinkLine}`,
        );
      }
      lines.push('```js', maskSensitiveText(s.snippet), '```', '');
    }
  }

  return lines.join('\n');
}

export interface LocalLlmResponse {
  ok: boolean;
  answer?: string;
  error?: string;
}

/**
 * Send a masked finding context bundle to a user-configured, strictly local LLM server
 * (Ollama `/api/generate` or OpenAI-compatible `/v1/chat/completions` on `127.0.0.1` / `localhost`).
 */
export async function queryLocalLlm(
  config: LocalLlmConfig,
  contextMarkdown: string,
  fetchImpl: typeof fetch = fetch,
): Promise<LocalLlmResponse> {
  if (!config.enabled) {
    return { ok: false, error: 'Local LLM bridge is disabled.' };
  }
  const validated = validateLocalLlmUrl(config.endpoint);
  if (!validated.ok) return { ok: false, error: validated.reason };

  const maskedPrompt = maskSensitiveText(contextMarkdown).slice(0, 12_000);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30_000);

  try {
    const isOpenAiCompat = validated.url.includes('/v1');
    const targetUrl = isOpenAiCompat
      ? validated.url.endsWith('/chat/completions')
        ? validated.url
        : `${validated.url}/chat/completions`
      : `${validated.url}/api/generate`;

    const body = isOpenAiCompat
      ? JSON.stringify({
          model: config.model || 'local-model',
          messages: [
            {
              role: 'system',
              content:
                'You are a defensive application security engineer. Provide concise root-cause analysis and a safe remediation patch.',
            },
            { role: 'user', content: maskedPrompt },
          ],
          temperature: 0.2,
        })
      : JSON.stringify({
          model: config.model || 'llama3.2',
          prompt: `You are a defensive application security engineer. Explain the root cause and provide a concise safe patch:\n\n${maskedPrompt}`,
          stream: false,
        });

    const res = await fetchImpl(targetUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
      signal: controller.signal,
    });
    if (!res.ok) {
      return { ok: false, error: `Local LLM returned HTTP ${res.status}` };
    }
    const json = (await res.json()) as {
      response?: string;
      choices?: Array<{ message?: { content?: string } }>;
    };
    const answer = json.response ?? json.choices?.[0]?.message?.content ?? '';
    return answer.trim()
      ? { ok: true, answer: answer.trim() }
      : { ok: false, error: 'Local LLM returned an empty response.' };
  } catch (error) {
    return {
      ok: false,
      error: error instanceof Error ? error.message : 'Failed to reach local LLM server.',
    };
  } finally {
    clearTimeout(timer);
  }
}
