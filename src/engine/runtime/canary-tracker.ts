export const CANARY_PREFIX = 'mhcanary';
export const CANARY_TOKEN_RE = /\bmhcanary[a-z0-9]{6}\b/i;

export type CanaryContext = 'raw-html' | 'js-sink' | 'attribute' | 'escaped-text';

export interface CanaryReflection {
  canary: string;
  context: CanaryContext;
  sinkName: string;
  dangerous: boolean;
  title: string;
  detail: string;
}

const ALPHANUM = 'abcdefghijklmnopqrstuvwxyz0123456789';

/**
 * Generate a strictly benign, purely alphanumeric canary tracking string (`mhcanary` + 6 chars).
 * Contains zero HTML/JavaScript syntax or active XSS payloads.
 */
export function generateCanaryToken(): string {
  const bytes = new Uint8Array(6);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  let suffix = '';
  for (const b of bytes) suffix += ALPHANUM[b % ALPHANUM.length];
  return `${CANARY_PREFIX}${suffix}`;
}

/** Extract the first benign MapHound canary token present in `text`, if any. */
export function extractCanaryToken(text: string): string | null {
  if (!text || text.length > 500_000) return null;
  const m = CANARY_TOKEN_RE.exec(text);
  return m ? m[0].toLowerCase() : null;
}

const RAW_HTML_SINKS = new Set([
  'innerHTML',
  'outerHTML',
  'insertAdjacentHTML',
  'document.write',
  'document.writeln',
]);

const JS_EXEC_SINKS = new Set(['eval', 'Function', 'new Function']);

const DANGEROUS_ATTR_RE = /^(?:href|src|srcdoc|action|formaction|xlink:href|style)$/i;

/**
 * Classify where a benign canary token landed and whether the reflection context is
 * an unsanitized DOM XSS candidate (`raw-html`, `js-sink`, or risky `attribute`) vs
 * safe `escaped-text`.
 */
export function classifyCanaryReflection(input: {
  canary: string;
  sinkName: string;
  attributeName?: string;
  snippet?: string;
}): CanaryReflection {
  const canary = input.canary.toLowerCase();
  const sink = input.sinkName.trim();

  if (RAW_HTML_SINKS.has(sink)) {
    return {
      canary,
      context: 'raw-html',
      sinkName: sink,
      dangerous: true,
      title: 'Confirmed Unsanitized Canary Reflection (DOM XSS Candidate)',
      detail: `Canary "${canary}" reached raw HTML sink \`${sink}\` without encoding.${input.snippet ? ` Snippet: ${input.snippet.slice(0, 120)}` : ''}`,
    };
  }

  if (JS_EXEC_SINKS.has(sink)) {
    return {
      canary,
      context: 'js-sink',
      sinkName: sink,
      dangerous: true,
      title: 'Confirmed Unsanitized Canary Reflection (DOM XSS Candidate)',
      detail: `Canary "${canary}" reached JavaScript execution sink \`${sink}\`.${input.snippet ? ` Snippet: ${input.snippet.slice(0, 120)}` : ''}`,
    };
  }

  if (input.attributeName) {
    const riskyAttr = DANGEROUS_ATTR_RE.test(input.attributeName);
    return {
      canary,
      context: 'attribute',
      sinkName: `${sink}[${input.attributeName}]`,
      dangerous: riskyAttr,
      title: riskyAttr
        ? 'Confirmed Unsanitized Canary Reflection (Risky Attribute Context)'
        : 'Canary Reflection in DOM Attribute',
      detail: `Canary "${canary}" reflected inside attribute \`${input.attributeName}\` on \`${sink}\`.`,
    };
  }

  return {
    canary,
    context: 'escaped-text',
    sinkName: sink || 'textNode',
    dangerous: false,
    title: 'Canary Reflection (Escaped Text Context — Safe)',
    detail: `Canary "${canary}" appeared only inside an escaped text node (\`${sink || 'textNode'}\`).`,
  };
}
