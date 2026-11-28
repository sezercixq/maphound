import { type IntelLocation, type LineIndex, lineAround, type SinkHit } from '@/engine/intel';
import type { AuditFinding } from './types';

export interface ServiceWorkerInfo {
  scriptUrl: string;
  scope: string;
  state?: string;
}

export interface WasmInspectionResult {
  url: string;
  size: number;
  validMagic: boolean;
  imports: string[];
  exports: string[];
  urls: string[];
  symbols: string[];
  truncated: boolean;
}

export interface WorkerWasmAuditSummary {
  serviceWorkers: ServiceWorkerInfo[];
  caches: string[];
  workerUrls: string[];
  wasmModules: WasmInspectionResult[];
}

export const MAX_WASM_INSPECT_BYTES = 4 * 1024 * 1024;
const MAX_WASM_STRINGS = 60;

const SENSITIVE_CACHE_RE = /\b(api|auth|token|user|session|profile|account|private|graphql)\b/i;

/**
 * Audit registered Service Workers (`navigator.serviceWorker.getRegistrations()`) and
 * Cache Storage names (`caches.keys()`).
 */
export function auditServiceWorkerRegistrations(
  registrations: readonly ServiceWorkerInfo[],
  cacheNames: readonly string[],
): AuditFinding[] {
  const findings: AuditFinding[] = [];

  for (const sw of registrations) {
    findings.push({
      id: `worker-wasm|sw-registered|${sw.scriptUrl}`,
      category: 'worker-wasm',
      ruleId: 'worker-wasm.sw-registered',
      title: 'Service Worker registered on origin',
      severity: 'info',
      detail: `Service Worker (${sw.scriptUrl}) controls scope "${sw.scope}" (${sw.state ?? 'active'}). Review its fetch/message handlers for cache poisoning or cross-origin messaging flaws.`,
      recommendation:
        'Restrict Service Worker scope to the minimum required path and avoid caching authenticated API responses.',
      subject: sw.scriptUrl,
    });
  }

  for (const cache of cacheNames) {
    if (SENSITIVE_CACHE_RE.test(cache)) {
      findings.push({
        id: `worker-wasm|sensitive-cache|${cache}`,
        category: 'worker-wasm',
        ruleId: 'worker-wasm.sensitive-cache-name',
        title: `Potentially sensitive Service Worker cache "${cache}"`,
        severity: 'medium',
        detail: `Cache Storage entry "${cache}" suggests API or authenticated user data may be persisted across sessions in the browser cache.`,
        recommendation:
          'Exclude authenticated API endpoints from Cache Storage and clear user-scoped caches on logout.',
        subject: `CacheStorage:${cache}`,
      });
    }
  }

  return findings;
}

const SW_HANDLER_RE =
  /addEventListener\s*\(\s*['"](fetch|push|message)['"]|self\.on(fetch|push|message)\s*=/gi;
const SW_SENSITIVE_API_CACHE_RE =
  /(?:caches\.open|cache\.put|cache\.add)[\s\S]{0,240}(?:\/api\/|\/auth\/|\/graphql|\/user|\/account|\/token)/i;
const SW_MESSAGE_ORIGIN_CHECK_RE = /event\.origin|e\.origin|evt\.origin/i;

/**
 * Audit a Service Worker's JavaScript source for sensitive API caching and unvalidated
 * `message` / `push` / `fetch` handlers.
 */
export function auditServiceWorkerSource(source: string, scriptUrl: string): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const slice = source.slice(0, 500_000);
  const handlers = new Set<string>();

  for (const m of slice.matchAll(SW_HANDLER_RE)) {
    const h = (m[1] ?? m[2] ?? '').toLowerCase();
    if (h) handlers.add(h);
  }

  if (SW_SENSITIVE_API_CACHE_RE.test(slice)) {
    findings.push({
      id: `worker-wasm|sw-api-cache|${scriptUrl}`,
      category: 'worker-wasm',
      ruleId: 'worker-wasm.sw-sensitive-api-cache',
      title: 'Service Worker caches sensitive API routes',
      severity: 'medium',
      detail:
        'Service Worker source references Cache Storage operations alongside sensitive API/auth paths.',
      recommendation:
        'Never cache authenticated API responses in Service Worker caches, or validate Cache-Control: no-store strictly.',
      subject: scriptUrl,
    });
  }

  if (handlers.has('message') && !SW_MESSAGE_ORIGIN_CHECK_RE.test(slice)) {
    findings.push({
      id: `worker-wasm|sw-unvalidated-message|${scriptUrl}`,
      category: 'worker-wasm',
      ruleId: 'worker-wasm.sw-unvalidated-message',
      title: 'Service Worker message handler without event.origin validation',
      severity: 'high',
      detail:
        'Service Worker registers a `message` listener without checking `event.origin`, which may permit unintended cache or state manipulation.',
      recommendation:
        'Verify `event.origin === self.location.origin` (or `event.source`) inside Service Worker message listeners.',
      subject: scriptUrl,
    });
  }

  return findings;
}

const WORKER_CTOR_RE = /\bnew\s+(?:Shared)?Worker\s*\(\s*['"`]([^'"`\n]{1,200})['"`]/g;
const WASM_REF_RE =
  /(?:WebAssembly\.(?:instantiateStreaming|instantiate|compileStreaming|compile)\s*\(|['"`]([^'"`\n]{1,200}\.wasm(?:\?[^'"`\n]{0,80})?)['"`])/g;

/**
 * Detect Web Worker instantiations (`new Worker(...)`) and WebAssembly (`.wasm`) module
 * references inside JavaScript/TypeScript source files.
 */
export function detectWorkerAndWasmRefs(
  source: string,
  lines: LineIndex,
  location: Omit<IntelLocation, 'line' | 'column'>,
): SinkHit[] {
  const hits: SinkHit[] = [];
  const seen = new Set<string>();

  const pushHit = (ruleId: string, title: string, level: SinkHit['level'], index: number) => {
    const pos = lines.position(index);
    const key = `${ruleId}|${pos.line}`;
    if (seen.has(key) || hits.length >= 20) return;
    seen.add(key);
    hits.push({
      ruleId,
      title,
      category: 'worker-wasm',
      level,
      snippet: lineAround(source, index, 180),
      location: { ...location, line: pos.line, column: pos.column },
    });
  };

  for (const m of source.matchAll(WORKER_CTOR_RE)) {
    if (m.index !== undefined) {
      pushHit('worker-wasm.web-worker', `Web Worker instantiation (${m[1]})`, 'info', m.index);
    }
  }

  for (const m of source.matchAll(WASM_REF_RE)) {
    if (m.index !== undefined) {
      const label = m[1] ? `WebAssembly module reference (${m[1]})` : 'WebAssembly module loader';
      pushHit('worker-wasm.wasm-module', label, 'low', m.index);
    }
  }

  return hits;
}

function readVarUint32(bytes: Uint8Array, offset: number): { value: number; next: number } | null {
  let result = 0;
  let shift = 0;
  let pos = offset;
  for (let i = 0; i < 5 && pos < bytes.length; i++) {
    const byte = bytes[pos++]!;
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value: result >>> 0, next: pos };
    shift += 7;
  }
  return null;
}

function readUtf8String(
  bytes: Uint8Array,
  offset: number,
  decoder: TextDecoder,
): { value: string; next: number } | null {
  const len = readVarUint32(bytes, offset);
  if (!len || len.next + len.value > bytes.length || len.value > 1024) return null;
  const value = decoder.decode(bytes.subarray(len.next, len.next + len.value));
  return { value, next: len.next + len.value };
}

const URL_IN_WASM_RE =
  /https?:\/\/[a-z0-9._~:/?#[\]@!$&'()*+,;=%-]{6,180}|\/api\/[a-z0-9._/-]{2,120}/i;
const SYMBOL_IN_WASM_RE =
  /(?:X-[A-Za-z0-9-]{3,32}|Authorization|Bearer|API_KEY|SECRET|TOKEN|\/Users\/|\/home\/|src\/[a-z0-9_/-]+\.(?:rs|c|cpp|go|zig))/i;

/**
 * Purely local, metadata-only WebAssembly (`.wasm`) binary inspector.
 * Extracts Import (section 2) and Export (section 7) tables plus embedded readable
 * ASCII/UTF-8 strings (URLs, debug symbols, custom header/key patterns).
 */
export function inspectWasmBinary(bytes: Uint8Array, url: string): WasmInspectionResult {
  const truncated = bytes.byteLength > MAX_WASM_INSPECT_BYTES;
  const view = truncated ? bytes.subarray(0, MAX_WASM_INSPECT_BYTES) : bytes;
  const validMagic =
    view.length >= 8 &&
    view[0] === 0x00 &&
    view[1] === 0x61 &&
    view[2] === 0x73 &&
    view[3] === 0x6d;

  const imports: string[] = [];
  const exports: string[] = [];
  const decoder = new TextDecoder('utf-8', { fatal: false });

  if (validMagic) {
    let pos = 8; // skip \0asm + 4-byte version
    while (pos < view.length) {
      const sectionId = view[pos++]!;
      const sizeRes = readVarUint32(view, pos);
      if (!sizeRes) break;
      const sectionStart = sizeRes.next;
      const sectionEnd = Math.min(view.length, sectionStart + sizeRes.value);

      if (sectionId === 2) {
        // Import section
        const count = readVarUint32(view, sectionStart);
        if (count) {
          let p = count.next;
          for (let i = 0; i < count.value && i < 120 && p < sectionEnd; i++) {
            const mod = readUtf8String(view, p, decoder);
            if (!mod) break;
            const field = readUtf8String(view, mod.next, decoder);
            if (!field) break;
            p = field.next;
            if (p >= sectionEnd) break;
            const kind = view[p++]!;
            // Skip import descriptor
            if (kind === 0) {
              const idx = readVarUint32(view, p);
              if (!idx) break;
              p = idx.next;
            } else if (kind === 1) {
              p += 1; // elemtype
              const flags = readVarUint32(view, p);
              if (!flags) break;
              const min = readVarUint32(view, flags.next);
              if (!min) break;
              p = min.next;
              if (flags.value & 1) {
                const max = readVarUint32(view, p);
                if (!max) break;
                p = max.next;
              }
            } else if (kind === 2) {
              const flags = readVarUint32(view, p);
              if (!flags) break;
              const min = readVarUint32(view, flags.next);
              if (!min) break;
              p = min.next;
              if (flags.value & 1) {
                const max = readVarUint32(view, p);
                if (!max) break;
                p = max.next;
              }
            } else if (kind === 3) {
              p += 2; // valtype + mutability
            } else {
              break;
            }
            imports.push(`${mod.value}.${field.value}`);
          }
        }
      } else if (sectionId === 7) {
        // Export section
        const count = readVarUint32(view, sectionStart);
        if (count) {
          let p = count.next;
          for (let i = 0; i < count.value && i < 120 && p < sectionEnd; i++) {
            const name = readUtf8String(view, p, decoder);
            if (!name) break;
            p = name.next;
            if (p >= sectionEnd) break;
            p++; // kind
            const idx = readVarUint32(view, p);
            if (!idx) break;
            p = idx.next;
            exports.push(name.value);
          }
        }
      }

      pos = sectionEnd;
    }
  }

  // Extract printable ASCII runs (length >= 6) for embedded URLs & debug symbols
  const urlSet = new Set<string>();
  const symbolSet = new Set<string>();
  let runStart = -1;
  const flushRun = (end: number) => {
    if (runStart < 0 || end - runStart < 6) {
      runStart = -1;
      return;
    }
    const str = decoder.decode(view.subarray(runStart, Math.min(end, runStart + 240))).trim();
    runStart = -1;
    if (str.length < 6) return;
    const urlMatch = URL_IN_WASM_RE.exec(str);
    if (urlMatch && urlSet.size < MAX_WASM_STRINGS) {
      urlSet.add(urlMatch[0]);
      return;
    }
    if (SYMBOL_IN_WASM_RE.test(str) && symbolSet.size < MAX_WASM_STRINGS) {
      symbolSet.add(str.slice(0, 120));
    }
  };

  for (let i = 0; i < view.length; i++) {
    const b = view[i]!;
    if (b >= 0x20 && b <= 0x7e) {
      if (runStart < 0) runStart = i;
    } else if (runStart >= 0) {
      flushRun(i);
    }
  }
  flushRun(view.length);

  return {
    url,
    size: bytes.byteLength,
    validMagic,
    imports: [...new Set(imports)].slice(0, 80),
    exports: [...new Set(exports)].slice(0, 80),
    urls: [...urlSet],
    symbols: [...symbolSet],
    truncated,
  };
}
