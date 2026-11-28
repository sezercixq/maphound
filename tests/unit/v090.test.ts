import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import { evictOldBlobs } from '@/core/analyze';
import { DB_VERSION, openMaphoundDb } from '@/core/db';
import {
  auditServiceWorkerRegistrations,
  auditServiceWorkerSource,
  detectWorkerAndWasmRefs,
  inspectWasmBinary,
} from '@/engine/audit';
import {
  buildAiContextBundle,
  buildNucleiTemplateYaml,
  buildSessionHar,
  maskSensitiveText,
  queryLocalLlm,
  validateLocalLlmUrl,
} from '@/engine/export';
import { LineIndex } from '@/engine/intel/lexer';
import { buildObservedWsEvent, mergeObservedWsEvent, parseWsFrame } from '@/engine/runtime';
import { exportSourceZip } from '@/engine/zip/export';

/** Build a tiny valid WASM binary with an import, an export, and an embedded ASCII URL. */
function makeMinimalWasm(): Uint8Array {
  const encodeStr = (s: string) => [s.length, ...[...s].map((c) => c.charCodeAt(0))];
  const importPayload = [1, ...encodeStr('env'), ...encodeStr('log'), 0x00, 0x00];
  const exportPayload = [1, ...encodeStr('verifyLicense'), 0x00, 0x00];
  const dataText = 'https://internal.wasm.example.test/api/v2/license';
  const customSection = [0x00, dataText.length, ...[...dataText].map((c) => c.charCodeAt(0))];

  return new Uint8Array([
    0x00,
    0x61,
    0x73,
    0x6d, // \0asm
    0x01,
    0x00,
    0x00,
    0x00, // version 1
    0x02,
    importPayload.length,
    ...importPayload, // section 2: Import
    0x07,
    exportPayload.length,
    ...exportPayload, // section 7: Export
    ...customSection,
  ]);
}

describe('Service Worker, Web Worker & WASM Auditor (v0.9.0)', () => {
  it('audits SW registrations, sensitive cache names and SW source handlers', () => {
    const regFindings = auditServiceWorkerRegistrations(
      [{ scriptUrl: 'https://app.example.com/sw.js', scope: 'https://app.example.com/' }],
      ['static-assets-v1', 'user-api-cache'],
    );
    expect(regFindings.some((f) => f.ruleId === 'worker-wasm.sw-registered')).toBe(true);
    expect(regFindings.some((f) => f.ruleId === 'worker-wasm.sensitive-cache-name')).toBe(true);

    const swSource = [
      'self.addEventListener("fetch", (e) => {',
      '  caches.open("api-v1").then((c) => c.put("/api/user/profile", res));',
      '});',
      'self.addEventListener("message", (event) => {',
      '  if (event.data.cmd === "clear") caches.delete("api-v1");',
      '});',
    ].join('\n');
    const srcFindings = auditServiceWorkerSource(swSource, 'https://app.example.com/sw.js');
    expect(srcFindings.some((f) => f.ruleId === 'worker-wasm.sw-sensitive-api-cache')).toBe(true);
    expect(srcFindings.some((f) => f.ruleId === 'worker-wasm.sw-unvalidated-message')).toBe(true);
  });

  it('detects Web Worker & WASM references and inspects WASM binary metadata offline', () => {
    const code = [
      'const w = new Worker("/workers/crypto.worker.js");',
      'WebAssembly.instantiateStreaming(fetch("/wasm/engine.wasm"));',
    ].join('\n');
    const hits = detectWorkerAndWasmRefs(code, new LineIndex(code), {
      file: 'src/boot.ts',
      kind: 'source',
      scriptUrl: 'https://app.example.com/boot.js',
    });
    expect(hits.some((h) => h.ruleId === 'worker-wasm.web-worker')).toBe(true);
    expect(hits.some((h) => h.ruleId === 'worker-wasm.wasm-module')).toBe(true);

    const wasm = inspectWasmBinary(makeMinimalWasm(), 'https://app.example.com/wasm/engine.wasm');
    expect(wasm.validMagic).toBe(true);
    expect(wasm.imports).toContain('env.log');
    expect(wasm.exports).toContain('verifyLicense');
    expect(wasm.urls).toContain('https://internal.wasm.example.test/api/v2/license');
  });
});

describe('WebSocket Frame & JSON-RPC / Socket.IO Observer (v0.9.0)', () => {
  it('parses Socket.IO, JSON-RPC and GraphQL Subscription frames and flags unauth risks', () => {
    const sio = parseWsFrame('42/admin,["deleteUser",{"roomId":"r-99"}]');
    expect(sio.protocol).toBe('socket.io');
    expect(sio.action).toBe('deleteUser');
    expect(sio.channels).toContain('/admin');
    expect(sio.channels).toContain('roomId:r-99');
    expect(sio.unauthenticatedRisk).toBe(true);

    const rpc = parseWsFrame(
      JSON.stringify({
        jsonrpc: '2.0',
        method: 'transferFunds',
        params: { token: 'eyJhbGciOiJIUzI1NiJ9.payload.sig', amount: 10 },
      }),
    );
    expect(rpc.protocol).toBe('json-rpc');
    expect(rpc.action).toBe('transferFunds');
    expect(rpc.unauthenticatedRisk).toBe(false);
    expect(rpc.tokenPreview).toContain('token=');
    expect(rpc.tokenPreview).not.toContain('payload');

    const gql = parseWsFrame(
      JSON.stringify({
        type: 'subscribe',
        payload: { operationName: 'OnOrderUpdated', query: 'subscription OnOrderUpdated { id }' },
      }),
    );
    expect(gql.protocol).toBe('graphql-ws');
    expect(gql.action).toBe('OnOrderUpdated');

    const ev1 = buildObservedWsEvent({
      origin: 'https://app.example.com',
      url: 'wss://ws.example.com/socket.io/',
      subprotocols: ['graphql-transport-ws'],
      direction: 'send',
      payload: '42["joinRoom",{"roomId":"42"}]',
    });
    expect(ev1).not.toBeNull();
    const merged = mergeObservedWsEvent(ev1!, { ...ev1!, count: 1 });
    expect(merged.count).toBe(2);
  });
});

describe('AI Context Bundle, Local LLM Bridge, Nuclei YAML & HAR 1.2 (v0.9.0)', () => {
  it('enforces strict localhost-only URLs for Local LLM and masks raw secrets in AI context', async () => {
    expect(validateLocalLlmUrl('http://127.0.0.1:11434').ok).toBe(true);
    expect(validateLocalLlmUrl('http://localhost:1234/v1').ok).toBe(true);
    expect(validateLocalLlmUrl('https://api.openai.com/v1').ok).toBe(false);
    expect(validateLocalLlmUrl('http://user:pass@127.0.0.1:11434').ok).toBe(false);

    const fakeSecret = ['sk', 'live', '1234567890abcdefghij'].join('_');
    expect(maskSensitiveText(`key=${fakeSecret}`)).not.toContain('1234567890');

    const md = buildAiContextBundle({
      origin: 'https://app.example.com',
      generator: 'MapHound 0.9.0',
      exportedAt: '2026-11-28T00:00:00Z',
      sinks: [
        {
          ruleId: 'taint.dom-xss',
          title: 'Taint flow to innerHTML',
          category: 'taint-flow',
          level: 'high',
          snippet: `el.innerHTML = q; // ${fakeSecret}`,
          trace: { sourceExpr: 'location.search', sourceLine: 2, sinkLine: 5 },
          location: {
            file: 'src/view.ts',
            line: 5,
            column: 2,
            kind: 'source',
            scriptUrl: 'https://app.example.com/app.js',
          },
        },
      ],
    });
    expect(md).toContain('# AI Security Audit Context Bundle');
    expect(md).toContain('Taint Flow');
    expect(md).not.toContain(fakeSecret);

    // Mock localhost Ollama response
    const res = await queryLocalLlm(
      { enabled: true, endpoint: 'http://127.0.0.1:11434', model: 'llama3.2' },
      md,
      (async () =>
        new Response(JSON.stringify({ response: 'Use textContent instead of innerHTML.' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })) as typeof fetch,
    );
    expect(res.ok).toBe(true);
    expect(res.answer).toContain('textContent');
  });

  it('builds passive Nuclei YAML, HAR 1.2 session export, and evicts old IndexedDB blobs', async () => {
    const yaml = buildNucleiTemplateYaml({
      origin: 'https://app.example.com',
      endpoints: [
        {
          value: '/api/v1/health',
          category: 'api',
          methods: ['GET'],
          dynamic: false,
          locations: [],
        },
      ],
      generator: 'MapHound 0.9.0',
    });
    expect(yaml).toContain('id: maphound-passive-app-example-com');
    expect(yaml).toContain('{{BaseURL}}/api/v1/health');
    expect(yaml).toContain('method: GET');

    const har = buildSessionHar({
      origin: 'https://app.example.com',
      endpoints: [
        {
          value: '/api/v1/static',
          category: 'api',
          methods: ['GET'],
          dynamic: false,
          locations: [],
        },
      ],
      observedApi: [
        {
          id: 'o1',
          origin: 'https://app.example.com',
          method: 'POST',
          path: '/api/v1/orders',
          status: 200,
          authHeaders: ['Authorization'],
          requestKeys: ['orderId'],
          responseKeys: ['id'],
          count: 1,
          lastSeen: 1700000000000,
        },
      ],
      version: '0.9.0',
    });
    expect(har.log.version).toBe('1.2');
    expect(har.log.entries).toHaveLength(2);
    expect(har.log.entries[0]?.request.headers[0]).toEqual({
      name: 'Authorization',
      value: '<REDACTED>',
    });

    // DB v7 + LRU blob eviction
    const db = await openMaphoundDb('v090-quota-test');
    expect(db.version).toBe(DB_VERSION);
    await db.put('blobs', {
      hash: 'old',
      kind: 'script',
      blob: new Blob(['a'.repeat(500)]),
      size: 500,
      lastAccess: 100,
    });
    await db.put('blobs', {
      hash: 'new',
      kind: 'script',
      blob: new Blob(['b'.repeat(500)]),
      size: 500,
      lastAccess: 200,
    });
    const evicted = await evictOldBlobs(db, 600);
    expect(evicted.evicted).toBe(1);
    expect(await db.get('blobs', 'old')).toBeUndefined();
    expect(await db.get('blobs', 'new')).toBeDefined();

    // ZIP export includes CONTEXT_BUNDLE.md, nuclei-template.yaml and session.har
    const chunks: Uint8Array[] = [];
    await exportSourceZip(
      {
        site: { origin: 'https://app.example.com', scope: 'origin' },
        maps: [],
        scripts: [],
        jobs: [],
        readBlob: async () => undefined,
      },
      { generator: 'MapHound 0.9.0', onData: (c) => chunks.push(c) },
    );
    expect(chunks.reduce((n, c) => n + c.byteLength, 0)).toBeGreaterThan(200);
  });
});
