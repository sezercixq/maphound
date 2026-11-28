import { type BrowserContext, expect, test } from '@playwright/test';
import { launch, serviceWorker, startServer, type TestServer } from './fixtures';

let context: BrowserContext;
let server: TestServer;

test.beforeAll(async () => {
  server = await startServer();
  context = await launch();
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
});

test.afterAll(async () => {
  await context?.close();
  server?.close();
});

test('inspects Worker/WASM surface, copies AI Context & Nuclei YAML, and enforces localhost-only LLM URLs', async () => {
  const { base } = server;
  const sw = await serviceWorker(context);
  const extensionId = new URL(sw.url()).host;

  const panel = await context.newPage();
  await panel.goto(`chrome-extension://${extensionId}/sidepanel.html`);
  await panel.getByTestId('origin-input').fill(base);
  await panel.getByTestId('origin-submit').click();
  await panel.getByTestId('enable').click();
  await expect(panel.getByTestId('site-status')).toBeVisible();

  const site = await context.newPage();
  await site.goto(`${base}/v090.html`);

  // 1. Code Hints detects Web Worker instantiation & WASM reference.
  await panel.getByTestId('tab-hints').click();
  const sinkList = panel.getByTestId('sink-list');
  await expect(sinkList).toContainText('Web Worker instantiation', { timeout: 15_000 });
  await expect(sinkList).toContainText('WebAssembly module reference');

  // 2. Security Audit shows AI Context Bundle, Nuclei YAML, and Local LLM localhost-only enforcement.
  await panel.getByTestId('tab-audit').click();
  await expect(panel.getByTestId('ai-bridge-section')).toBeVisible({ timeout: 10_000 });

  await panel.getByTestId('copy-ai-context').click();
  const aiText = await panel.evaluate(() => navigator.clipboard.readText());
  expect(aiText).toContain('# AI Security Audit Context Bundle');

  await panel.getByTestId('copy-nuclei-yaml').click();
  const nucleiText = await panel.evaluate(() => navigator.clipboard.readText());
  expect(nucleiText).toContain('id: maphound-passive-');
  expect(nucleiText).toContain('method: GET');

  // Enable Local LLM toggle and verify non-localhost URL is rejected.
  await panel.getByTestId('local-llm-toggle').click();
  await panel.getByTestId('local-llm-url').fill('https://api.external-cloud.test/v1');
  await expect(panel.getByTestId('local-llm-url-error')).toContainText(
    'Only 127.0.0.1 / localhost',
  );
  await expect(panel.getByTestId('local-llm-run')).toBeDisabled();

  await panel.getByTestId('local-llm-url').fill('http://127.0.0.1:11434');
  await expect(panel.getByTestId('local-llm-run')).toBeEnabled();
});
