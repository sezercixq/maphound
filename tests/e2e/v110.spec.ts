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

test('uses smart Repeater Combobox presets, BOLA matrix, Injection Surface and CSRF auditor', async () => {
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
  await site.goto(`${base}/v110.html`);

  // 1. Injection & Redirect Surface appears in Endpoints tab with "Open in Repeater" button.
  await panel.getByTestId('tab-endpoints').click();
  await expect(panel.getByTestId('injection-surface-list')).toContainText('redirect', {
    timeout: 15_000,
  });
  await panel.getByTestId('injection-open-repeater').first().click();

  // 2. Clicking "Open in Repeater" switches to Chains/Repeater tab and prefills canary URL.
  await expect(panel.getByTestId('repeater-view')).toBeVisible();
  await expect(panel.getByTestId('repeater-url')).toHaveValue(/mhcanary\.example/);

  // 3. Smart Combobox opens automatically on focus/input, shows Presets, and GraphQL preset autofills method + body.
  await panel.getByTestId('repeater-url').fill('/');
  await expect(panel.getByTestId('repeater-combobox-list')).toBeVisible();
  await panel.getByTestId('repeater-option-preset|graphql-introspection').click();
  await expect(panel.getByTestId('repeater-method')).toHaveValue('POST');
  await expect(panel.getByTestId('repeater-url')).toHaveValue('/graphql');
  await expect(panel.getByTestId('repeater-body')).toHaveValue(/__schema/);

  // 4. BOLA Unauthenticated Comparison Matrix: baseline vs unauthenticated replay highlights potential-bola.
  await panel.getByTestId('repeater-method').selectOption('GET');
  await panel.getByTestId('repeater-url').fill('/api/v1/profile?id=1');
  await panel.getByTestId('repeater-send-baseline').click();
  await expect(panel.getByTestId('repeater-responses')).toContainText('"role":"user"', {
    timeout: 10_000,
  });
  await panel.getByTestId('repeater-send-unauth').click();
  await expect(panel.getByTestId('repeater-bola-result')).toContainText('potential-bola', {
    timeout: 10_000,
  });

  // 5. Verified CSRF Candidate appears in Security Audit tab with 1-click Copy CSRF Fix.
  await panel.getByTestId('tab-audit').click();
  await expect(panel.getByTestId('csrf-candidates-list')).toContainText('/api/v1/profile/update', {
    timeout: 10_000,
  });
  await panel.getByTestId('csrf-copy-fix').first().click();
  const fixText = await panel.evaluate(() => navigator.clipboard.readText());
  expect(fixText).toContain('SameSite=Lax');
});
