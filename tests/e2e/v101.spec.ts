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

test('classifies WAF cookie as Info and confirms benign Canary reflection in raw HTML sink', async () => {
  const { base } = server;
  const sw = await serviceWorker(context);
  const extensionId = new URL(sw.url()).host;

  const panel = await context.newPage();
  await panel.goto(`chrome-extension://${extensionId}/sidepanel.html`);
  await panel.getByTestId('origin-input').fill(base);
  await panel.getByTestId('origin-submit').click();
  await panel.getByTestId('enable').click();
  await expect(panel.getByTestId('site-status')).toBeVisible();

  // 1. Enable opt-in Runtime Guard & read the benign alphanumeric canary token from Code Hints.
  await panel.getByTestId('tab-hints').click();
  await panel.getByTestId('runtime-guard-toggle').click();
  const canary = (await panel.getByTestId('canary-token-value').textContent())?.trim() ?? '';
  expect(canary).toMatch(/^mhcanary[a-z0-9]{6}$/);

  // 2. Visit /v101.html?q=<canary> which sets an incap_ses_* WAF cookie and reflects q into innerHTML.
  const site = await context.newPage();
  await site.goto(`${base}/v101.html?q=${encodeURIComponent(canary)}`);

  // 3. Verify Confirmed Unsanitized Canary Reflection appears in Live Runtime Events.
  await expect(panel.getByTestId('runtime-dom-list')).toContainText(
    'Confirmed Unsanitized Canary Reflection',
    { timeout: 15_000 },
  );
  await expect(panel.getByTestId('runtime-dom-list')).toContainText('raw-html');

  // 4. Verify incap_ses_721_999 is classified as Info (Bot Protection / Analytics Cookie), NOT high session cookie.
  await panel.getByTestId('tab-audit').click();
  await expect(panel.getByTestId('audit-list')).toContainText(
    'Bot Protection / Analytics Cookie "incap_ses_721_999"',
    { timeout: 10_000 },
  );
});
