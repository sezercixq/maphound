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

test('deobfuscates hidden endpoints, renders interactive TopologyGraph and wordlist suggestions', async () => {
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
  await site.goto(`${base}/v120.html`);

  // 1. Deobfuscated endpoints (/api/v2/admin-secret and atob -> /api/v2/deobfuscated) appear in Endpoints tab.
  await panel.getByTestId('tab-endpoints').click();
  const epList = panel.getByTestId('endpoint-list');
  await expect(epList).toContainText('/api/v2/admin-secret', { timeout: 15_000 });
  await expect(epList).toContainText('/api/v2/deobfuscated');

  // 2. Full-Page Security Workbench renders interactive TopologyGraph with clickable nodes & drawer.
  const wb = await context.newPage();
  await wb.goto(
    `chrome-extension://${extensionId}/workbench.html?origin=${encodeURIComponent(base)}`,
  );
  await expect(wb.getByTestId('topology-graph')).toBeVisible({ timeout: 10_000 });
  await expect(wb.getByTestId('workbench-export-wordlist')).toBeVisible();
  await wb.getByTestId('topology-node').first().click();
  await expect(wb.getByTestId('topology-drawer')).toContainText('v120-obf.js');
});
