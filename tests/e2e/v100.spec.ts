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

test('correlates Attack Graph chains, diffs Mini Repeater responses, switches Playbooks and opens Workbench', async () => {
  const { base } = server;
  const sw = await serviceWorker(context);
  const extensionId = new URL(sw.url()).host;

  const panel = await context.newPage();
  await panel.goto(`chrome-extension://${extensionId}/sidepanel.html`);
  await panel.getByTestId('origin-input').fill(base);
  await panel.getByTestId('origin-submit').click();
  await panel.getByTestId('enable').click();
  await expect(panel.getByTestId('site-status')).toBeVisible();

  // Visit a page that triggers OAuth + localStorage token + postMessage + secrets so Attack Graph correlates chains.
  const site = await context.newPage();
  await site.goto(`${base}/v060.html`);

  // 1. Switch Playbook to Bug Bounty Recon -> jumps straight to Attack Graph & Mini Repeater tab.
  await panel.getByTestId('playbook-bug-bounty').click();
  await expect(panel.getByTestId('attack-graph-view')).toBeVisible({ timeout: 10_000 });
  await expect(panel.getByTestId('attack-chain-card').first()).toBeVisible({ timeout: 15_000 });

  await panel.getByTestId('copy-chain-report').first().click();
  const chainMd = await panel.evaluate(() => navigator.clipboard.readText());
  expect(chainMd).toContain('## Correlated Attack Path');
  expect(chainMd).toContain('## Prioritized Remediation');

  // 2. Mini Request Repeater: send baseline (/api/v1/profile?id=1), then modified (?id=2) and inspect JSON diff.
  await panel.getByTestId('repeater-url').fill('/api/v1/profile?id=1');
  await panel.getByTestId('repeater-send-baseline').click();
  await expect(panel.getByTestId('repeater-responses')).toContainText('"role":"user"', {
    timeout: 10_000,
  });

  await panel.getByTestId('repeater-url').fill('/api/v1/profile?id=2');
  await panel.getByTestId('repeater-send-modified').click();
  await expect(panel.getByTestId('repeater-diff')).toContainText('role (changed)', {
    timeout: 10_000,
  });

  // 3. Full-Page Security Workbench opens and renders Attack Graph + Repeater + Export REPORT.html.
  const wb = await context.newPage();
  await wb.goto(
    `chrome-extension://${extensionId}/workbench.html?origin=${encodeURIComponent(base)}`,
  );
  await expect(wb.getByTestId('workbench-root')).toBeVisible();
  await expect(wb.getByTestId('workbench-export-html')).toBeVisible();
  await expect(wb.getByTestId('attack-chain-card').first()).toBeVisible({ timeout: 10_000 });
});
