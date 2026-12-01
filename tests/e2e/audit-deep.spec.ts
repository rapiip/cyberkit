import { test, expect } from '@playwright/test';

import { deepAuditPayload } from '../fixtures/deep-audit-payload';

/**
 * Renders the deep-audit result view against a fixed API payload.
 *
 * The route is intercepted so the assertions describe the UI contract (what the
 * client does with deep data) rather than the network state of a third party.
 */
const payload = deepAuditPayload;

async function runDeepAudit(page: import('@playwright/test').Page) {
  await page.route('**/api/audit', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(payload) })
  );
  await page.goto('/audit');
  await page.fill('input[aria-label="Target website URL to audit"]', 'example.com');
  await page.click('button:has-text("Start Security Audit")');
  await page.waitForSelector('text=Posture details');
}

test.describe('Deep audit results', () => {
  test('renders deep coverage, posture details, and snapshot diff without console errors', async ({ page }) => {
    const errors: string[] = [];
    page.on('console', (message) => message.type() === 'error' && errors.push(message.text()));
    page.on('pageerror', (error) => errors.push(String(error)));

    await runDeepAudit(page);

    await expect(page.getByRole('heading', { name: 'Deep scan coverage' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Posture details' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Snapshot changes since baseline' })).toBeVisible();
    await expect(page.getByText('SRI 0/1')).toBeVisible();
    await expect(page.getByText('x-frame-options').first()).toBeVisible();
    // Deep-only checks must be graded, not reported as an absent metric.
    await expect(page.getByText('DNS Mail Posture (SPF/DMARC)').first()).toBeVisible();
    await expect(page.getByText('SPF: present | DMARC: missing | CAA: missing')).toBeVisible();
    // Optional standards files report presence and parse outcome without leaking bodies.
    await expect(page.getByText('Optional standards files')).toBeVisible();
    await expect(page.getByText('HTTP 200 · parsed')).toBeVisible();
    // Comparison shows comparability metadata rather than a bare delta.
    await expect(page.getByRole('heading', { name: 'Baseline Comparison' })).toBeVisible();
    await expect(page.getByText('Regression', { exact: true })).toBeVisible();
    await expect(page.getByText('robots: 200 → 200')).toBeVisible();
    // Probe evidence, TLS transitions, and introduced findings are rendered.
    await expect(page.getByText('CORS reflection probes')).toBeVisible();
    await expect(page.getByText('ACAO: https://evil.example.com · credentials')).toBeVisible();
    await expect(page.getByText('TLS transitions')).toBeVisible();
    await expect(page.getByText('ECDHE-RSA-AES128-GCM-SHA256')).toBeVisible();
    await expect(page.getByText('Introduced since baseline')).toBeVisible();
    await expect(page.getByText('X-Frame-Options is absent, so framing is unrestricted')).toBeVisible();
    expect(errors).toEqual([]);
  });

  test('the deep result view does not overflow a mobile viewport', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await runDeepAudit(page);

    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth
    );
    expect(overflow).toBeLessThanOrEqual(0);
  });
});
