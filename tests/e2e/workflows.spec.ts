import { test, expect } from '@playwright/test';

test.describe('Priority Workflows E2E', () => {
  const workflows = [
    { name: 'Home', path: '/', heading: 'Security tools' },
    { name: 'Workspaces', path: '/workspaces', heading: 'Security workspaces' },
    { name: 'Website Audit', path: '/workspaces/website-security-audit', heading: 'Website Security Audit' },
    { name: 'Domain / IP', path: '/workspaces/domain-ip-intelligence', heading: 'Domain & IP Intelligence' },
    { name: 'File Triage', path: '/workspaces/file-triage-ioc', heading: 'File Triage & IOC Analysis' },
    { name: 'Secret Scanner', path: '/workspaces/secret-scanner', heading: 'Secret Scanner' },
    { name: 'CVE / KEV', path: '/workspaces/cve-kev-intelligence', heading: 'CVE / KEV Intelligence' },
    { name: 'Labs', path: '/labs', heading: 'Security Labs' }
  ];

  for (const wf of workflows) {
    test(`Workflow: ${wf.name} loads correctly`, async ({ page }) => {
      // Navigate to the workflow
      await page.goto(wf.path);
      
      // Verify no generic server errors or empty states without reason
      const bodyText = await page.textContent('body');
      expect(bodyText).not.toContain('Application error: a client-side exception has occurred');
      expect(bodyText).not.toContain('500 Internal Server Error');
      
      // Assert on the page's single h1. Matching raw text picked up hidden
      // navigation labels (e.g. a collapsed sidebar item named "Workspaces"),
      // so a visible heading is the reliable signal that the route rendered.
      const heading = page.locator('h1').first();
      await expect(heading).toBeVisible();
      await expect(heading).toContainText(wf.heading);
    });
  }

  test('History search and status filter narrow local runs', async ({ page }) => {
    await page.goto('/workspaces/data-transformation');
    await page.locator('#base64-input').fill('history-filter-marker');
    await page.getByRole('button', { name: 'Run Base64 Encoder/Decoder' }).click();
    await expect(page.getByText(/Encoded successfully/).first()).toBeVisible();

    await page.goto('/history');
    await expect(page.getByRole('heading', { name: 'Scan History' }).first()).toBeVisible();
    await expect(page.getByText('Base64 Encoder/Decoder', { exact: true })).toBeVisible();
    await page.getByLabel('Search history').fill('history-filter-marker');
    await expect(page.getByText('Base64 Encoder/Decoder', { exact: true })).toBeVisible();
    await page.getByLabel('Search history').fill('not-a-recorded-input');
    await expect(page.getByText('No matching runs')).toBeVisible();
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(page.getByText('Base64 Encoder/Decoder', { exact: true })).toBeVisible();

    await page.getByLabel('Status').selectOption('error');
    await expect(page.getByText('No matching runs')).toBeVisible();
  });

  test('Utility Workbenches are available under Workspaces', async ({ page }) => {
    await page.goto('/workspaces');
    await expect(page.locator('text=Network').first()).toBeVisible();
    await expect(page.locator('text=Hash').first()).toBeVisible();
  });
});
