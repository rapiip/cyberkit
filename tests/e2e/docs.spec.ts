import { test, expect } from '@playwright/test';

import { changelog } from '../../src/lib/changelog';

/**
 * Documentation pages are generated from data modules, so these tests check the
 * generated output rather than the data: a table that silently renders nothing
 * would still pass a unit test on the catalogue.
 */

test('API reference renders every documented endpoint with its methods', async ({ page }) => {
  await page.goto('/docs');

  await expect(page.getByRole('heading', { name: 'HTTP API reference' })).toBeVisible();

  for (const path of ['/api/audit', '/api/dns', '/api/cve', '/api/sync', '/api/health']) {
    await expect(page.getByRole('code').filter({ hasText: path })).toBeVisible();
  }

  await expect(page.getByRole('heading', { name: 'Reconnaissance' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Threat intelligence' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Platform' })).toBeVisible();
});

test('API reference explains rate limits and required configuration', async ({ page }) => {
  await page.goto('/docs');

  await expect(page.getByText('Rate limited').first()).toBeVisible();
  await expect(page.getByText('Unlimited')).toBeVisible();
  await expect(page.getByText('UPSTASH_REDIS_REST_URL')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'What the API deliberately does not do' })).toBeVisible();
});

test('changelog lists releases newest first with change kinds', async ({ page }) => {
  await page.goto('/changelog');

  await expect(page.getByRole('heading', { name: 'Changelog' })).toBeVisible();

  const versions = page.locator('h2[id^="release-"]');
  // The rendered order must match the data module, newest first, so a new entry
  // cannot silently land in the wrong position.
  await expect(versions).toHaveCount(changelog.length);
  expect(await versions.allTextContents()).toEqual(
    changelog.map((entry) => `v${entry.version}`)
  );

  await expect(page.getByText('Added').first()).toBeVisible();
  await expect(page.getByText('Fixed').first()).toBeVisible();
});

test('sidebar links reach both documentation pages', async ({ page }) => {
  await page.goto('/dashboard');

  await page.getByRole('link', { name: 'API Reference' }).click();
  await expect(page).toHaveURL(/\/docs$/);
  await expect(page.getByRole('heading', { name: 'HTTP API reference' })).toBeVisible();

  await page.getByRole('link', { name: 'Changelog' }).click();
  await expect(page).toHaveURL(/\/changelog$/);
  await expect(page.getByRole('heading', { name: 'Changelog' })).toBeVisible();
});

test('the API tables do not overflow a narrow viewport', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/docs');
  await expect(page.getByRole('heading', { name: 'HTTP API reference' })).toBeVisible();

  // The parameter tables are wide by nature; they scroll inside their own
  // container rather than pushing the document sideways.
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth
  );
  expect(overflow, `the docs page overflows horizontally by ${overflow}px`).toBeLessThanOrEqual(1);
});
