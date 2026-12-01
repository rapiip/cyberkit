import { test, expect } from '@playwright/test';

/**
 * Hydration regressions.
 *
 * The workspace and settings pages are prerendered with empty local state. When
 * a component reads `localStorage` inside a `useState` initializer, the first
 * client render disagrees with the prerendered HTML and React throws the
 * hydration away, replacing the whole subtree. These tests seed storage the way
 * a returning visitor would have it and assert the page renders that data
 * without a hydration error.
 */

const RECIPE_KEY = 'cyberkit:pipeline-recipes:data-transformation';
const LAST_SYNCED_KEY = 'cyberkit:lastSyncedAt';

function collectErrors(page: import('@playwright/test').Page) {
  const errors: string[] = [];
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text());
  });
  page.on('pageerror', (error) => errors.push(error.message));
  return errors;
}

function hydrationErrors(errors: string[]) {
  return errors.filter((text) => /hydrat/i.test(text));
}

test('a stored pipeline recipe does not break hydration', async ({ page }) => {
  await page.addInitScript(
    ([key, value]) => window.localStorage.setItem(key, value),
    [RECIPE_KEY, JSON.stringify([{ id: 'r1', name: 'Saved recipe', steps: [] }])] as const
  );
  const errors = collectErrors(page);

  await page.goto('/workspaces/data-transformation');
  await expect(page.getByText('Saved recipe', { exact: true })).toBeVisible();
  await page.waitForTimeout(1500);

  expect(hydrationErrors(errors)).toEqual([]);
});

test('a stored last-synced timestamp does not break hydration', async ({ page }) => {
  await page.addInitScript(
    ([key, value]) => window.localStorage.setItem(key, value),
    [LAST_SYNCED_KEY, new Date('2026-01-02T03:04:05.000Z').toISOString()] as const
  );
  const errors = collectErrors(page);

  await page.goto('/settings');
  await expect(page.getByText('Last synced at:')).toContainText('Jan 2, 2026');
  await page.waitForTimeout(1500);

  expect(hydrationErrors(errors)).toEqual([]);
});
