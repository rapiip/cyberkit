import { test, expect } from '@playwright/test';

test.describe('Dashboard search', () => {
  test('results stay reachable by keyboard and Escape closes the list', async ({ page }) => {
    await page.goto('/dashboard');

    const input = page.getByRole('combobox', { name: 'Jump to a workflow, workspace, or tool' });
    await input.fill('hex');
    await expect(input).toHaveAttribute('aria-expanded', 'true');

    const results = page.locator('#dashboard-search-results');
    await expect(results).toBeVisible();

    // Tabbing out of the input must not close the list before the user can pick.
    await page.keyboard.press('Tab');
    await expect(results).toBeVisible();
    await expect(results.getByRole('button').first()).toBeFocused();

    await page.keyboard.press('Escape');
    await expect(results).toHaveCount(0);
    await expect(input).toHaveAttribute('aria-expanded', 'false');
  });

  test('an unmatched query explains the empty result instead of showing nothing', async ({ page }) => {
    await page.goto('/dashboard');
    await page.getByRole('combobox', { name: 'Jump to a workflow, workspace, or tool' }).fill('zzzznotathing');
    await expect(page.locator('#dashboard-search-results')).toContainText('No workspace or capability matched');
  });
});
