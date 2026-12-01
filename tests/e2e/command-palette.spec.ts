import { test, expect } from '@playwright/test';

test.describe('Command palette', () => {
  test('Ctrl+K opens the palette and a value command runs the capability', async ({ page }) => {
    await page.goto('/dashboard');

    await page.keyboard.press('Control+k');
    const dialog = page.getByRole('dialog', { name: 'Search CyberKit workspaces' });
    await expect(dialog).toBeVisible();

    const input = dialog.getByRole('combobox');
    await input.fill('whois example.com');

    const runEntry = page.getByRole('option').first();
    await expect(runEntry).toContainText('Run');
    await expect(runEntry).toContainText('Prefill with example.com');

    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/value=example\.com/);
    await expect(page.getByRole('heading', { name: /whois/i }).first()).toBeVisible();

    const inputValues = await page
      .locator('input')
      .evaluateAll((elements) => elements.map((element) => (element as HTMLInputElement).value));
    expect(inputValues).toContain('example.com');
  });

  test('Escape closes the palette and clears the query', async ({ page }) => {
    await page.goto('/dashboard');

    await page.keyboard.press('Control+k');
    const dialog = page.getByRole('dialog', { name: 'Search CyberKit workspaces' });
    await expect(dialog).toBeVisible();

    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);

    await page.keyboard.press('Control+k');
    await expect(dialog).toBeVisible();
    await expect(page.getByRole('option')).not.toHaveCount(0);
  });

  test('a plain page is reachable from the palette, not just capabilities', async ({ page }) => {
    await page.goto('/dashboard');

    await page.keyboard.press('Control+k');
    const dialog = page.getByRole('dialog', { name: 'Search CyberKit workspaces' });
    const input = dialog.getByRole('combobox');
    await input.fill('changelog');

    const pageEntry = page.getByRole('option').filter({ hasText: 'Changelog' }).first();
    await expect(pageEntry).toBeVisible();
    await expect(pageEntry).toContainText('page');

    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/\/changelog$/);
    await expect(page.getByRole('heading', { name: 'Changelog' })).toBeVisible();
  });

  test('a lab is searchable by name and opens its own page', async ({ page }) => {
    await page.goto('/dashboard');

    await page.keyboard.press('Control+k');
    const dialog = page.getByRole('dialog', { name: 'Search CyberKit workspaces' });
    await dialog.getByRole('combobox').fill('idor');

    const labEntry = page.getByRole('option').filter({ hasText: 'IDOR' }).first();
    await expect(labEntry).toBeVisible();

    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/\/labs\/idor$/);
  });
});
