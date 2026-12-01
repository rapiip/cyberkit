import { test, expect } from '@playwright/test';

test.describe('Security labs progress', () => {
  test('solving the IDOR lab marks it complete and the badge survives a reload', async ({ page }) => {
    await page.goto('/labs/idor');

    await page.getByRole('button', { name: '1002', exact: true }).click();
    await page.getByRole('switch', { name: /ownership check/i }).click();
    await page.getByRole('button', { name: 'Send', exact: true }).click();

    await expect(page.getByText('Broken access control.')).toBeVisible();
    await expect(page.getByText('Lab complete.')).toBeVisible();

    await page.reload();
    await expect(page.getByText('Lab complete.')).toBeVisible();

    await page.goto('/labs');
    await expect(page.getByText('1 of 7 labs completed')).toBeVisible();
    await expect(page.getByText('Completed', { exact: true })).toHaveCount(1);
  });

  test('stored XSS lab flags a persisted payload only while raw rendering is on', async ({ page }) => {
    await page.goto('/labs/stored-xss');

    await page.getByRole('button', { name: 'Image onerror' }).click();
    await page.getByRole('button', { name: /store comment/i }).click();

    await expect(page.getByText('Stored payload is live for every visitor')).toBeVisible();

    await page.getByRole('button', { name: /encoded render/i }).click();
    await expect(page.getByText('Stored payload is live for every visitor')).toHaveCount(0);
  });
});
