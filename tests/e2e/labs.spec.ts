import { test, expect } from '@playwright/test';

test.describe('Security labs progress', () => {
  test('solving the IDOR lab marks it complete, ownership check blocks 403, and badge survives reload', async ({ page }) => {
    await page.goto('/labs/idor');

    await page.getByRole('button', { name: '1002', exact: true }).click();
    await page.getByRole('button', { name: 'Send', exact: true }).click();

    await expect(page.getByText('Broken access control.')).toBeVisible();
    await expect(page.getByText('Lab complete.')).toBeVisible();

    // Enable the defense and confirm the same foreign invoice is blocked with 403.
    await page.getByRole('switch', { name: /ownership check/i }).click();
    await page.getByRole('button', { name: 'Send', exact: true }).click();
    await expect(page.getByText('403', { exact: true })).toBeVisible();

    await page.reload();
    await expect(page.getByText('Lab complete.')).toBeVisible();

    await page.goto('/labs');
    await expect(page.getByText('1 of 9 labs completed')).toBeVisible();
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

  test('SSRF lab leaks metadata when unguarded and blocks it when egress guard is enabled', async ({ page }) => {
    await page.goto('/labs/ssrf');

    await page.getByRole('button', { name: 'AWS IMDSv1 Metadata' }).click();
    await page.getByRole('button', { name: 'Fetch', exact: true }).click();
    await expect(page.getByText('SSRF leak triggered.')).toBeVisible();
    await expect(page.getByText('Lab complete.')).toBeVisible();

    await page.getByRole('switch', { name: /ssrf guard/i }).click();
    await page.getByRole('button', { name: 'Fetch', exact: true }).click();
    await expect(page.getByText('Blocked cleanly.')).toBeVisible();
  });

  test('JWT lab grants forged admin when unverified and rejects it under strict verification', async ({ page }) => {
    await page.goto('/labs/jwt');

    await page.getByRole('button', { name: /alg: none downgrade/i }).click();
    await page.getByRole('button', { name: /send bearer token/i }).click();
    await expect(page.getByText('Privilege escalation succeeded.')).toBeVisible();
    await expect(page.getByText('Lab complete.')).toBeVisible();

    await page.getByRole('switch', { name: /strict jwt verification/i }).click();
    await page.getByRole('button', { name: /send bearer token/i }).click();
    await expect(page.getByText('Forgery blocked.')).toBeVisible();
  });
});
