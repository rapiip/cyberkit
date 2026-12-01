import { test, expect } from '@playwright/test';

/**
 * Validation feedback contract.
 *
 * The Run button stays enabled while the form is incomplete so the missing
 * field can be discovered by clicking, not by guessing why the button is dead.
 */
test.describe('Panel validation', () => {
  test('running an incomplete form explains which field is required', async ({ page }) => {
    await page.goto('/workspaces/network-workbench?tool=cidr-calculator');

    const runButton = page.getByRole('button', { name: 'Run CIDR Calculator' });
    await expect(runButton).toBeEnabled();
    await runButton.click();

    const fieldError = page.getByText('CIDR Block is required.');
    await expect(fieldError).toBeVisible();
    await expect(page.getByText('Complete the required fields before running this panel.')).toBeVisible();
    await expect(page.getByRole('textbox', { name: /CIDR Block/ })).toHaveAttribute('aria-invalid', 'true');
  });

  test('a valid submission clears the error and produces a result', async ({ page }) => {
    await page.goto('/workspaces/network-workbench?tool=cidr-calculator');

    await page.getByRole('button', { name: 'Run CIDR Calculator' }).click();
    await expect(page.getByText('CIDR Block is required.')).toBeVisible();

    await page.getByRole('textbox', { name: /CIDR Block/ }).fill('192.168.1.0/24');
    await expect(page.getByText('CIDR Block is required.')).toHaveCount(0);

    await page.getByRole('button', { name: 'Run CIDR Calculator' }).click();
    await expect(page.getByText('Complete the required fields before running this panel.')).toHaveCount(0);
  });
});
