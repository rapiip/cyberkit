import { test, expect } from '@playwright/test';

test.describe('Favorites', () => {
  test('starring a panel lists it on the favorites page and survives a reload', async ({ page }) => {
    await page.goto('/workspaces/data-transformation?tool=hex-converter');

    await page.getByRole('button', { name: 'Add Hex Encoder/Decoder to favorites' }).click();
    await expect(page.getByRole('button', { name: 'Remove Hex Encoder/Decoder from favorites' })).toBeVisible();

    await page.goto('/favorites');
    await expect(page.getByRole('heading', { name: 'Favorites', level: 1 })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Hex Encoder/Decoder' })).toBeVisible();

    await page.reload();
    await expect(page.getByRole('heading', { name: 'Hex Encoder/Decoder' })).toBeVisible();

    await page.getByRole('button', { name: 'Remove Hex Encoder/Decoder from favorites' }).click();
    await expect(page.getByText('No favorites yet')).toBeVisible();
  });
});
