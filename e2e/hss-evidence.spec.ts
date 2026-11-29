import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('honest HSS signing clears evidence when the message changes', async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto('.');
  await expect(page.getByRole('button', { name: 'Generate HSS Keypair' })).toBeVisible();
  await page.getByRole('button', { name: 'Generate HSS Keypair' }).click();
  await expect(page.locator('#hss-progress')).toHaveText('Ready', { timeout: 220_000 });
  await page.locator('#hss-message').fill('Library firmware notice');
  await page.getByRole('button', { name: 'Sign with HSS' }).click();
  const result = page.getByRole('status', { name: 'HSS signature result' });
  await expect(result).toContainText('verify=valid');
  await expect(page.locator('#hss-state')).toContainText('Leaf q 1 / 1024');
  await page.locator('#hss-message').fill('Revised library firmware notice');
  await expect(result).toBeEmpty();
  const scan = await new AxeBuilder({ page })
    .include('#hss-sig')
    .include('#hss-message')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(scan.violations).toEqual([]);
});
