import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the LMS deployment examples identify the documented Catalyst models and releases', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const example = page.getByText(/^Shipping examples:/);
  await expect(example.getByRole('link', {
    name: 'Catalyst C9610 with IOS XE 26.1.1a and C9350 and C9550 with IOS XE 26.2.1',
  })).toHaveAttribute('href', /cisco\.com\/.*post-quantum-cryptography\.html$/);
  await expect(example.getByRole('link', { name: '8000 Series Secure Routers' })).toBeVisible();
  expect((await new AxeBuilder({ page }).include('li:has(a[href*="post-quantum-cryptography.html"])')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations).toEqual([]);
});

test('ordinary LMS signature exposes its RFC field offsets and retires them on edit', async ({ page }) => {
  test.setTimeout(250_000);
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const fields = page.locator('#lms-signature-fields');
  const message = page.getByRole('region', { name: 'Exhibit 2: Signing Consumes State' })
    .getByRole('textbox', { name: 'Message', exact: true });
  const sign = page.getByRole('button', { name: 'Sign Message', exact: true });
  const status = page.locator('#lms-sign-status');

  await expect(fields).toBeHidden();
  await page.getByRole('button', { name: 'Generate LMS Keypair' }).click();
  await expect(page.getByRole('status', { name: 'LMS keygen progress' })).toHaveText('Ready', { timeout: 210_000 });
  await message.fill('Library notice\né');
  await sign.press('Enter');
  await expect(status).toContainText('Signed with q=0. Verify=valid.');
  await fields.getByText('Inspect the LMS signature fields', { exact: true }).press('Enter');
  const layout = fields.getByRole('listitem');
  await expect(layout).toHaveText([
    'Leaf index q: 0 (bytes 0–3, 4 bytes)',
    'LM-OTS signature, typecode 4 (bytes 4–1127, 1124 bytes)',
    'LMS typecode: 6 (bytes 1128–1131, 4 bytes)',
    'Authentication path (bytes 1132–1451, 320 bytes)',
  ]);
  await expect(page.locator('#lms-signature')).toHaveText(/^1452 bytes total\s+First 110 bytes in hex: 0000000000000004[0-9a-f]{204}$/);
  const scan = await new AxeBuilder({ page }).include('#lms-signature-fields')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await message.fill('Next library notice');
  await expect(fields).toBeHidden();
  await expect(layout).toHaveCount(0);
  await sign.press('Enter');
  await expect(status).toContainText('Signed with q=1. Verify=valid.');
  await fields.getByText('Inspect the LMS signature fields', { exact: true }).press('Enter');
  await expect(layout.first()).toHaveText('Leaf index q: 1 (bytes 0–3, 4 bytes)');
});
