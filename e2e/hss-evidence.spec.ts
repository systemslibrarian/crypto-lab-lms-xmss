import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('honest HSS signing clears evidence when the message changes', async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto('.');
  await expect(page.getByText(/A failed child certification that consumes a root slot can make 1,024 message slots unavailable/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Generate HSS Keypair' })).toBeVisible();
  await page.getByRole('button', { name: 'Generate HSS Keypair' }).click();
  await expect(page.locator('#hss-progress')).toHaveText('Ready', { timeout: 220_000 });
  await page.locator('#hss-message').fill('Library firmware notice');
  await page.getByRole('button', { name: 'Sign with HSS' }).click();
  const result = page.getByRole('status', { name: 'HSS signature result' });
  await expect(result).toContainText('verify=valid');
  await expect(page.locator('#hss-state')).toContainText('Leaf q 1 / 1024');
  await expect(page.locator('#hss-state')).toContainText('Message slots unavailable 1');
  await page.locator('#hss-message').fill('Revised library firmware notice');
  await expect(result).toBeEmpty();
  const scan = await new AxeBuilder({ page })
    .include('#hss-sig')
    .include('#hss-message')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(scan.violations).toEqual([]);

  await page.evaluate(() => {
    const original = crypto.subtle.digest;
    crypto.subtle.digest = async () => {
      crypto.subtle.digest = original;
      await new Promise<void>((resolve) => {
        window.addEventListener('fail-replacement-keygen', () => resolve(), { once: true });
      });
      throw new Error('Classroom test: replacement generation failed');
    };
  });
  await page.getByRole('button', { name: 'Generate HSS Keypair' }).click();
  await expect(page.locator('#hss-state')).toContainText('Counters will appear when it is ready');
  await page.getByRole('button', { name: 'Sign with HSS' }).click();
  await expect(result).toHaveText('Wait for the new HSS keypair.');
  await page.evaluate(() => window.dispatchEvent(new Event('fail-replacement-keygen')));
  await expect(page.locator('#hss-progress')).toHaveText('Key generation failed. Previous HSS keypair is still active.');
  await expect(result).toBeEmpty();
  await expect(page.locator('#hss-state')).toContainText('Leaf q 1 / 1024');

  await page.evaluate(() => {
    const original = crypto.subtle.digest;
    crypto.subtle.digest = async () => {
      crypto.subtle.digest = original;
      throw new Error('Classroom test: signing operation failed after reservation');
    };
  });
  await page.getByRole('button', { name: 'Sign with HSS' }).click();
  await expect(result).toHaveText('Classroom test: signing operation failed after reservation');
  await expect(page.locator('#hss-state')).toContainText('Message slots unavailable 2');
  await expect(page.locator('#hss-state')).toContainText('Leaf q 2 / 1024');
  await expect(page.locator('#hss-state')).toContainText('Total remaining 32766');

  await page.getByRole('button', { name: 'Sign with HSS' }).click();
  await expect(result).toContainText('verify=valid');
  await expect(page.locator('#hss-state')).toContainText('Leaf q 3 / 1024');
  await expect(page.locator('#hss-state')).toContainText('Total remaining 32765');
});
