import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('LM-OTS comparison shows digest and checksum depths without signing', async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('./');
  const panel = page.locator('#exhibit-ots');
  const compare = panel.getByRole('button', { name: 'Compare chain depths' });
  await expect(panel).toContainText('checksum supplies two more');
  await expect(panel).toContainText('without making signatures or consuming a signing index');
  await expect(panel.getByRole('textbox', { name: 'Example message A' })).toBeVisible();
  await expect(panel.getByRole('textbox', { name: 'Example message B' })).toBeVisible();
  await expect(compare).toBeDisabled();
  await page.getByRole('button', { name: 'Generate LMS Keypair' }).click();
  await expect(compare).toBeEnabled({ timeout: 100_000 });
  const publicState = page.locator('#lms-pk');
  const originalState = await publicState.innerText();
  await compare.click();
  await expect(panel.locator('.chain-row')).toHaveCount(10);
  await expect(panel.getByRole('group', { name: 'Winternitz depths for selected digest and checksum positions' })).toBeVisible();
  await expect(panel).toContainText('checksum 1');
  await expect(panel).toContainText('checksum 2');
  await expect(panel.locator('#ots-note')).toContainText(/at \d+ of 34 positions/);
  await expect(page.locator('#lms-signature')).toBeEmpty();
  await panel.locator('#ots-msg-b').fill('Library firmware notice');
  await expect(panel.locator('.chain-row')).toHaveCount(0);
  await compare.click();
  await expect(panel.locator('.chain-row')).toHaveCount(10);
  const axe = await new AxeBuilder({ page }).include('#exhibit-ots')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
  await expect(publicState).toHaveText(originalState);
});
