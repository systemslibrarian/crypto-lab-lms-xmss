import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';

test('pending comparison keeps keyboard focus and retires an edited draft', async ({ page }) => {
  test.setTimeout(220_000);
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('./');
  const panel = page.locator('#exhibit-ots');
  const compare = panel.getByRole('button', { name: 'Compare chain depths' });
  const status = panel.getByRole('status');
  const chains = panel.locator('#ots-chains');

  await page.getByRole('button', { name: 'Generate LMS Keypair' }).click();
  await expect(compare).toBeEnabled({ timeout: 180_000 });
  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (algorithm, data) => {
      crypto.subtle.digest = digest;
      await new Promise<void>(resolve => {
        window.addEventListener('finish-classroom-comparison', () => resolve(), { once: true });
      });
      return digest(algorithm, data);
    };
  });
  await compare.press('Enter');
  await expect(status).toHaveText('Comparing the displayed messages.');
  await expect(compare).toBeFocused();
  await expect(compare).toHaveAttribute('aria-disabled', 'true');
  await expect(chains).toBeEmpty();

  await panel.getByRole('textbox', { name: 'Example message A' }).fill('Updated classroom example');
  await expect(status).toHaveText('The earlier comparison is finishing. Its results will stay hidden.');
  await page.evaluate(() => window.dispatchEvent(new Event('finish-classroom-comparison')));
  await expect(compare).toBeEnabled();
  await expect(chains).toBeEmpty();
  await expect(status).toHaveText('Compare the current messages to see their chain depths.');

  await compare.press('Enter');
  await expect(status).toContainText('For these randomized inputs');
  await expect(compare).toBeFocused();
  await expect(panel.locator('.chain-row')).toHaveCount(10);
  const axe = await new AxeBuilder({ page }).include('#exhibit-ots')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
});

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
  const disclosure = panel.getByText('Read exact inputs and depths for this comparison', { exact: true });
  await disclosure.focus();
  await disclosure.press('Enter');
  await expect(panel.locator('#ots-identifier')).toBeVisible();
  const firstRandomizer = await panel.locator('#ots-randomizer-a').innerText();
  const message = 'Library firmware notice\nUpdate é';
  await panel.locator('#ots-msg-a').fill(message);
  await panel.locator('#ots-msg-b').fill(message);
  await expect(panel.locator('#ots-msg-a')).toHaveValue(message);
  await expect(panel.locator('#ots-msg-b')).toHaveValue(message);
  await expect(panel.locator('.chain-row')).toHaveCount(0);
  await expect(disclosure).toHaveCount(0);
  await compare.click();
  await expect(panel.locator('.chain-row')).toHaveCount(10);
  await disclosure.press('Enter');
  await expect(panel.locator('#ots-index')).toHaveText('00000000');
  await expect(panel.locator('#ots-domain')).toHaveText('8181');
  const identifier = await panel.locator('#ots-identifier').innerText();
  const prefix = Buffer.from(`${identifier}000000008181`, 'hex');
  const randomizerA = await panel.locator('#ots-randomizer-a').innerText();
  const randomizerB = await panel.locator('#ots-randomizer-b').innerText();
  expect(randomizerA).not.toBe(firstRandomizer);
  expect(randomizerA).not.toBe(randomizerB);
  const depths = [];
  for (const [sample, randomizer] of [['a', randomizerA], ['b', randomizerB]]) {
    expect(randomizer).toMatch(/^[a-f0-9]{64}$/);
    const digest = createHash('sha256').update(prefix).update(Buffer.from(randomizer, 'hex')).update(message, 'utf8').digest();
    const checksum = Buffer.alloc(2);
    checksum.writeUInt16BE(digest.reduce((sum, depth) => sum + 255 - depth, 0));
    await expect(panel.locator(`#ots-digest-${sample}`)).toHaveText(digest.toString('hex'));
    await expect(panel.locator(`#ots-checksum-${sample}`)).toHaveText(checksum.toString('hex'));
    depths.push(Buffer.concat([digest, checksum]));
  }
  const blocked = depths[1].filter((depth, index) => depth < depths[0][index]).length;
  await expect(panel.locator('#ots-note')).toContainText(`at ${blocked} of 34 positions`);
  for (const [row, index] of [0, 1, 2, 3, 4, 5, 6, 7, 32, 33].entries()) {
    await expect(panel.locator('.chain-depth').nth(row)).toHaveText(`d=${depths[0][index]}`);
    await expect(panel.locator('.chain-verdict').nth(row)).toContainText(`need d=${depths[1][index]}`);
  }
  const axe = await new AxeBuilder({ page }).include('#exhibit-ots')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
  await expect(publicState).toHaveText(originalState);

  await page.evaluate(() => {
    const digest = crypto.subtle.digest;
    crypto.subtle.digest = async () => {
      crypto.subtle.digest = digest;
      await new Promise<void>(resolve => {
        window.addEventListener('finish-replacement-key-request', () => resolve(), { once: true });
        document.documentElement.dataset.replacementDigestPending = 'true';
      });
      throw new Error('Classroom test: replacement key unavailable');
    };
  });
  await page.getByRole('button', { name: 'Generate LMS Keypair' }).click();
  await expect(compare).toBeDisabled();
  await expect(panel.locator('.chain-row')).toHaveCount(0);
  await expect(page.locator('html')).toHaveAttribute('data-replacement-digest-pending', 'true');
  await page.evaluate(() => window.dispatchEvent(new Event('finish-replacement-key-request')));
  await expect(page.locator('#lms-progress')).toHaveText('Key generation failed. Previous LMS keypair is still active.');
  await expect(compare).toBeEnabled();
  await compare.press('Enter');
  await expect(panel.locator('.chain-row')).toHaveCount(10);
  await expect(publicState).toHaveText(originalState);
});
