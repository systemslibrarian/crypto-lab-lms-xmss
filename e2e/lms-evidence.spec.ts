import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Locator } from '@playwright/test';
import { createHash } from 'node:crypto';

async function checkPublicMerklePath(path: Locator, q: number): Promise<void> {
  const summary = path.getByText('Read full authentication path hashes');
  await summary.focus();
  await summary.press('Enter');
  await expect(path.locator('#auth-root-hash')).toBeVisible();
  const identifier = await path.locator('#auth-identifier').innerText();
  const leafHash = await path.locator('#auth-leaf-hash').innerText();
  const root = await path.locator('#auth-root-hash').innerText();
  const siblings = await path.locator('#auth-sibling-hashes code').allTextContents();
  expect(identifier).toMatch(/^[a-f0-9]{32}$/);
  expect(siblings).toHaveLength(10);
  let current = leafHash;
  let node = 1024 + q;
  for (const sibling of siblings) {
    expect(sibling).toMatch(/^[a-f0-9]{64}$/);
    const parent = Math.floor(node / 2).toString(16).padStart(8, '0');
    const children = node % 2 === 0 ? current + sibling : sibling + current;
    current = createHash('sha256').update(Buffer.from(identifier + parent + '8383' + children, 'hex')).digest('hex');
    node = Math.floor(node / 2);
  }
  expect(current).toBe(root);
}

test('LMS signing and its authentication path follow the current message', async ({ page }) => {
  test.setTimeout(250_000);
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const message = page.locator('#lms-message');
  const status = page.locator('#lms-sign-status');
  const indexLog = page.locator('#lms-index-log');
  const path = page.locator('#auth-steps');
  const meter = page.getByRole('progressbar', { name: 'Signing index progress' });
  const exportButton = page.getByRole('button', { name: 'Export Secret State (Unsafe)' });
  const exportPreview = page.locator('#export-box');
  await expect(page.getByText(/up to 1,024 signatures/)).toBeVisible();
  await expect(page.getByText(/up to 32,768 successful message signatures/)).toBeVisible();
  await expect(exportButton).toBeDisabled();
  await expect(meter).toHaveAttribute('aria-valuemax', '1024');
  await page.locator('#btn-lms-keygen').click();
  await expect(page.locator('#lms-progress')).toHaveText('Ready', { timeout: 210_000 });
  await expect(exportButton).toBeEnabled();
  await expect(page.locator('#lms-pk')).toContainText('Merkle root in the public key');
  await expect(page.locator('#lms-pk')).toContainText('Public key typecodes LMS 6 · LM-OTS 4');
  const leaves = page.getByRole('group', { name: 'LMS leaf key grid' });
  const cursor = leaves.locator('button[tabindex="0"]');
  await expect(cursor).toHaveCount(1);
  await cursor.focus();
  await cursor.press('End');
  await expect(cursor).toHaveAttribute('data-leaf', '1023');
  await cursor.press('Home');
  await cursor.press('ArrowRight');
  await expect(cursor).toHaveAttribute('data-leaf', '1');
  await cursor.press('ArrowLeft');
  await expect(cursor).toBeFocused();
  await cursor.press('Enter');
  await expect(page.locator('#leaf-info')).toHaveText('Leaf 0: available • next signing index');
  await cursor.press('Tab');
  await expect(leaves.locator('button:focus')).toHaveCount(0);

  await message.fill('Library notice A');
  const sign = page.getByRole('button', { name: 'Sign Message', exact: true });
  const signAgain = page.getByRole('button', { name: 'Sign Again', exact: true });
  await page.evaluate(() => {
    const original = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (algorithm, data) => {
      crypto.subtle.digest = original;
      await new Promise<void>(resolve => {
        window.addEventListener('complete-lms-signing', () => resolve(), { once: true });
      });
      return original(algorithm, data);
    };
  });
  await sign.press('Enter');
  await expect(page.locator('#btn-lms-sign')).toBeFocused({ timeout: 1500 });
  await expect(sign).toHaveAttribute('aria-disabled', 'true');
  await expect(signAgain).toHaveAttribute('aria-disabled', 'true');
  await expect(status).toHaveText('Signing the displayed message.');
  await page.keyboard.press('Enter');
  await signAgain.evaluate(node => (node as HTMLButtonElement).click());
  const replace = page.getByRole('button', { name: 'Generate LMS Keypair' });
  await replace.press('Enter');
  await expect(page.locator('#lms-progress')).toHaveText('Ready');
  await expect(replace).toHaveAttribute('aria-disabled', 'true');
  await expect(replace).toBeFocused();
  await sign.focus();
  await page.evaluate(() => window.dispatchEvent(new Event('complete-lms-signing')));
  await expect(status).toContainText('Signed with q=0. Verify=valid.');
  const preview = page.locator('#lms-signature');
  expect(await preview.getAttribute('role')).toBeNull();
  await expect(preview).toHaveText(/^1452 bytes total\s+First 110 bytes in hex: 00000000[0-9a-f]{212}$/);
  await expect(sign).toBeFocused();
  await expect(sign).toBeEnabled();
  await expect(signAgain).toBeEnabled();
  await expect(replace).toBeEnabled();
  await expect(meter).toHaveAttribute('aria-valuenow', '1');
  await expect(indexLog).toHaveText('Classroom index log saved in this browser (1 used).');
  await expect(page.locator('#leaf-info')).toHaveText('Leaf 0: USED (unsafe to reuse)');
  await expect(path).toContainText('Start: leaf q=0');
  await expect(path.locator('.climb-row')).toHaveCount(10);
  await expect(path).toContainText('matched the computed root to T[1]');
  await expect(page.locator('#auth-tree')).toContainText('showing stored hashes');
  await checkPublicMerklePath(path, 0);
  const pathAccessibility = await new AxeBuilder({ page }).include('#exhibit-1').include('#exhibit-auth')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(pathAccessibility.violations).toEqual([]);
  await expect(path.locator('.climb-row').first().locator('.climb-node')).toHaveText([/node 1024/, /sib 1025/]);
  await expect(path.locator('.climb-row').first()).toContainText('Hash left to right → parent 512');
  await message.fill('Library notice B');
  await expect(status).toBeEmpty();
  await expect(page.locator('#lms-signature')).toBeEmpty();
  await expect(path).toContainText('Sign a message in Exhibit 2');
  await expect(path).not.toContainText('matched the computed root');
  await expect(path.locator('.auth-hashes')).toHaveCount(0);
  await page.evaluate(() => {
    const original = Storage.prototype.setItem;
    Storage.prototype.setItem = function (key, value) {
      if (key.startsWith('lms-used-')) {
        Storage.prototype.setItem = original;
        throw new DOMException('Classroom test: storage blocked', 'QuotaExceededError');
      }
      return original.call(this, key, value);
    };
  });
  await page.getByRole('button', { name: 'Sign Again', exact: true }).click();
  await expect(status).toContainText('Signed with q=1. Verify=valid.');
  await expect(indexLog).toContainText('The classroom index log could not be saved.');
  await expect(indexLog).toHaveAttribute('role', 'status');
  await expect(leaves.locator('button[data-leaf="1"]')).toHaveAccessibleName(/leaf 1, used/);
  await expect(status).not.toContainText('same message');
  await expect(path).toContainText('Start: leaf q=1');
  await expect(path.locator('.climb-row').first().locator('.climb-node')).toHaveText([/sib 1024/, /node 1025/]);
  await expect(path.locator('.climb-row').first()).toContainText('Hash left to right → parent 512');
  await checkPublicMerklePath(path, 1);
  await message.fill('Library notice C');
  await page.evaluate(() => {
    const digest = crypto.subtle.digest;
    crypto.subtle.digest = async () => {
      crypto.subtle.digest = digest;
      throw new Error('Classroom test: signing failed after reserving a leaf');
    };
  });
  await page.getByRole('button', { name: 'Sign Again', exact: true }).click();
  await expect(status).toHaveText(
    'Signing stopped. No signature is shown. 1 message slot became unavailable. Sign again with the next available slot.',
  );
  await expect(page.locator('#lms-pk')).toContainText('Slots at or above q 1021 / 1024');
  await expect(meter).toHaveAttribute('aria-valuenow', '3');
  await expect(meter).toHaveAttribute('aria-valuetext', 'Next index 3 of 1024 slots');
  await expect(leaves.locator('button[data-leaf="2"]')).toHaveAccessibleName(/leaf 2, used/);
  await expect(page.locator('#lms-signature')).toBeEmpty();
  await expect(path).toContainText('Sign a message in Exhibit 2');
  await exportButton.click();
  expect(await exportPreview.evaluate(field => (field as HTMLTextAreaElement).value.length > 0)).toBe(true);
  await page.evaluate(() => {
    const original = crypto.subtle.digest;
    crypto.subtle.digest = async () => {
      crypto.subtle.digest = original;
      await new Promise<void>(resolve => {
        window.addEventListener('fail-lms-replacement-keygen', () => resolve(), { once: true });
        document.documentElement.dataset.replacementDigestPending = 'true';
      });
      throw new Error('Classroom test: replacement LMS key generation failed');
    };
  });
  await page.locator('#btn-lms-keygen').click();
  await expect(exportButton).toBeDisabled();
  expect(await exportPreview.evaluate(field => (field as HTMLTextAreaElement).value === '')).toBe(true);
  await expect(status).toBeEmpty();
  await expect(path).toContainText('Sign a message in Exhibit 2');
  await expect(page.locator('html')).toHaveAttribute('data-replacement-digest-pending', 'true');
  await page.evaluate(() => window.dispatchEvent(new Event('fail-lms-replacement-keygen')));
  await expect(page.locator('#lms-progress')).toHaveText('Key generation failed. Previous LMS keypair is still active.');
  await expect(exportButton).toBeEnabled();
  expect(await exportPreview.evaluate(field => (field as HTMLTextAreaElement).value === '')).toBe(true);
});

test('deployment guidance bounds the browser evidence', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const guidance = page.locator('#implementation-protection-note');
  await expect(guidance).toContainText('verify freshly generated signatures before release');
  await expect(guidance).toContainText('durable, atomic leaf reservation');
  await expect(guidance).toContainText('Physical fault resistance requires evidence from the deployed device');
  const randomizer = page.locator('#randomizer-note');
  await expect(randomizer).toContainText('RFC 8554 requires C to be unpredictable when chosen');
  await expect(randomizer).toContainText('The signature carries C so the verifier can recompute the message hash.');
  const exportScope = page.locator('#export-scope');
  await expect(exportScope.getByRole('link', { name: 'NIST SP 800-208 §8.1' }))
    .toHaveAttribute('href', /NIST\.SP\.800-208\.pdf#page=37$/);
  await expect(page.getByRole('button', { name: 'Export Secret State (Unsafe)' }))
    .toHaveAccessibleDescription(/intentionally outside NIST SP 800-208 §8\.1.*including encrypted exports/);
  await expect(page.locator('#forge-sig')).toHaveAccessibleName('Forged classroom signature preview');
  const scan = await new AxeBuilder({ page }).include('#implementation-protection-note').include('#randomizer-note').include('#export-scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('an interrupted ordinary LMS signature identifies the reserved slot and allows retry', async ({ page }) => {
  test.setTimeout(250_000);
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('#btn-lms-keygen').press('Enter');
  await expect(page.locator('#lms-progress')).toHaveText('Ready', { timeout: 210_000 });
  const sign = page.getByRole('button', { name: 'Sign Message', exact: true });
  const status = page.locator('#lms-sign-status');
  const preview = page.locator('#lms-signature');
  const meter = page.getByRole('progressbar', { name: 'Signing index progress' });

  await sign.press('Enter');
  await expect(status).toContainText('Signed with q=0. Verify=valid.');
  await expect(preview).toContainText('1452 bytes total');
  await page.evaluate(() => {
    const digest = crypto.subtle.digest;
    crypto.subtle.digest = async () => {
      crypto.subtle.digest = digest;
      throw new Error('Classroom digest interrupted');
    };
  });
  await sign.press('Enter');
  await expect(status).toHaveText(
    'Signing stopped. No signature is shown. 1 message slot became unavailable. Sign again with the next available slot.',
  );
  await expect(status).toHaveAttribute('role', 'status');
  await expect(preview).toBeEmpty();
  await expect(meter).toHaveAttribute('aria-valuenow', '2');
  await expect(sign).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#lms-sign-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await sign.press('Enter');
  await expect(status).toContainText('Signed with q=2. Verify=valid. Remaining=1021.');
  await expect(meter).toHaveAttribute('aria-valuenow', '3');
  await checkPublicMerklePath(page.locator('#auth-steps'), 2);

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (algorithm, data) => {
      crypto.subtle.digest = digest;
      await new Promise<void>(resolve => window.addEventListener('complete-retired-lms-request', () => resolve(), { once: true }));
      return digest(algorithm, data);
    };
  });
  await sign.press('Enter');
  await expect(status).toHaveText('Signing the displayed message.');
  const message = page.locator('#lms-message');
  await message.fill('An edited classroom notice');
  await expect(status).toHaveText('The earlier request is still finishing. Its reserved leaf remains used.');
  await expect(message).toHaveAccessibleDescription(/UTF-8.*line feed \(LF\)\.$/);
  await expect(preview).toBeEmpty();
  await expect(sign).toBeDisabled();
  await page.evaluate(() => window.dispatchEvent(new Event('complete-retired-lms-request')));
  await expect(status).toHaveText('The earlier request finished. 1 message slot became unavailable. Sign again to check the edited message.');
  await expect(meter).toHaveAttribute('aria-valuenow', '4');
  await expect(preview).toBeEmpty();
  await expect(sign).toBeEnabled();
  await sign.press('Enter');
  await expect(status).toContainText('Signed with q=4. Verify=valid. Remaining=1019.');
});

test('ordinary LMS authentication path announces a short verdict and retires on edit', async ({ page }) => {
  test.setTimeout(250_000);
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const details = page.getByRole('region', { name: 'Authentication path details' });
  const announcement = page.getByRole('status', { name: 'Authentication path status' });
  await expect(details).not.toHaveAttribute('aria-live');
  await expect(announcement).toBeEmpty();

  await page.getByRole('button', { name: 'Generate LMS Keypair' }).click();
  await expect(page.locator('#lms-progress')).toHaveText('Ready', { timeout: 210_000 });
  const message = page.locator('#lms-message');
  await message.fill('Café notice');
  const sign = page.getByRole('button', { name: 'Sign Message', exact: true });
  await sign.press('Enter');
  await expect(announcement).toHaveText('Verified authentication path for q=0. 10 sibling hashes rebuild the public root.');
  await expect(sign).toBeFocused();
  await expect(details.locator('.climb-row')).toHaveCount(10);
  await checkPublicMerklePath(details, 0);
  const scan = await new AxeBuilder({ page }).include('#exhibit-auth')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await message.fill('Café notice, revised');
  await expect(announcement).toHaveText('Previous authentication path cleared.');
  await expect(details.locator('#auth-sibling-hashes')).toHaveCount(0);
  await expect(details).not.toContainText('matched the computed root');
  await page.getByRole('button', { name: 'Sign Again', exact: true }).press('Enter');
  await expect(announcement).toHaveText('Verified authentication path for q=1. 10 sibling hashes rebuild the public root.');
  await checkPublicMerklePath(details, 1);
});

test('editing during signing with the last LMS leaf explains exhaustion', async ({ page }) => {
  test.setTimeout(250_000);
  await page.setViewportSize({ width: 390, height: 850 });
  await page.addInitScript(() => {
    const original = Storage.prototype.getItem;
    Storage.prototype.getItem = function (key) {
      if (!key.startsWith('lms-used-')) return original.call(this, key);
      Storage.prototype.getItem = original;
      return JSON.stringify(Array.from({ length: 1023 }, (_, index) => index));
    };
  });
  await page.goto('.');
  const generate = page.getByRole('button', { name: 'Generate LMS Keypair' });
  await generate.press('Enter');
  await expect(page.locator('#lms-progress')).toHaveText('Ready', { timeout: 210_000 });
  const meter = page.getByRole('progressbar', { name: 'Signing index progress' });
  await expect(meter).toHaveAttribute('aria-valuenow', '1023');

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (algorithm, data) => {
      crypto.subtle.digest = digest;
      await new Promise<void>(resolve => {
        document.addEventListener('finish-last-classroom-lms', () => resolve(), { once: true });
        document.documentElement.dataset.lastLmsPending = 'true';
      });
      return digest(algorithm, data);
    };
  });

  const sign = page.getByRole('button', { name: 'Sign Message', exact: true });
  const status = page.locator('#lms-sign-status');
  await sign.press('Enter');
  await expect(page.locator('html')).toHaveAttribute('data-last-lms-pending', 'true');
  await page.locator('#lms-message').fill('A new classroom notice');
  await expect(status).toContainText('The earlier request is still finishing');
  await page.evaluate(() => document.dispatchEvent(new Event('finish-last-classroom-lms')));
  await expect(meter).toHaveAttribute('aria-valuetext', 'Signing index exhausted');
  await expect(page.locator('#lms-signature')).toBeEmpty();
  await expect(status).toHaveText('The earlier request finished. 1 message slot became unavailable. Generate a new LMS keypair.');
  const scan = await new AxeBuilder({ page }).include('#lms-sign-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
