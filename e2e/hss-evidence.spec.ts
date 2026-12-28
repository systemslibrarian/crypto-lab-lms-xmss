import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('honest HSS signing clears evidence when the message changes', async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto('.');
  await expect(page.getByText(/A failed child certification that consumes a root slot can make 1,024 message slots unavailable/)).toBeVisible();
  await expect(page.getByText(/Predict the signature size before signing/)).toContainText('4 bytes for the signed-key count (1), 1,292 for the root signature, 56 for the child public key and 1,452');
  await expect(page.getByRole('button', { name: 'Generate HSS Keypair' })).toBeVisible();
  await page.getByRole('button', { name: 'Generate HSS Keypair' }).click();
  await expect(page.locator('#hss-progress')).toHaveText('Ready', { timeout: 220_000 });
  const state = page.locator('#hss-state');
  await expect(state).toContainText('Root certification slots consumed 1 / 32');
  await expect(state).toContainText('Active child message slots consumed 0 / 1024');
  await expect(state).toContainText('Total remaining 32768');
  await expect(page.getByRole('link', { name: 'RFC 8554 §6.2' })).toHaveAttribute('href', /#section-6.2$/);
  await page.locator('#hss-message').fill('Library firmware\nnotice');
  const sign = page.getByRole('button', { name: 'Sign with HSS' });
  await page.evaluate(() => {
    const original = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (algorithm, data) => {
      crypto.subtle.digest = original;
      await new Promise<void>(resolve => window.addEventListener('complete-classroom-signing', () => resolve(), { once: true }));
      return original(algorithm, data);
    };
  });
  await sign.press('Enter');
  await expect(sign).toHaveAttribute('aria-disabled', 'true');
  await expect(sign).toBeFocused();
  await page.keyboard.press('Enter');
  const replace = page.getByRole('button', { name: 'Generate HSS Keypair' });
  await replace.press('Enter');
  await expect(page.locator('#hss-progress')).toHaveText('Ready');
  await expect(replace).toHaveAttribute('aria-disabled', 'true');
  await expect(replace).toBeFocused();
  await sign.focus();
  await page.evaluate(() => window.dispatchEvent(new Event('complete-classroom-signing')));
  const result = page.getByRole('status', { name: 'HSS signature result' });
  const preview = page.locator('#hss-sig');
  const message = page.locator('#hss-message');
  await expect(result).toHaveText('Signature generated and verified for the current message.');
  await expect(preview).toHaveText(/^2804 bytes total\s+First 110 bytes in hex: 00000001[0-9a-f]{212}$/);
  await expect(message).toHaveAccessibleDescription(/UTF-8.*line feed \(LF\)\.$/);
  expect(await preview.getAttribute('role')).toBeNull();
  await expect(sign).toBeEnabled();
  await expect(replace).toBeEnabled();
  await expect(sign).toBeFocused();
  await expect(page.locator('#hss-state')).toContainText('Active child message slots consumed 1 / 1024');
  await expect(page.locator('#hss-state')).toContainText('Message slots unavailable 1');
  await expect(state).toContainText('Root certification slots consumed 1 / 32');
  await expect(state).toContainText('Total remaining 32767');
  await message.fill('Revised library firmware notice');
  await expect(result).toBeEmpty();
  await expect(preview).toBeEmpty();
  const scan = await new AxeBuilder({ page })
    .include('#hss-sig')
    .include('#hss-sign-status')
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
        document.documentElement.dataset.replacementDigestPending = 'true';
      });
      throw new Error('Classroom test: replacement generation failed');
    };
  });
  await page.getByRole('button', { name: 'Generate HSS Keypair' }).click();
  await expect(page.locator('#hss-state')).toContainText('Counters will appear when it is ready');
  await page.getByRole('button', { name: 'Sign with HSS' }).click();
  await expect(result).toHaveText('Wait for the new HSS keypair.');
  await expect(page.locator('html')).toHaveAttribute('data-replacement-digest-pending', 'true');
  await page.evaluate(() => window.dispatchEvent(new Event('fail-replacement-keygen')));
  await expect(page.locator('#hss-progress')).toHaveText('Key generation failed. Previous HSS keypair is still active.');
  await expect(result).toBeEmpty();
  await expect(page.locator('#hss-state')).toContainText('Active child message slots consumed 1 / 1024');

  await page.evaluate(() => {
    const original = crypto.subtle.digest;
    crypto.subtle.digest = async () => {
      crypto.subtle.digest = original;
      throw new Error('Classroom test: signing operation failed after reservation');
    };
  });
  await page.getByRole('button', { name: 'Sign with HSS' }).click();
  await expect(result).toHaveText('Signing stopped. No signature is shown. 1 message slot became unavailable. Sign again with the next available slot.');
  await expect(page.locator('#hss-state')).toContainText('Message slots unavailable 2');
  await expect(page.locator('#hss-state')).toContainText('Active child message slots consumed 2 / 1024');
  await expect(page.locator('#hss-state')).toContainText('Total remaining 32766');

  await page.getByRole('button', { name: 'Sign with HSS' }).click();
  await expect(result).toHaveText('Signature generated and verified for the current message.');
  await expect(page.locator('#hss-state')).toContainText('Active child message slots consumed 3 / 1024');
  await expect(page.locator('#hss-state')).toContainText('Total remaining 32765');

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (algorithm, data) => {
      crypto.subtle.digest = digest;
      await new Promise<void>(resolve => window.addEventListener('finish-edited-hss', () => resolve(), { once: true }));
      return digest(algorithm, data);
    };
  });
  await sign.press('Enter');
  await expect(sign).toHaveAttribute('aria-disabled', 'true');
  await message.fill('Current firmware notice');
  await expect(result).toHaveText('The earlier signing request is still finishing.');
  await expect(preview).toBeEmpty();
  await page.evaluate(() => window.dispatchEvent(new Event('finish-edited-hss')));
  await expect(result).toHaveText('The earlier request finished. 1 message slot became unavailable. Sign again to check the edited message.');
  await expect(preview).toBeEmpty();
  await expect(page.locator('#hss-state')).toContainText('Active child message slots consumed 4 / 1024');
  await sign.press('Enter');
  await expect(result).toHaveText('Signature generated and verified for the current message.');
  await expect(page.locator('#hss-state')).toContainText('Active child message slots consumed 5 / 1024');
});

for (const scheme of ['LMS', 'HSS']) {
  test(`${scheme} key generation preserves keyboard focus while a request is pending`, async ({ page }) => {
    await page.addInitScript(() => {
      let calls = 0;
      document.addEventListener('check-generation-calls', () => {
        document.documentElement.dataset.generationCalls = String(calls);
      });
      const getRandomValues = Crypto.prototype.getRandomValues;
      Crypto.prototype.getRandomValues = function <T extends ArrayBufferView | null>(array: T): T {
        if (array instanceof Uint8Array && array.length === 16) calls += 1;
        return getRandomValues.call(this, array) as T;
      };
      SubtleCrypto.prototype.digest = async () => {
        await new Promise<void>(resolve => {
          document.addEventListener('fail-classroom-generation', () => {
            delete document.documentElement.dataset.classroomDigestPending;
            resolve();
          }, { once: true });
          document.documentElement.dataset.classroomDigestPending = 'true';
        });
        throw new Error('Classroom key generation refused');
      };
    });
    await page.goto('.');
    const generate = page.locator(`#btn-${scheme.toLowerCase()}-keygen`);
    const progress = page.getByRole('status', { name: `${scheme} keygen progress` });

    await generate.focus();
    await page.keyboard.press('Enter');
    await expect(progress).toContainText(/Generating/);
    await expect(generate).toBeFocused();
    await expect(generate).toHaveAccessibleName(`Generate ${scheme} Keypair`);
    await expect(generate).toBeDisabled();
    await page.keyboard.press('Enter');
    await page.evaluate(() => document.dispatchEvent(new Event('check-generation-calls')));
    await expect(page.locator('html')).toHaveAttribute('data-generation-calls', '1');

    await expect(page.locator('html')).toHaveAttribute('data-classroom-digest-pending', 'true');
    await page.evaluate(() => document.dispatchEvent(new Event('fail-classroom-generation')));
    await expect(progress).toHaveText(`Key generation failed. No ${scheme} keypair is available.`);
    await expect(generate).toBeEnabled();
    await expect(generate).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(progress).toContainText(/Generating/);
    await page.evaluate(() => document.dispatchEvent(new Event('check-generation-calls')));
    await expect(page.locator('html')).toHaveAttribute('data-generation-calls', '2');
    const scan = await new AxeBuilder({ page }).include(`#btn-${scheme.toLowerCase()}-keygen`)
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
    await expect(page.locator('html')).toHaveAttribute('data-classroom-digest-pending', 'true');
    await page.evaluate(() => document.dispatchEvent(new Event('fail-classroom-generation')));
    await expect(generate).toBeEnabled();
  });
}

test('the LMS and HSS signing inputs preserve the displayed UTF-8 message', async ({ page }) => {
  await page.goto('.');
  for (const id of ['lms', 'hss']) {
    const field = page.locator(`#${id}-message`);
    await field.fill('A\nB');
    await expect(field).toHaveValue('A\nB');
    await expect(field).toHaveAccessibleDescription(/UTF-8.*line feed/);
    const bytes = await field.evaluate((el: HTMLTextAreaElement) => Array.from(new TextEncoder().encode(el.value)));
    expect(bytes).toEqual([0x41, 0x0a, 0x42]);
    await field.fill('AB');
    await expect(field).toHaveValue('AB');
  }
});
