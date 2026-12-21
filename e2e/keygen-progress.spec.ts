import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const scheme of ['LMS', 'HSS'] as const) {
  test(`${scheme} makes its pending key generation observable before starting the hashes`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 850 });
    await page.goto('.');
    const lower = scheme.toLowerCase();
    const button = page.getByRole('button', { name: `Generate ${scheme} Keypair` });
    const status = page.getByRole('status', { name: `${scheme} keygen progress` });
    await button.focus();
    // Hold only the first classroom digest. The scheduled observation represents
    // work that must be able to run after key generation is requested.
    await button.evaluate(element => {
      let observationRan = false;
      setTimeout(() => { observationRan = true; }, 0);
      const digest = crypto.subtle.digest.bind(crypto.subtle);
      crypto.subtle.digest = async () => {
        document.documentElement.dataset.keygenObservationRan = String(observationRan);
        await new Promise<void>(resolve => {
          window.addEventListener('fail-classroom-keygen', () => resolve(), { once: true });
        });
        crypto.subtle.digest = digest;
        throw new Error('Classroom test: key generation unavailable');
      };
      (element as HTMLButtonElement).click();
    });
    await expect(page.locator('html')).toHaveAttribute('data-keygen-observation-ran', 'true');
    await expect(button).toHaveAttribute('aria-disabled', 'true');
    await expect(button).toBeFocused();
    await expect(status).toContainText(/Generating/i);
    const signingControls = page.locator('#btn-lms-sign, #btn-lms-sign-again');
    if (scheme === 'LMS') {
      for (const control of await signingControls.all()) {
        await expect(control).toHaveAttribute('aria-disabled', 'true');
        await control.press('Enter');
        await expect(page.locator('#lms-sign-status')).toHaveText('Wait for the new LMS keypair.');
        await expect(page.locator('#lms-signature')).toBeEmpty();
      }
      await button.focus();
    }
    const scope = scheme === 'LMS' ? '#exhibit-1' : '#exhibit-4';
    await expect(page.locator(scope).getByText('Key generation may take several minutes.', { exact: false })).toBeVisible();
    const axe = await new AxeBuilder({ page }).include(scope)
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(axe.violations).toEqual([]);
    await page.evaluate(() => window.dispatchEvent(new Event('fail-classroom-keygen')));
    await expect(status).toHaveText(`Key generation failed. No ${scheme} keypair is available.`);
    await expect(page.locator(`#btn-${lower}-keygen`)).toBeEnabled();
    await expect(button).toBeFocused();
    if (scheme === 'LMS') {
      await expect(page.locator('#lms-sign-status')).toBeEmpty({ timeout: 2000 });
      await signingControls.first().press('Enter');
      await expect(page.locator('#lms-sign-status')).toHaveText('Generate LMS keypair first.');
      await expect(page.locator('#lms-signature')).toBeEmpty();
      for (const control of await signingControls.all()) {
        await expect(control).toBeEnabled();
      }
    }
  });
}
