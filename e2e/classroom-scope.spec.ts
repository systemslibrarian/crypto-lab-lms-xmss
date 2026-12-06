import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [380, 1200]) {
  test(`HSS, reuse and deployment guidance is visible and accessible at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('.');
    const reuse = page.locator('#exhibit-forgery');
    await expect(reuse.getByText(/selected sample count and the trial/)).toBeVisible();
    await expect(reuse.getByText(/no assurance that reuse is safe/)).toBeVisible();
    await expect(reuse.locator('#forge-verdict')).toBeEmpty();
    await expect(page.getByRole('status', { name: 'HSS signature result' })).toBeEmpty();
    const choice = page.getByRole('region', { name: 'Choosing a post-quantum signature scheme' });
    await expect(choice).toContainText('prevent its reuse after a crash or restore');
    const options = choice.getByRole('listitem');
    await expect(options).toHaveCount(2);
    await expect(options.first()).toContainText('Evaluate LMS or XMSS alongside stateless alternatives');
    await expect(options.last()).toContainText('Evaluate stateless ML-DSA or SLH-DSA');
    await expect(choice).toContainText('nonvolatile storage before releasing the signature or accepting another signing request');
    await expect(choice.getByRole('link', { name: 'NIST SP 800-208' })).toBeVisible();
    const result = await new AxeBuilder({ page })
      .include('.decision')
      .include('#exhibit-forgery')
      .include('#hss-state')
      .include('#hss-progress')
      .include('#hss-sig')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    expect(result.violations).toEqual([]);
  });
}
