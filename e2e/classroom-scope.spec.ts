import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [380, 1200]) {
  test(`HSS and reuse lesson scope is visible and accessible at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('.');
    const reuse = page.locator('#exhibit-forgery');
    await expect(reuse.getByText(/selected sample count and the trial/)).toBeVisible();
    await expect(reuse.getByText(/no assurance that reuse is safe/)).toBeVisible();
    await expect(reuse.locator('#forge-verdict')).toBeEmpty();
    await expect(page.getByRole('status', { name: 'HSS signature result' })).toBeEmpty();
    const result = await new AxeBuilder({ page })
      .include('#exhibit-forgery')
      .include('#hss-state')
      .include('#hss-progress')
      .include('#hss-sig')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    expect(result.violations).toEqual([]);
  });
}
