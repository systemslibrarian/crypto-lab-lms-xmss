import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const [width, text] of [[390, 16], [900, 32]] as const) {
  test(`the HSS jump focuses the hierarchy and marks its link at ${width}px with ${text}px text`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.goto('.');
    await page.addStyleTag({ content: `html { font-size: ${text}px; }` });
    const strip = page.getByRole('navigation', { name: 'Exhibits', exact: true });
    const link = strip.getByRole('link', { name: 'HSS Hierarchy' });
    const hierarchy = page.getByRole('region', { name: 'Exhibit 6: HSS Hierarchy' });

    await link.focus();
    await page.keyboard.press('Enter');

    await expect(page).toHaveURL(/#exhibit-4$/);
    await expect(hierarchy.getByRole('heading', { level: 2 })).toBeInViewport();
    await expect(link).toHaveAttribute('aria-current', 'true');
    await expect(strip.locator('[aria-current="true"]')).toHaveCount(1);
    await expect(hierarchy).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(hierarchy.getByRole('link', { name: /NIST SP 800-208/ })).toBeFocused();

    const scan = await new AxeBuilder({ page }).include('.exhibit-strip')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });
}
