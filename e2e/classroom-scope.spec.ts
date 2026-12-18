import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [380, 1200]) {
  test(`HSS, reuse and deployment guidance is visible and accessible at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('.');
    await expect(page.locator('meta[property="og:description"]')).toHaveAttribute(
      'content', /can enable forgery.*finite search budget/,
    );
    const introduction = page.getByRole('region', { name: 'How to read this demo' });
    await expect(introduction).toContainText('key can be used for at most one signing operation');
    await expect(introduction).toContainText('Signing the same message again also requires a fresh index');
    await expect(introduction).toContainText('Any reuse violates the single-use requirement');
    await expect(introduction).toContainText('multiple signatures from one reused index');
    await expect(introduction).toContainText('configured sample count and search budget');
    const reuse = page.locator('#exhibit-forgery');
    await expect(reuse.getByText(/selected sample count and the trial/)).toBeVisible();
    await expect(reuse.getByText(/no assurance that reuse is safe/)).toBeVisible();
    await expect(reuse.locator('#forge-verdict')).toBeEmpty();
    const hss = page.getByRole('region', { name: 'Exhibit 6: HSS Hierarchy' });
    await expect(hss).toContainText('The root signs each child public key once.');
    await expect(hss).toContainText('Carrying an existing certificate uses no additional root leaf.');
    await expect(hss.getByRole('link', { name: 'NIST SP 800-208 §8.1, note 9' }))
      .toHaveAttribute('href', /NIST\.SP\.800-208\.pdf#page=37$/);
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
      .include('.framing')
      .include('.decision')
      .include('#exhibit-forgery')
      .include('#exhibit-4')
      .include('#hss-progress')
      .include('#hss-sig')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    expect(result.violations).toEqual([]);
  });
}

test('changing the trial inputs clears the previous result', async ({ page }) => {
  await page.goto('.');
  const verdict = page.locator('#forge-verdict');
  const signature = page.locator('#forge-sig');
  const steps = page.locator('#forge-steps');
  const reach = page.locator('#forge-reach');
  for (const input of ['#forge-target', '#forge-reuse']) {
    // Seed the visible result only. The test exercises retirement without launching a trial.
    await page.evaluate(() => {
      document.querySelector('#forge-verdict')!.textContent = 'Prior classroom result';
      document.querySelector('#forge-sig')!.textContent = 'Prior classroom bytes';
      const step = document.createElement('li');
      step.textContent = 'Prior classroom step';
      document.querySelector('#forge-steps')!.append(step);
      document.querySelector<HTMLElement>('#forge-reach')!.hidden = false;
    });
    if (input === '#forge-target') {
      await page.locator(input).fill('Updated classroom notice');
    } else {
      await page.locator(input).focus();
      await page.keyboard.press('ArrowRight');
    }
    await expect(verdict).toBeEmpty();
    await expect(signature).toBeEmpty();
    await expect(steps).toBeEmpty();
    await expect(reach).toBeHidden();
    await expect(page.locator('#forge-progress')).toHaveText('Idle');
  }
});
