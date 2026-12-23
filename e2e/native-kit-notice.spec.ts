import AxeBuilder from '@axe-core/playwright'
import { expect, test } from '@playwright/test'

test('the native download warns about local account permissions before students run code', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('./#challenge')
  const notice = page.locator('#student-native-kit-notice')
  const download = page.getByRole('link', { name: 'Download the Python kit' })

  await expect(notice).toBeVisible()
  await expect(notice).toContainText('Run only your own or trusted Python files')
  await expect(download).toHaveAttribute('href', 'lms-xmss-python-kit.zip')
  await expect(download).toHaveAccessibleDescription(/local account’s permissions/)
  await expect(page.locator('#student-python-fallback a')).toHaveAttribute('aria-describedby', /student-native-kit-notice/)
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'ready')

  const findings = await new AxeBuilder({ page }).include('#student-native-kit-notice').include('#student-python-kit')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  expect(findings.violations).toEqual([])
})
