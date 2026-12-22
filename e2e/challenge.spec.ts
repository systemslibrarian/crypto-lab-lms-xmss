import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Forge',
  level: 'Intermediate',
  kit: 'lms-xmss-python-kit.zip',
  reading: '#further-reading',
  readingItems: 4,
  define: 'def forge(oracle) -> bytes:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return oracle.info("please")["public_key"]', says: /Call oracle\.info\(\) with nothing between the parentheses/ },
    { body: 'return [oracle.info() for _ in range(9)][0]["public_key"]', says: /at most 8 calls/ },
    { body: 'return oracle.next_signature(b"my message")["signature"]', says: /Call oracle\.next_signature\(\) with nothing between the parentheses/ },
    { body: 'return [oracle.next_signature() for _ in range(17)][0]["signature"]', says: /allows 16 oracle calls.*call number 17/ },
    // Catching the exception does not bring the game back.
    { body: 'try:\n        oracle.info("please")\n    except Exception:\n        pass\n    return oracle.next_signature()["signature"]', says: /nothing between the parentheses/ },
    { body: 'return oracle.info()["target"], oracle.next_signature()["signature"]', says: /returned two values\. Return only the signature/ },
    { body: 'return oracle.next_signature()["signature"][:100]', says: /exactly 1124 bytes.*Yours has 100 bytes/ },
    { body: 'return oracle.next_signature()["signature"].hex()', says: /returned text.*bytes\.fromhex/ },
    { body: 'return [oracle.next_signature()["signature"]]', says: /must return one bytes value: the 1124-byte LM-OTS signature/ },
    { body: 'return 2 ** 300', says: /too large to send/ },
  ],
};

const SOLUTION = program('solutions/rollback.py');
const STARTER = program('starters/rollback.py');
const ALL_SIGNATURES = 'for count in range(info["signature_limit"]):';
if (!SOLUTION.includes(ALL_SIGNATURES)) throw new Error(`the control cannot be made: the solution no longer contains ${ALL_SIGNATURES}`);

/**
 * The control collects one signature instead of many. RFC 8554 section 9.3: when every message
 * depth of the target is at or after the one known depth, the checksum is at or before the known
 * checksum, so a checksum position is out of reach unless all 34 depths are equal (a SHA-256
 * collision). So no C is ever in reach, and the control wins no game.
 */
const EXERCISES = [
  {
    id: 'lms-rollback-forgery',
    starter: STARTER,
    solution: SOLUTION,
    control: SOLUTION.replace(ALL_SIGNATURES, 'for count in range(1):'),
    controlSays: 'Out of reach at position',
  },
];

/**
 * The second exercise keeps the signer's counter, so every signature uses the next leaf. Its worked
 * program is the first solution, unchanged. Against leaf q it holds one signature, and by the same
 * checksum argument it wins no game. The shared loop below expects every listed solution to win, so
 * this exercise has its own test here.
 */
const DURABLE = { id: 'lms-durable-counter', starter: STARTER, program: SOLUTION };

test.describe('Python Challenge, this lab', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the control is a changed program', () => {
    for (const exercise of EXERCISES) expect(exercise.control).not.toBe(exercise.solution);
  });

  test(`${DURABLE.id}: the first solution wins no game against a durable counter, and the panel says why`, async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(DURABLE.id);
    await expect(page.locator('#student-code')).toHaveValue(DURABLE.starter);
    expect(await wins(page, DURABLE.starter)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('This is a leaked signature');
    expect(await wins(page, DURABLE.program)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Out of reach at position');
    await expect(page.locator('#student-trial')).toContainText('came from other leaves');
    await expect(page.locator('#student-success')).toHaveText(/^0/);

    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(DURABLE.program);
    await expect(page.locator('#student-reference-values')).toHaveText('No fresh game is won: 0% success.');
  });

  test('a won game says how many signatures it used', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(SOLUTION);
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
    await expect(page.locator('#student-trial')).toContainText('Forged signature accepted');
    await expect(page.locator('#student-trial')).toContainText(/You used \d+ signatures? of the 16 allowed\./);
  });

  test('a program written for the first exercise stays in the editor when the second one is chosen', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(`${SOLUTION}\n# my version\n`);
    await page.locator('#student-exercise').selectOption(DURABLE.id);
    await expect(page.locator('#student-code')).toHaveValue(`${SOLUTION}\n# my version\n`);
  });

  test('the quick reference states this lab’s return shape, and a link lands below the site header', async ({ page }) => {
    await page.goto('.');
    const reference = page.locator('#student-python-reference');
    await reference.locator('summary').click();
    await expect(reference).toContainText('forge(oracle) -> bytes returns the signature');
    await expect(reference).toContainText('return pack(C, values)');
    await expect(reference).not.toContainText('Return shapes:');
    await expect(reference).not.toContainText('return m, t');
    await expect(reference).not.toContainText('serialized bytes');

    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect.poll(() => page.evaluate(() =>
      document.querySelector('#challenge')!.getBoundingClientRect().top
        - document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom)).toBeGreaterThanOrEqual(0);
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
