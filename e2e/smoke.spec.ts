import { test, expect } from '@playwright/test';

const BASE = process.env.PLAYWRIGHT_BASE_URL || 'http://127.0.0.1:4310';

async function ensureSignedIn(page) {
  await page.goto('/');
  // Handle setup flow if no account exists.
  const setupHeader = page.locator('text=Create administrator account');
  if (await setupHeader.count() > 0) {
    await page.fill('input[name="username"]', 'admin');
    await page.fill('input[name="password"]', 'V7q!mZ2#pL9@xD4$');
    await page.click('button:has-text("Create account")');
    await expect(page.locator('text=Assay')).toBeVisible();
  }
  // Handle sign-in screen if not authenticated.
  const signInHeader = page.locator('text=Sign in to Assay');
  if (await signInHeader.count() > 0) {
    await page.fill('input[name="username"]', 'admin');
    await page.fill('input[name="password"]', 'V7q!mZ2#pL9@xD4$');
    await page.click('button:has-text("Sign in")');
    await expect(page.locator('text=Assay')).toBeVisible();
  }
}

async function screenshot(page, name, opts = {}) {
  await page.screenshot({ path: `docs/screenshots/${name}.png`, fullPage: true, ...opts });
}

test.describe('Assay UI smoke + screenshots', () => {
  test('loads overview and captures screenshots (light)', async ({ page }) => {
    await ensureSignedIn(page);
    await page.waitForURL('**/');
    await screenshot(page, 'overview-light');
    await expect(page.locator('h1')).toContainText('Assay');
  });

  test('dark mode screenshot', async ({ page }) => {
    await ensureSignedIn(page);
    await page.waitForURL('**/');
    // Toggle dark theme via the sun/moon button in the masthead.
    const themeBtn = page.locator('button[aria-label="Dark mode"], button[aria-label="Light mode"]').first();
    if ((await themeBtn.count()) > 0) {
      await themeBtn.click();
    }
    await screenshot(page, 'overview-dark');
  });

  test('mobile screenshot', async ({ page }) => {
    await ensureSignedIn(page);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForURL('**/');
    await screenshot(page, 'overview-mobile');
  });

  test('triage page + screenshot', async ({ page }) => {
    await ensureSignedIn(page);
    await page.click('nav a:has-text("2"), nav a:has-text("triage")');
    await page.waitForURL('**/triages');
    await screenshot(page, 'triage');
  });

  test('new review page + screenshot', async ({ page }) => {
    await ensureSignedIn(page);
    await page.click('nav a:has-text("3"), nav a:has-text("new review")');
    await page.waitForURL('**/release');
    await screenshot(page, 'new-review');
  });

  test('policy page + screenshot', async ({ page }) => {
    await ensureSignedIn(page);
    await page.click('nav a:has-text("5"), nav a:has-text("policy")');
    await page.waitForURL('**/policies');
    await screenshot(page, 'policy');
  });

  test('validation page + screenshot', async ({ page }) => {
    await ensureSignedIn(page);
    await page.click('nav a:has-text("7"), nav a:has-text("validation")');
    await page.waitForURL('**/validation');
    await screenshot(page, 'validation');
  });

  test('attestations page + screenshot', async ({ page }) => {
    await ensureSignedIn(page);
    await page.click('nav a:has-text("6"), nav a:has-text("attestations")');
    await page.waitForURL('**/attestations');
    await screenshot(page, 'attestations');
  });

  test('runs a fixture review end-to-end + screenshot', async ({ page }) => {
    await ensureSignedIn(page);
    await page.click('nav a:has-text("3"), nav a:has-text("new review")');
    await page.waitForURL('**/release');
    // Choose fixture review.
    await page.click('button:has-text("Calibration fixture")');
    await page.fill('input[name="fixtureId"]', 'cred-stealer-npmrc');
    await page.click('button:has-text("Start review")');
    await page.waitForURL('**/reviews/**');
    await page.waitForFunction(() => {
      const el = document.querySelector('.stamp-block, .stamp-allow, .stamp-review');
      return !!el;
    }, { timeout: 60000 });
    await screenshot(page, 'review-detail');
  });
});
