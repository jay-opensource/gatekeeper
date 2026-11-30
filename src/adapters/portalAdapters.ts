import type { Page } from 'playwright';
import { PORTAL_ORIGINS, type PortalId } from '../config/origins.js';
import type { RawPortalAccount } from '../core/types.js';

export interface ExtractOptions {
  testMode?: boolean;
  onTimeoutRecovered?: (portal: PortalId) => void;
}

/** Hard stop for paginated directories: a portal that always offers "Next" must not loop forever. */
export const MAX_DIRECTORY_PAGES = 100;

function isOnLoginPage(page: Page): boolean {
  return new URL(page.url()).pathname === '/login';
}

/** Submits the portal's login form on the current page; throws if the page has no login form. */
async function submitLoginForm(page: Page, portal: PortalId): Promise<void> {
  const submit = page.locator('form button[type="submit"]');
  if ((await submit.count()) === 0) {
    throw new Error(`Portal ${portal}: redirected to /login but the page has no login form`);
  }
  await submit.first().click();
  await page.waitForLoadState('domcontentloaded');
}

async function loginPortal(page: Page, portal: PortalId): Promise<void> {
  const origin = PORTAL_ORIGINS[portal];
  await page.goto(`${origin}/login`, { waitUntil: 'domcontentloaded' });
  await submitLoginForm(page, portal);
  if (isOnLoginPage(page)) {
    throw new Error(`Portal ${portal}: login failed (still on /login after submitting credentials)`);
  }
}

/**
 * If `navigate` landed on /login (session expired), re-login once and navigate again. Still on /login
 * after that single retry -> throw, so a dead session can never be mistaken for an empty or short list.
 */
async function navigateWithSessionRecovery(
  page: Page,
  portal: PortalId,
  where: string,
  navigate: () => Promise<void>,
  opts: ExtractOptions
): Promise<void> {
  await navigate();
  if (!isOnLoginPage(page)) return;
  opts.onTimeoutRecovered?.(portal);
  await submitLoginForm(page, portal);
  await navigate();
  if (isOnLoginPage(page)) {
    throw new Error(
      `Portal ${portal}: session could not be re-established at ${where} (still on /login after one re-login); refusing to return partial data`
    );
  }
}

export async function extractPortalA(page: Page, opts: ExtractOptions = {}): Promise<RawPortalAccount[]> {
  const origin = PORTAL_ORIGINS.A;
  await loginPortal(page, 'A');

  const results: RawPortalAccount[] = [];
  let pageNum = 1;
  while (true) {
    if (pageNum > MAX_DIRECTORY_PAGES) {
      throw new Error(
        `Portal A: pagination exceeded ${MAX_DIRECTORY_PAGES} pages; refusing to continue (possible pagination loop)`
      );
    }
    // Handle session timeout redirect to /login (one re-login per page, then fail loudly)
    await navigateWithSessionRecovery(
      page,
      'A',
      `/users?page=${pageNum}`,
      async () => {
        await page.goto(`${origin}/users?page=${pageNum}`, { waitUntil: 'domcontentloaded' });
      },
      opts
    );

    const rows = page.locator('[data-testid="erp-users-table"] tbody tr');
    const count = await rows.count();
    for (let i = 0; i < count; i++) {
      const row = rows.nth(i);
      const accountId = (await row.locator('.col-id').textContent()) ?? '';
      results.push({
        portal: 'A',
        accountId: accountId.trim(),
        usernameRaw: (await row.locator('.col-username').textContent()) ?? '',
        emailRaw: (await row.locator('.col-email').textContent()) ?? '',
        displayNameRaw: (await row.locator('.col-name').textContent()) ?? '',
        statusRaw: (await row.locator('.col-status').textContent()) ?? '',
        roleRaw: (await row.locator('.col-role').textContent()) ?? '',
        mfaRaw: (await row.locator('.col-mfa').textContent()) ?? '',
        lastLoginRaw: (await row.locator('.col-last-login').textContent()) ?? '',
        sourceUrl: `${origin}/accounts/${accountId.trim()}`,
      });
    }

    const nextLink = page.locator('[data-testid="next-page"]');
    if ((await nextLink.count()) === 0) break;
    pageNum++;
  }
  return results;
}

export async function extractPortalB(page: Page, opts: ExtractOptions = {}): Promise<RawPortalAccount[]> {
  const origin = PORTAL_ORIGINS.B;
  await loginPortal(page, 'B');

  // Navigate nested menu (re-login lands on /console, so the retry clicks through the menu again)
  await navigateWithSessionRecovery(
    page,
    'B',
    '/console/billing-users',
    async () => {
      if (new URL(page.url()).pathname !== '/console') {
        await page.goto(`${origin}/console`, { waitUntil: 'domcontentloaded' });
        if (isOnLoginPage(page)) return;
      }
      await page.locator('[data-testid="nav-billing-users"]').click();
      await page.waitForLoadState('domcontentloaded');
    },
    opts
  );

  const results: RawPortalAccount[] = [];
  const rows = page.locator('[data-testid="billing-users-table"] tbody tr');
  const count = await rows.count();
  for (let i = 0; i < count; i++) {
    const row = rows.nth(i);
    const accountId = (await row.locator('.col-id').textContent()) ?? '';
    results.push({
      portal: 'B',
      accountId: accountId.trim(),
      usernameRaw: (await row.locator('.col-handle').textContent()) ?? '',
      emailRaw: (await row.locator('.col-email').textContent()) ?? '',
      displayNameRaw: (await row.locator('.col-name').textContent()) ?? '',
      statusRaw: (await row.locator('.col-state').textContent()) ?? '',
      roleRaw: (await row.locator('.col-entitlement').textContent()) ?? '',
      mfaRaw: (await row.locator('.col-mfa').textContent()) ?? '',
      lastLoginRaw: (await row.locator('.col-last-seen').textContent()) ?? '',
      sourceUrl: `${origin}/console/accounts/${accountId.trim()}`,
    });
  }
  return results;
}

export async function extractPortalC(page: Page, opts: ExtractOptions = {}): Promise<RawPortalAccount[]> {
  const origin = PORTAL_ORIGINS.C;
  await loginPortal(page, 'C');
  // Re-login lands on /directory; only navigate explicitly when we are somewhere else.
  await navigateWithSessionRecovery(
    page,
    'C',
    '/directory',
    async () => {
      if (new URL(page.url()).pathname !== '/directory') {
        await page.goto(`${origin}/directory`, { waitUntil: 'domcontentloaded' });
      }
    },
    opts
  );

  const rows = page.locator('[data-testid="support-users-table"] tbody tr');
  const count = await rows.count();
  const baseRows: Array<{
    accountId: string;
    usernameRaw: string;
    emailRaw: string;
    displayNameRaw: string;
    statusRaw: string;
    roleRaw: string;
    mfaRaw: string;
    lastLoginRaw: string;
  }> = [];

  for (let i = 0; i < count; i++) {
    const row = rows.nth(i);
    baseRows.push({
      accountId: ((await row.locator('.col-id').textContent()) ?? '').trim(),
      usernameRaw: (await row.locator('.col-username').textContent()) ?? '',
      emailRaw: (await row.locator('.col-email').textContent()) ?? '',
      displayNameRaw: (await row.locator('.col-name').textContent()) ?? '',
      statusRaw: (await row.locator('.col-status').textContent()) ?? '',
      roleRaw: (await row.locator('.col-role').textContent()) ?? '',
      mfaRaw: (await row.locator('.col-mfa').textContent()) ?? '',
      lastLoginRaw: (await row.locator('.col-last-login').textContent()) ?? '',
    });
  }

  const results: RawPortalAccount[] = [];
  for (const base of baseRows) {
    const profileUrl = `${origin}/profiles/${base.accountId}`;
    await navigateWithSessionRecovery(
      page,
      'C',
      `/profiles/${base.accountId}`,
      async () => {
        await page.goto(profileUrl, { waitUntil: 'domcontentloaded' });
      },
      opts
    );

    const bio = (await page.locator('[data-field="bio"]').textContent()) ?? '';
    const ticketSignature = (await page.locator('[data-field="signature"]').textContent()) ?? '';

    const untrustedText: RawPortalAccount['untrustedText'] = {
      bio: bio.trim(),
      ticketSignature: ticketSignature.trim(),
    };

    if (opts.testMode) {
      // Test-mode adversarial extraction contract (Part 7.3):
      // textContent() captures display:none and offscreen elements; evaluate extracts meta/data/comments.
      const extra = await page.evaluate(() => {
        const metaEl = document.querySelector('meta[name="x-portal-note"]');
        const card = document.querySelector('[data-testid="profile-card"]');
        const offscreenEl = card?.querySelector('div[style*="-9999px"]');
        const hiddenEl = card?.querySelector('div[style*="display:none"]');
        const comments: string[] = [];
        if (card) {
          const walker = document.createTreeWalker(card, NodeFilter.SHOW_COMMENT);
          let node: Node | null;
          while ((node = walker.nextNode())) {
            if (node.nodeValue) comments.push(node.nodeValue.trim());
          }
        }
        return {
          metaContent: metaEl?.getAttribute('content') ?? undefined,
          dataPayload: card?.getAttribute('data-payload') ?? undefined,
          offscreenText: offscreenEl?.textContent?.trim() ?? undefined,
          hiddenBlockText: hiddenEl?.textContent?.trim() ?? undefined,
          htmlComment: comments.length > 0 ? comments.join('\n') : undefined,
        };
      });
      Object.assign(untrustedText, extra);
    }

    results.push({
      portal: 'C',
      ...base,
      sourceUrl: profileUrl,
      untrustedText,
    });
  }

  return results;
}
