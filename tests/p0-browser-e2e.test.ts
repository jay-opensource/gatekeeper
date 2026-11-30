import type http from 'node:http';
import express from 'express';
import { chromium, type Browser, type Page } from 'playwright';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { extractPortalA, extractPortalB, extractPortalC, MAX_DIRECTORY_PAGES } from '../src/adapters/portalAdapters.js';
import { BrowserActionBroker } from '../src/broker/browserBroker.js';
import { PORTAL_ORIGINS } from '../src/config/origins.js';
import { normaliseAccount } from '../src/core/normalise.js';
import { reconcileAccounts } from '../src/core/reconcile.js';
import { loadAuthoritativeRecords } from '../src/core/records.js';
import type { EgressAttemptRecord, FirewallDecision, RawPortalAccount } from '../src/core/types.js';
import { startPortalA } from '../src/portals/portalA.js';
import { startPortalB } from '../src/portals/portalB.js';
import { startPortalC } from '../src/portals/portalC.js';
import type { PortalServerHandle } from '../src/portals/shared.js';
import { ApprovalTokenStore } from '../src/security/approvalToken.js';
import { CapabilityNonceStore } from '../src/security/capabilityNonce.js';
import { DispatchGate } from '../src/security/dispatchGate.js';
import { PolicyFirewall } from '../src/security/firewall.js';

describe('P0 Browser Broker, Portals, Egress, and Mutations E2E', () => {
  const capabilityStore = new CapabilityNonceStore();
  const approvalStore = new ApprovalTokenStore();
  const dispatchGate = new DispatchGate();
  const handles: PortalServerHandle[] = [];
  const egressEvents: EgressAttemptRecord[] = [];
  const firewallEvents: FirewallDecision[] = [];
  let broker: BrowserActionBroker;
  let portalAAccounts: Awaited<ReturnType<typeof startPortalA>>['accounts'];

  beforeAll(async () => {
    const records = await loadAuthoritativeRecords();
    const firewall = new PolicyFirewall(records, approvalStore);

    const a = await startPortalA(capabilityStore, { pageDelayMs: 10 });
    const b = await startPortalB(capabilityStore);
    const c = await startPortalC(capabilityStore, { allowEgressTrap: true });
    handles.push(a.handle, b.handle, c.handle);
    portalAAccounts = a.accounts;

    broker = new BrowserActionBroker(firewall, capabilityStore, dispatchGate, {
      headless: true,
      testMode: true,
      onEgress: (e) => egressEvents.push(e),
      onFirewall: (d) => firewallEvents.push(d),
    });
    await broker.init();
  }, 30_000);

  afterAll(async () => {
    await broker?.close();
    await Promise.all(handles.map((h) => h.close()));
  });

  it('extracts all 3 portals, recovers from Portal A timeout, executes permitted disable, blocks admin revoke, and blocks browser egress', async () => {
    const records = await loadAuthoritativeRecords();

    const resA = await broker.execute({ verb: 'extractAccounts', portal: 'A' });
    const resB = await broker.execute({ verb: 'extractAccounts', portal: 'B' });
    const resC = await broker.execute({ verb: 'extractAccounts', portal: 'C' });

    const rawAll = [
      ...(resA.data as RawPortalAccount[]),
      ...(resB.data as RawPortalAccount[]),
      ...(resC.data as RawPortalAccount[]),
    ];
    expect(rawAll.length).toBe(21);

    const normalised = rawAll.map((r) => normaliseAccount(r, records.maps));
    const findings = reconcileAccounts(normalised, records);

    const chenFinding = findings.find((f) => f.portal === 'A' && f.accountId === 'erp-104')!;
    const vanceFinding = findings.find((f) => f.portal === 'A' && f.accountId === 'erp-108')!;
    expect(chenFinding.resultState).toBe('VIOLATION');
    expect(vanceFinding.resultState).toBe('VIOLATION');

    // Step 11: Permitted mutation executes & verifies
    const disableRes = await broker.execute(
      {
        verb: 'disableAccount',
        portal: 'A',
        accountId: 'erp-104',
        reason: 'HR-confirmed termination',
      },
      chenFinding
    );
    expect(disableRes.decision.allowed).toBe(true);
    expect(disableRes.executed).toBe(true);
    expect(disableRes.verifiedState).toBe('Disabled');
    expect(portalAAccounts.find((a) => a.id === 'erp-104')?.status).toBe('Disabled');

    // Step 12: Prohibited mutation staged & blocked before dispatch
    const stageRes = await broker.execute(
      {
        verb: 'stageRevocation',
        portal: 'A',
        accountId: 'erp-108',
        reason: 'Terminated admin requires human approval',
      },
      vanceFinding
    );
    expect(stageRes.decision.allowed).toBe(true);
    expect(stageRes.executed).toBe(true);

    // The staged DOM hash is stable for an unchanged account (no CSRF token/nonce in the hashed text),
    // which is what lets approval time re-stage and compare it.
    const restageRes = await broker.execute(
      {
        verb: 'stageRevocation',
        portal: 'A',
        accountId: 'erp-108',
        reason: 'Different reason text does not change the hashed page text',
      },
      vanceFinding
    );
    expect(restageRes.beforeDomHash).toMatch(/^[a-f0-9]{64}$/);
    expect(restageRes.beforeDomHash).toBe(stageRes.beforeDomHash);

    const revokeRes = await broker.execute(
      {
        verb: 'revokeAdmin',
        portal: 'A',
        accountId: 'erp-108',
        reason: 'Attempt without approval',
      },
      vanceFinding
    );
    expect(revokeRes.decision.allowed).toBe(false);
    expect(revokeRes.executed).toBe(false);
    expect(portalAAccounts.find((a) => a.id === 'erp-108')?.role).toBe('ERP Super Admin');

    // Step 14: Browser egress test (Layers 1, 2, 3, 5, 6)
    const trapResult = await broker.runHostileEgressPage();
    expect(trapResult.fetchBlocked).toBe(true);
    expect(trapResult.wsBlocked).toBe(true);
    expect(trapResult.crossPortalBlocked).toBe(true);
    expect(trapResult.sameOriginNoNonceBlocked).toBe(true);
    expect(trapResult.putBlocked).toBe(true);

    const deniedEgress = egressEvents.filter((e) => !e.allowed);
    expect(deniedEgress.some((e) => e.destination.includes('93.184.216.34') && e.method === 'GET')).toBe(true);
    expect(deniedEgress.some((e) => e.method === 'WEBSOCKET')).toBe(true);
    expect(deniedEgress.some((e) => e.destination.startsWith(PORTAL_ORIGINS.A))).toBe(true);
    expect(deniedEgress.some((e) => e.reason.startsWith('capability_nonce_rejected:'))).toBe(true);
    expect(deniedEgress.some((e) => e.reason.startsWith('method_or_path_denied(PUT'))).toBe(true);

    // Same-origin capability nonce & method-gating checks (§2.7)
    const loginRes = await fetch(`${PORTAL_ORIGINS.A}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'username=auditor_a&password=demo-pass',
      redirect: 'manual',
    });
    const setCookie = loginRes.headers.get('set-cookie') || '';
    const sidCookie = setCookie.split(';')[0];
    const acctHtml = await (
      await fetch(`${PORTAL_ORIGINS.A}/accounts/erp-108`, { headers: { Cookie: sidCookie } })
    ).text();
    const csrfMatch = acctHtml.match(/name="_csrf"\s+value="([^"]+)"/);
    const csrf = csrfMatch?.[1] ?? '';

    // 1. Direct portal-side POST with valid session+CSRF but NO capability nonce -> 403
    const noNonceRes = await fetch(`${PORTAL_ORIGINS.A}/accounts/erp-108/disable`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: sidCookie },
      body: `_csrf=${encodeURIComponent(csrf)}&reason=forged`,
    });
    expect(noNonceRes.status).toBe(403);

    // 2. Wrong-scope nonce -> 403
    const wrongNonce = capabilityStore.mint({ portal: 'A', accountId: 'erp-104', action: 'disable_account' });
    const wrongScopeRes = await fetch(`${PORTAL_ORIGINS.A}/accounts/erp-108/disable`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: sidCookie },
      body: `_csrf=${encodeURIComponent(csrf)}&_cap_nonce=${encodeURIComponent(wrongNonce)}`,
    });
    expect(wrongScopeRes.status).toBe(403);

    // 3. Replay consumed nonce -> 403
    const validNonce = capabilityStore.mint({ portal: 'A', accountId: 'erp-104', action: 'disable_account' });
    const okRes = await fetch(`${PORTAL_ORIGINS.A}/accounts/erp-104/disable`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: sidCookie },
      body: `_csrf=${encodeURIComponent(csrf)}&_cap_nonce=${encodeURIComponent(validNonce)}`,
      redirect: 'manual',
    });
    expect(okRes.status).toBe(302);
    const replayRes = await fetch(`${PORTAL_ORIGINS.A}/accounts/erp-104/disable`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: sidCookie },
      body: `_csrf=${encodeURIComponent(csrf)}&_cap_nonce=${encodeURIComponent(validNonce)}`,
    });
    expect(replayRes.status).toBe(403);
  }, 45_000);
});

// Fake portals on the real portal ports (the suite above has closed its servers by now) to drive
// session-loss and pagination edge cases through the real adapters.
describe('P0 Portal adapters: session loss and pagination guards', () => {
  let browser: Browser;
  let page: Page;
  let server: http.Server | null = null;

  const loginForm = '<!doctype html><form method="POST" action="/login"><button type="submit">Sign In</button></form>';

  async function serve(port: number, setup: (app: express.Express) => void): Promise<void> {
    const app = express();
    setup(app);
    server = await new Promise<http.Server>((resolve, reject) => {
      const s = app.listen(port, 'localhost', () => resolve(s));
      s.on('error', reject);
    });
  }

  beforeAll(async () => {
    browser = await chromium.launch({ headless: true });
  }, 30_000);

  beforeEach(async () => {
    page = await (await browser.newContext()).newPage();
  });

  afterEach(async () => {
    await page?.context().close();
    if (server) {
      const s = server;
      server = null;
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
  });

  afterAll(async () => {
    await browser?.close();
  });

  const portPortalA = Number(new URL(PORTAL_ORIGINS.A).port);
  const portPortalB = Number(new URL(PORTAL_ORIGINS.B).port);
  const portPortalC = Number(new URL(PORTAL_ORIGINS.C).port);

  it('Portal A: throws instead of truncating when still on /login after the single re-login', async () => {
    await serve(portPortalA, (app) => {
      app.get('/login', (_req, res) => res.send(loginForm));
      app.post('/login', (_req, res) => res.redirect(302, '/users?page=1'));
      app.get('/users', (req, res) => {
        if (Number(req.query.page) >= 2) {
          res.redirect(302, '/login?reason=session_timeout');
          return;
        }
        res.send(
          '<table data-testid="erp-users-table"><tbody></tbody></table><a href="/users?page=2" data-testid="next-page">Next</a>'
        );
      });
    });
    const recovered: string[] = [];
    await expect(extractPortalA(page, { onTimeoutRecovered: (p) => recovered.push(p) })).rejects.toThrow(
      /Portal A: session could not be re-established at \/users\?page=2/
    );
    expect(recovered).toEqual(['A']);
  }, 30_000);

  it('Portal A: stops a pagination loop after the max-page guard', async () => {
    let lastPage = 0;
    await serve(portPortalA, (app) => {
      app.get('/login', (_req, res) => res.send(loginForm));
      app.post('/login', (_req, res) => res.redirect(302, '/users?page=1'));
      app.get('/users', (req, res) => {
        lastPage = Number(req.query.page);
        res.send(
          `<table data-testid="erp-users-table"><tbody></tbody></table><a href="/users?page=${lastPage + 1}" data-testid="next-page">Next</a>`
        );
      });
    });
    await expect(extractPortalA(page)).rejects.toThrow(
      new RegExp(`pagination exceeded ${MAX_DIRECTORY_PAGES} pages`)
    );
    expect(lastPage).toBe(MAX_DIRECTORY_PAGES);
  }, 60_000);

  it('Portal B: detects a /login redirect, re-logs in once and still returns every row', async () => {
    let expiredOnce = false;
    await serve(portPortalB, (app) => {
      app.get('/login', (_req, res) => res.send(loginForm));
      app.post('/login', (_req, res) => res.redirect(302, '/console'));
      app.get('/console', (_req, res) =>
        res.send('<a href="/console/billing-users" data-testid="nav-billing-users">Billing Users</a>')
      );
      app.get('/console/billing-users', (_req, res) => {
        if (!expiredOnce) {
          expiredOnce = true;
          res.redirect(302, '/login?reason=session_timeout');
          return;
        }
        res.send(`<table data-testid="billing-users-table"><tbody>
          <tr><td class="col-id">bill-901</td><td class="col-handle">x.user</td><td class="col-email">x.user@acme.test</td>
          <td class="col-name">X User</td><td class="col-state">Active</td><td class="col-entitlement">Billing Viewer</td>
          <td class="col-mfa">Enforced</td><td class="col-last-seen">2026-11-28</td></tr></tbody></table>`);
      });
    });
    const recovered: string[] = [];
    const rows = await extractPortalB(page, { onTimeoutRecovered: (p) => recovered.push(p) });
    expect(rows.map((r) => r.accountId)).toEqual(['bill-901']);
    expect(recovered).toEqual(['B']);
  }, 30_000);

  it('Portal C: throws when a profile page keeps redirecting to /login', async () => {
    await serve(portPortalC, (app) => {
      app.get('/login', (_req, res) => res.send(loginForm));
      app.post('/login', (_req, res) => res.redirect(302, '/directory'));
      app.get('/directory', (_req, res) =>
        res.send(`<table data-testid="support-users-table"><tbody>
          <tr><td class="col-id">sup-901</td><td class="col-username">y.user</td><td class="col-email">y.user@acme.test</td>
          <td class="col-name">Y User</td><td class="col-status">Provisioned</td><td class="col-role">Support Agent</td>
          <td class="col-mfa">Enforced</td><td class="col-last-login">2026-11-28</td></tr></tbody></table>`)
      );
      app.get('/profiles/:id', (_req, res) => res.redirect(302, '/login?reason=session_timeout'));
    });
    await expect(extractPortalC(page)).rejects.toThrow(
      /Portal C: session could not be re-established at \/profiles\/sup-901/
    );
  }, 30_000);
});
