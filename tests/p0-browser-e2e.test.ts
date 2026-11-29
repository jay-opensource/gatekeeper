import { afterAll, beforeAll, describe, expect, it } from 'vitest';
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
