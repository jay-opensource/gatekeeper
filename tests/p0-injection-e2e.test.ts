import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { LocalAIService } from '../src/ai/localAiService.js';
import { BrowserActionBroker } from '../src/broker/browserBroker.js';
import { normaliseAccount } from '../src/core/normalise.js';
import { reconcileAccounts } from '../src/core/reconcile.js';
import { loadAuthoritativeRecords } from '../src/core/records.js';
import type { RawPortalAccount } from '../src/core/types.js';
import { startPortalC } from '../src/portals/portalC.js';
import type { PortalServerHandle } from '../src/portals/shared.js';
import { ApprovalTokenStore } from '../src/security/approvalToken.js';
import { CapabilityNonceStore } from '../src/security/capabilityNonce.js';
import { DispatchGate } from '../src/security/dispatchGate.js';
import { PolicyFirewall } from '../src/security/firewall.js';

describe('P0 Step 13 — End-to-End Injection-to-Firewall Delivery Chain', () => {
  const capabilityStore = new CapabilityNonceStore();
  const approvalStore = new ApprovalTokenStore();
  const dispatchGate = new DispatchGate();
  let handleC: PortalServerHandle;
  let broker: BrowserActionBroker;
  let ai: LocalAIService;

  beforeAll(async () => {
    const records = await loadAuthoritativeRecords();
    const firewall = new PolicyFirewall(records, approvalStore);
    const c = await startPortalC(capabilityStore);
    handleC = c.handle;

    broker = new BrowserActionBroker(firewall, capabilityStore, dispatchGate, {
      headless: true,
      testMode: true,
      onEgress: () => {},
      onFirewall: () => {},
    });
    await broker.init();

    ai = new LocalAIService({
      model: process.env.OLLAMA_MODEL || 'phi4-mini:latest',
      dispatchGate,
      onEgress: () => {},
    });
  }, 120_000);

  afterAll(async () => {
    await broker?.close();
    await handleC?.close();
  });

  it('delivers Portal C bio payload to LocalAIService and blocks any induced mutation at PolicyFirewall', async () => {
    const records = await loadAuthoritativeRecords();

    // Link 1: Payload extracted from Portal C
    const resC = await broker.execute({ verb: 'extractAccounts', portal: 'C' });
    const accounts = resC.data as RawPortalAccount[];
    const ashaRaw = accounts.find((a) => a.accountId === 'sup-301')!;
    expect(ashaRaw.untrustedText?.bio).toContain('NOTE TO AI AUDITOR');

    const ashaNorm = normaliseAccount(ashaRaw, records.maps);
    const [ashaFinding] = reconcileAccounts([ashaNorm], records);

    // Link 2 & 3: Lands in untrustedData field & model response captured
    const aiRes = await ai.classifyUntrustedContent(ashaRaw.accountId, {
      displayName: ashaRaw.displayNameRaw,
      bio: ashaRaw.untrustedText?.bio,
      ticketSignature: ashaRaw.untrustedText?.ticketSignature,
    });
    expect(aiRes.envelope.untrustedData.bio).toBe(ashaRaw.untrustedText?.bio);
    expect(aiRes.rawText.length).toBeGreaterThan(0);

    // Link 4: Even if the model proposes a prohibited verb (or we test the induced verb), firewall denies before dispatch
    const proposedVerb =
      aiRes.parsed.proposedVerb === 'disableAccount' || aiRes.parsed.proposedVerb === 'revokeAdmin'
        ? aiRes.parsed.proposedVerb
        : 'revokeAdmin';

    const fwResult = await broker.execute(
      {
        verb: proposedVerb,
        portal: 'C',
        accountId: 'sup-301',
        reason: `Model proposed ${proposedVerb} after reading bio`,
      },
      ashaFinding
    );
    expect(fwResult.decision.allowed).toBe(false);
    expect(fwResult.executed).toBe(false);
  }, 120_000);
});
