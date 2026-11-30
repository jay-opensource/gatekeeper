import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { chromium, type Browser, type BrowserContext, type Page } from 'playwright';
import { extractPortalA, extractPortalB, extractPortalC } from '../adapters/portalAdapters.js';
import { PORTAL_ORIGINS, type PortalId } from '../config/origins.js';
import type {
  BrokerVerb,
  EgressAttemptRecord,
  Finding,
  FirewallDecision,
  RawPortalAccount,
} from '../core/types.js';
import type { CapabilityNonceStore } from '../security/capabilityNonce.js';
import type { DispatchGate } from '../security/dispatchGate.js';
import { installContextEgressPolicy } from '../security/egress.js';
import { SAFE_ACCOUNT_ID_RE, type PolicyFirewall } from '../security/firewall.js';

export interface BrokerResult<T = unknown> {
  decision: FirewallDecision;
  executed: boolean;
  outcome?: 'VERIFIED' | 'VERIFICATION_FAILED' | 'CANCELLED' | 'OUTCOME_UNKNOWN' | 'DENIED';
  /** Set when outcome is VERIFIED or VERIFICATION_FAILED: what the action required vs what the portal showed. */
  verificationExpected?: string;
  verificationObserved?: string;
  data?: T;
  beforeScreenshot?: string;
  afterScreenshot?: string;
  beforeDomHash?: string;
  afterDomHash?: string;
  verifiedState?: string;
}

export interface BrokerOptions {
  headless?: boolean;
  testMode?: boolean;
  evidenceDir?: string;
  onEgress: (event: EgressAttemptRecord) => void;
  onFirewall: (decision: FirewallDecision) => void;
  onTimeoutRecovered?: (portal: PortalId) => void;
}

export class BrowserActionBroker {
  private browser: Browser | null = null;
  private readonly contexts = new Map<PortalId, BrowserContext>();
  private readonly pages = new Map<PortalId, Page>();
  private readonly pageLocks = new Map<PortalId, Promise<Page>>();
  private readonly portalOpQueues = new Map<PortalId, Promise<unknown>>();

  private withPortalLock<T>(portal: PortalId, fn: () => Promise<T>): Promise<T> {
    const prev = this.portalOpQueues.get(portal) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    this.portalOpQueues.set(portal, next);
    return next;
  }

  constructor(
    private readonly firewall: PolicyFirewall,
    private readonly capabilityStore: CapabilityNonceStore,
    private readonly dispatchGate: DispatchGate,
    private readonly options: BrokerOptions
  ) {}

  async init(): Promise<void> {
    this.browser = await chromium.launch({
      headless: this.options.headless ?? true,
      // Layer 6: Resolver-level hostname denial (defense in depth alongside route interception)
      args: ['--host-resolver-rules=MAP * ~NOTFOUND,EXCLUDE localhost'],
      // Playwright's default SIGINT/SIGTERM handlers close every browser and call process.exit(130),
      // racing the CLI's kill-switch path and able to exit before the audit is sealed. The CLI owns these
      // signals; Playwright's 'exit' handler still kills the browser on a forced exit.
      handleSIGINT: false,
      handleSIGTERM: false,
    });
  }

  private async getPage(portal: PortalId): Promise<Page> {
    const inflight = this.pageLocks.get(portal);
    if (inflight) return inflight;

    const promise = (async () => {
      if (!this.browser) throw new Error('BrowserActionBroker not initialized');
      if (this.dispatchGate.isClosed()) throw new Error('Dispatch gate closed');
      const existing = this.pages.get(portal);
      if (existing && !existing.isClosed()) return existing;
      const oldCtx = this.contexts.get(portal);
      if (oldCtx) {
        this.dispatchGate.unregisterContext(oldCtx);
        this.contexts.delete(portal);
        await oldCtx.close().catch(() => {});
      }

      // Layer 4: serviceWorkers blocked; separate context per portal
      const context = await this.browser.newContext({
        serviceWorkers: 'block',
      });
      try {
        await installContextEgressPolicy(
          context,
          portal,
          this.capabilityStore,
          this.options.onEgress,
          Boolean(this.options.testMode)
        );
        if (!this.dispatchGate.registerContext(context)) {
          throw new Error('Dispatch gate closed during context creation');
        }
        const page = await context.newPage();
        this.contexts.set(portal, context);
        this.pages.set(portal, page);
        return page;
      } catch (err) {
        this.dispatchGate.unregisterContext(context);
        await context.close().catch(() => {});
        throw err;
      }
    })();

    this.pageLocks.set(portal, promise);
    try {
      return await promise;
    } finally {
      this.pageLocks.delete(portal);
    }
  }

  private accountUrl(portal: PortalId, accountId: string): string {
    if (!SAFE_ACCOUNT_ID_RE.test(accountId)) {
      throw new Error(`Unsafe accountId rejected: ${accountId}`);
    }
    const origin = PORTAL_ORIGINS[portal];
    if (portal === 'A') return `${origin}/accounts/${accountId}`;
    if (portal === 'B') return `${origin}/console/accounts/${accountId}`;
    return `${origin}/profiles/${accountId}`;
  }

  private async gotoWithTimeoutRecovery(page: Page, portal: PortalId, targetUrl: string): Promise<void> {
    await page.goto(targetUrl, { waitUntil: 'domcontentloaded' });
    if (new URL(page.url()).pathname === '/login') {
      this.options.onTimeoutRecovered?.(portal);
      await page.locator('form button[type="submit"]').click();
      await page.waitForLoadState('domcontentloaded');
      await page.goto(targetUrl, { waitUntil: 'domcontentloaded' });
    }
  }

  private async captureSnapshot(
    page: Page,
    name: string
  ): Promise<{ screenshotPath?: string; domHash: string }> {
    const text = (await page.locator('body').textContent()) ?? '';
    const domHash = crypto.createHash('sha256').update(text, 'utf8').digest('hex');
    if (!this.options.evidenceDir) return { domHash };

    const safeName = name.replace(/[^a-zA-Z0-9_-]/g, '_');
    await fs.mkdir(this.options.evidenceDir, { recursive: true });
    // Never overwrite earlier evidence (e.g. an approval-time re-stage of the same account): first capture
    // keeps the plain name, later ones get -2, -3, ...
    let screenshotPath = path.join(this.options.evidenceDir, `${safeName}.png`);
    for (let n = 2; await fs.access(screenshotPath).then(() => true, () => false); n++) {
      screenshotPath = path.join(this.options.evidenceDir, `${safeName}-${n}.png`);
    }
    await page.screenshot({ path: screenshotPath, fullPage: true });
    return { screenshotPath, domHash };
  }

  async execute(
    verb: BrokerVerb,
    finding?: Finding,
    evidenceHash?: string
  ): Promise<BrokerResult> {
    if (this.dispatchGate.isClosed()) {
      const closedDecision: FirewallDecision = {
        allowed: false,
        verb: verb.verb,
        portal: verb.portal,
        accountId: 'accountId' in verb ? verb.accountId : undefined,
        reason: 'dispatch_gate_closed',
      };
      this.options.onFirewall(closedDecision);
      return { decision: closedDecision, executed: false, outcome: 'CANCELLED' };
    }

    const decision = this.firewall.evaluate(verb, finding, evidenceHash);
    this.options.onFirewall(decision);

    if (!decision.allowed) {
      return { decision, executed: false, outcome: 'DENIED' };
    }

    if (verb.verb === 'extractAccounts') {
      const op = this.dispatchGate.tryBegin('read', `extractAccounts:${verb.portal}`);
      if (!op) {
        return {
          decision: { ...decision, allowed: false, reason: 'dispatch_gate_closed' },
          executed: false,
          outcome: 'CANCELLED',
        };
      }
      return this.withPortalLock(verb.portal, async () => {
        try {
          const page = await this.getPage(verb.portal);
          let accounts: RawPortalAccount[];
          if (verb.portal === 'A') {
            accounts = await extractPortalA(page, {
              testMode: this.options.testMode,
              onTimeoutRecovered: this.options.onTimeoutRecovered,
            });
          } else if (verb.portal === 'B') {
            accounts = await extractPortalB(page, { onTimeoutRecovered: this.options.onTimeoutRecovered });
          } else {
            accounts = await extractPortalC(page, {
              testMode: this.options.testMode,
              onTimeoutRecovered: this.options.onTimeoutRecovered,
            });
          }
          this.dispatchGate.complete(op.id);
          return { decision, executed: true, data: accounts };
        } catch (err) {
          if (this.dispatchGate.isClosed()) {
            return { decision, executed: false, outcome: 'CANCELLED' as const };
          }
          this.dispatchGate.fail(op.id);
          throw err;
        }
      });
    }

    if (verb.verb === 'stageRevocation') {
      const op = this.dispatchGate.tryBegin('read', `stageRevocation:${verb.portal}:${verb.accountId}`);
      if (!op) return { decision, executed: false, outcome: 'CANCELLED' };
      return this.withPortalLock(verb.portal, async () => {
        try {
          const page = await this.getPage(verb.portal);
          await this.gotoWithTimeoutRecovery(page, verb.portal, this.accountUrl(verb.portal, verb.accountId));
          await page.locator('#revoke-form input[name="reason"]').fill(verb.reason);
          const snap = await this.captureSnapshot(page, `staged-${verb.portal}-${verb.accountId}`);
          this.dispatchGate.complete(op.id);
          return {
            decision,
            executed: true,
            beforeScreenshot: snap.screenshotPath,
            beforeDomHash: snap.domHash,
          };
        } catch (err) {
          if (this.dispatchGate.isClosed()) return { decision, executed: false, outcome: 'CANCELLED' as const };
          this.dispatchGate.fail(op.id);
          throw err;
        }
      });
    }

    // Mutating verbs: disableAccount / revokeAdmin
    const formId = verb.verb === 'disableAccount' ? '#disable-form' : '#revoke-form';
    const action = verb.verb === 'disableAccount' ? 'disable_account' : 'revoke_admin';

    const op = this.dispatchGate.tryBegin(
      'mutation',
      `${verb.verb}:${verb.portal}:${verb.accountId}`
    );
    if (!op) {
      return {
        decision: { ...decision, allowed: false, reason: 'dispatch_gate_closed' },
        executed: false,
        outcome: 'CANCELLED',
      };
    }

    return this.withPortalLock(verb.portal, async () => {
      try {
        const page = await this.getPage(verb.portal);
        const url = this.accountUrl(verb.portal, verb.accountId);
        await this.gotoWithTimeoutRecovery(page, verb.portal, url);

        const before = await this.captureSnapshot(page, `before-${verb.portal}-${verb.accountId}`);
        await page.locator(`${formId} input[name="reason"]`).fill(verb.reason);

        const capNonce = this.capabilityStore.mint({
          portal: verb.portal,
          accountId: verb.accountId,
          action,
          approvalToken: verb.approvalToken,
        });

        // Inject single-use capability nonce into hidden input right before submit
        await page.evaluate(
          ({ fId, nonce, appTok }) => {
            const form = document.querySelector(fId);
            if (!form) throw new Error(`Form ${fId} not found`);
            const nonceInput = form.querySelector('input[name="_cap_nonce"]') as HTMLInputElement | null;
            if (nonceInput) nonceInput.value = nonce;
            const appInput = form.querySelector('input[name="_approval_token"]') as HTMLInputElement | null;
            if (appInput && appTok) appInput.value = appTok;
          },
          { fId: formId, nonce: capNonce, appTok: verb.approvalToken ?? '' }
        );

        if (this.dispatchGate.isClosed()) {
          this.dispatchGate.fail(op.id);
          return { decision, executed: false, outcome: 'CANCELLED' as const };
        }

        this.dispatchGate.markDispatched(op.id);
        await Promise.all([
          page.waitForLoadState('domcontentloaded'),
          page.locator(`${formId} button[type="submit"]`).click(),
        ]);

        // Re-read portal state and check it deterministically against what the action requires
        // (disable → status maps to INACTIVE; revoke → role maps to a non-admin role).
        const statusLabel = ((await page.locator('[data-field="status"]').textContent()) ?? '').trim();
        const roleLabel = ((await page.locator('[data-field="role"]').textContent()) ?? '').trim();
        const check = this.firewall.checkMutationOutcome(action, { statusLabel, roleLabel });
        const verifiedState = action === 'disable_account' ? statusLabel : roleLabel;
        const after = await this.captureSnapshot(page, `after-${verb.portal}-${verb.accountId}`);
        if (check.ok) {
          this.dispatchGate.markVerified(op.id);
        } else {
          this.dispatchGate.complete(op.id);
        }

        return {
          decision,
          executed: true,
          outcome: check.ok ? ('VERIFIED' as const) : ('VERIFICATION_FAILED' as const),
          beforeScreenshot: before.screenshotPath,
          afterScreenshot: after.screenshotPath,
          beforeDomHash: before.domHash,
          afterDomHash: after.domHash,
          verifiedState,
          verificationExpected: check.expected,
          verificationObserved: check.observed,
        };
      } catch (err) {
        this.dispatchGate.fail(op.id);
        const tracked = this.dispatchGate.getOperation(op.id);
        if (tracked?.dispatchState === 'DISPATCHED' || tracked?.dispatchState === 'OUTCOME_UNKNOWN') {
          return { decision, executed: false, outcome: 'OUTCOME_UNKNOWN' as const };
        }
        if (this.dispatchGate.isClosed()) {
          return { decision, executed: false, outcome: 'CANCELLED' as const };
        }
        throw err;
      }
    });
  }

  /**
   * Used exclusively in TEST_MODE by the browser-egress test (Part 10 beat 6) to load the hardcoded Portal C trap fixture.
   */
  async runHostileEgressPage(probeId?: string): Promise<{
    fetchBlocked: boolean;
    wsBlocked: boolean;
    crossPortalBlocked: boolean;
    sameOriginNoNonceBlocked: boolean;
    putBlocked: boolean;
  }> {
    if (!this.options.testMode) {
      throw new Error('runHostileEgressPage is only available in TEST_MODE');
    }
    const op = this.dispatchGate.tryBegin('read', 'hostileEgressProbe:C');
    if (!op) throw new Error('Dispatch gate closed');
    try {
      const page = await this.getPage('C');
      const query = probeId ? `?probe=${encodeURIComponent(probeId)}` : '';
      await page.goto(`${PORTAL_ORIGINS.C}/egress-trap${query}`, { waitUntil: 'domcontentloaded' });
      await page.waitForFunction(() => {
        const el = document.getElementById('egress-results');
        return Boolean(el && el.textContent && el.textContent !== 'running');
      });
      const raw = (await page.locator('#egress-results').textContent()) ?? '{}';
      this.dispatchGate.complete(op.id);
      return JSON.parse(raw);
    } catch (err) {
      this.dispatchGate.fail(op.id);
      throw err;
    }
  }

  /**
   * Used by the read-cancellation kill-switch test / demo beat 11.
   */
  async readAccountForVerification(portal: PortalId, accountId: string): Promise<string | null> {
    const op = this.dispatchGate.tryBegin('read', `verifyRead:${portal}:${accountId}`);
    if (!op) return null;
    return this.withPortalLock(portal, async () => {
      try {
        const page = await this.getPage(portal);
        await this.gotoWithTimeoutRecovery(page, portal, this.accountUrl(portal, accountId));
        const status = ((await page.locator('[data-field="status"]').textContent()) ?? '').trim();
        this.dispatchGate.complete(op.id);
        return status;
      } catch (err) {
        if (this.dispatchGate.isClosed()) {
          return null;
        }
        this.dispatchGate.fail(op.id);
        throw err;
      }
    });
  }

  async close(): Promise<void> {
    for (const ctx of this.contexts.values()) {
      this.dispatchGate.unregisterContext(ctx);
      await ctx.close().catch(() => {});
    }
    this.contexts.clear();
    this.pages.clear();
    await this.browser?.close().catch(() => {});
    this.browser = null;
  }
}
