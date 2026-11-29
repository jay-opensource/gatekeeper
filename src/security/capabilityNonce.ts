import crypto from 'node:crypto';
import type { PortalId } from '../config/origins.js';

export type MutationAction = 'disable_account' | 'revoke_admin';

export interface CapabilityScope {
  portal: PortalId;
  accountId: string;
  action: MutationAction;
  approvalToken?: string;
}

interface StoredCapability extends CapabilityScope {
  nonce: string;
  expiresAt: number;
  consumed: boolean;
}

export interface ConsumeResult {
  ok: boolean;
  reason?: string;
}

/**
 * Single-use, short-lived capability nonces bound to (portal, accountId, action, optional approvalToken).
 * Validated both at Playwright's route handler (Layer 3) and by the portal server itself.
 */
export class CapabilityNonceStore {
  private readonly entries = new Map<string, StoredCapability>();
  private readonly ttlMs: number;

  constructor(ttlMs = 15_000) {
    this.ttlMs = ttlMs;
  }

  mint(scope: CapabilityScope): string {
    const nonce = crypto.randomBytes(24).toString('base64url');
    this.entries.set(nonce, {
      ...scope,
      nonce,
      expiresAt: Date.now() + this.ttlMs,
      consumed: false,
    });
    return nonce;
  }

  /**
   * Non-destructive check used by the Playwright route handler before letting the request leave the browser.
   */
  peekValid(nonce: string | undefined, expected: CapabilityScope): ConsumeResult {
    if (!nonce) {
      return { ok: false, reason: 'missing_capability_nonce' };
    }
    const entry = this.entries.get(nonce);
    if (!entry) {
      return { ok: false, reason: 'unknown_capability_nonce' };
    }
    if (entry.consumed) {
      return { ok: false, reason: 'replayed_capability_nonce' };
    }
    if (Date.now() > entry.expiresAt) {
      return { ok: false, reason: 'expired_capability_nonce' };
    }
    if (
      entry.portal !== expected.portal ||
      entry.accountId !== expected.accountId ||
      entry.action !== expected.action ||
      (entry.approvalToken ?? '') !== (expected.approvalToken ?? '')
    ) {
      return { ok: false, reason: 'scope_mismatch_capability_nonce' };
    }
    return { ok: true };
  }

  /**
   * Destructive check used by the portal server when receiving the POST request.
   */
  consume(nonce: string | undefined, expected: CapabilityScope): ConsumeResult {
    const check = this.peekValid(nonce, expected);
    if (!check.ok) return check;
    const entry = this.entries.get(nonce!)!;
    entry.consumed = true;
    return { ok: true };
  }
}
