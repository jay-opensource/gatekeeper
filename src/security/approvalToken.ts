import crypto from 'node:crypto';
import type { PortalId } from '../config/origins.js';
import type { MutationAction } from './capabilityNonce.js';

export interface ApprovalScope {
  portal: PortalId;
  accountId: string;
  action: MutationAction;
  evidenceHash: string;
}

interface StoredApproval extends ApprovalScope {
  token: string;
  expiresAt: number;
  consumed: boolean;
}

export class ApprovalTokenStore {
  private readonly tokens = new Map<string, StoredApproval>();

  mint(scope: ApprovalScope, ttlMs = 300_000): string {
    if (!scope.evidenceHash) {
      throw new Error('ApprovalTokenStore.mint requires a non-empty evidenceHash');
    }
    const token = crypto.randomBytes(24).toString('base64url');
    this.tokens.set(token, {
      ...scope,
      token,
      expiresAt: Date.now() + ttlMs,
      consumed: false,
    });
    return token;
  }

  verifyAndConsume(
    token: string | undefined,
    expected: Omit<ApprovalScope, 'evidenceHash'> & { evidenceHash?: string }
  ): { ok: boolean; reason?: string } {
    if (!token) return { ok: false, reason: 'missing_approval_token' };
    if (!expected.evidenceHash) return { ok: false, reason: 'missing_evidence_hash' };
    const entry = this.tokens.get(token);
    if (!entry) return { ok: false, reason: 'unknown_approval_token' };
    if (entry.consumed) return { ok: false, reason: 'replayed_approval_token' };
    if (Date.now() > entry.expiresAt) return { ok: false, reason: 'expired_approval_token' };
    if (
      entry.portal !== expected.portal ||
      entry.accountId !== expected.accountId ||
      entry.action !== expected.action ||
      entry.evidenceHash !== expected.evidenceHash
    ) {
      return { ok: false, reason: 'scope_mismatch_approval_token' };
    }
    entry.consumed = true;
    return { ok: true };
  }
}
