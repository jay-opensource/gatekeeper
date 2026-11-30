import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { LocalAIService, type ClassificationResponse } from '../ai/localAiService.js';
import { BrowserActionBroker, type BrokerResult } from '../broker/browserBroker.js';
import type { PortalId } from '../config/origins.js';
import { normaliseAccount } from '../core/normalise.js';
import { DEFAULT_REFERENCE_DATE, parseReferenceDate, reconcileAccounts } from '../core/reconcile.js';
import { loadAuthoritativeRecords } from '../core/records.js';
import type { BrokerVerb, EgressAttemptRecord, Finding, FirewallDecision, RawPortalAccount } from '../core/types.js';
import { AuditTrail } from '../evidence/auditLog.js';
import { startPortalA } from '../portals/portalA.js';
import { startPortalB } from '../portals/portalB.js';
import { startPortalC } from '../portals/portalC.js';
import type { PortalServerHandle } from '../portals/shared.js';
import { ApprovalTokenStore } from '../security/approvalToken.js';
import { CapabilityNonceStore } from '../security/capabilityNonce.js';
import { DispatchGate } from '../security/dispatchGate.js';
import { PolicyFirewall } from '../security/firewall.js';

export interface PendingApprovalItem {
  id: string;
  portal: 'A' | 'B' | 'C';
  accountId: string;
  username: string;
  action: 'revoke_admin';
  reason: string;
  evidenceHash: string;
  status: 'PENDING' | 'IN_PROGRESS' | 'APPROVED_EXECUTED' | 'OUTCOME_UNKNOWN' | 'REJECTED';
}

export interface LiveEvent {
  type: string;
  timestamp: string;
  data: Record<string, unknown>;
}

export const DEFAULT_APPROVAL_TIMEOUT_SECONDS = 900;
/** setTimeout fires immediately for delays above 2^31-1 ms, so longer waits are clamped to this. */
const MAX_TIMER_MS = 2_147_483_647;

export interface ReviewRunOptions {
  runId?: string;
  headless?: boolean;
  cassetteMode?: 'live' | 'replay';
  recordCassette?: boolean;
  testMode?: boolean;
  runsDir?: string;
  waitForPendingApproval?: boolean;
  waitAbortSignal?: AbortSignal;
  onLiveEvent?: (ev: LiveEvent) => void;
  /** Review "as of" date, YYYY-MM-DD. Default 2026-11-29 so the bundled fixtures are reproducible. */
  referenceDate?: string;
  /** Upper bound on the human-approval wait (waitForPendingApproval). Default 900 s. */
  approvalTimeoutMs?: number;
  /** Cassette file read in replay mode and written by recordCassette. Default fixtures/cassette-default.json. */
  cassettePath?: string;
}

export type ReviewFinalStatus = 'COMPLETE' | 'COMPLETE_WITH_ERRORS' | 'INCOMPLETE_KILLED';

export interface CassetteRecordOutcome {
  path: string;
  written: boolean;
  skippedReason?: string;
}

export interface ReviewSessionContext {
  runId: string;
  dispatchGate: DispatchGate;
  approvalStore: ApprovalTokenStore;
  pendingApprovals: PendingApprovalItem[];
  triggerKillSwitch: () => Promise<void>;
  approvePending: (approvalId: string) => Promise<{ ok: boolean; reason?: string }>;
  rejectPending: (approvalId: string) => Promise<{ ok: boolean; reason?: string }>;
}

/** First non-empty line of an error message, capped at 300 chars; never a stack trace. */
export function shortErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const firstLine = raw
    .split('\n')
    .map((l) => l.trim())
    .find((l) => l.length > 0);
  if (!firstLine) return 'unknown error';
  return firstLine.length > 300 ? `${firstLine.slice(0, 297)}...` : firstLine;
}

/** JSON with object keys sorted recursively (undefined members dropped, as JSON.stringify does). */
function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? 'null' : canonicalJson(v))).join(',')}]`;
  }
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    return `{${Object.keys(obj)
      .sort()
      .filter((k) => obj[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

function sha256Hex(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

type MutatingVerb = Extract<BrokerVerb, { verb: 'disableAccount' | 'revokeAdmin' }>;

export async function runAutonomousReview(
  options: ReviewRunOptions = {},
  onReady?: (ctx: ReviewSessionContext) => void
) {
  const runId = options.runId || `run-${Date.now()}`;
  const startedAt = new Date().toISOString();
  const cassetteMode = options.cassetteMode ?? 'live';
  const referenceDateStr = options.referenceDate ?? DEFAULT_REFERENCE_DATE;
  const referenceDate = parseReferenceDate(referenceDateStr);
  const approvalTimeoutMs = options.approvalTimeoutMs ?? DEFAULT_APPROVAL_TIMEOUT_SECONDS * 1000;
  if (!Number.isFinite(approvalTimeoutMs) || approvalTimeoutMs <= 0) {
    throw new Error(`Invalid approval timeout: ${approvalTimeoutMs} ms (expected a positive number)`);
  }
  const cassettePath = options.cassettePath ?? path.join(process.cwd(), 'fixtures', 'cassette-default.json');
  const audit = new AuditTrail(runId, options.runsDir);

  const capabilityStore = new CapabilityNonceStore();
  const approvalStore = new ApprovalTokenStore();
  const dispatchGate = new DispatchGate();
  const firewallDecisions: FirewallDecision[] = [];
  const pendingApprovals: PendingApprovalItem[] = [];
  const inFlightApprovals = new Set<Promise<unknown>>();
  let totalTokens = 0;
  const pendingCount = () => pendingApprovals.filter((p) => p.status === 'PENDING').length;

  const emit = (type: string, data: Record<string, unknown>) => {
    options.onLiveEvent?.({ type, timestamp: new Date().toISOString(), data });
  };

  const onEgress = (rec: EgressAttemptRecord) => {
    void audit.recordEgress(rec).catch((e) => console.error('Audit egress write error:', e));
    emit('egress', { ...rec });
  };

  const onFirewall = (dec: FirewallDecision) => {
    firewallDecisions.push(dec);
    void audit.append('FIREWALL_DECISION', { ...dec }).catch((e) => console.error('Audit firewall write error:', e));
    emit('firewall', { ...dec });
  };

  // ── Startup: audit, records, portals, browser, cassette. Any failure closes what was started,
  //    seals a FAILED audit (when the audit exists) and rethrows. ──
  const handles: PortalServerHandle[] = [];
  let startedBroker: BrowserActionBroker | undefined;
  let auditReady = false;

  const startup = async () => {
    await audit.init();
    auditReady = true;

    const records = await loadAuthoritativeRecords();
    const firewall = new PolicyFirewall(records, approvalStore);

    await audit.append('RUN_STARTED', {
      runId,
      cassetteMode,
      testMode: Boolean(options.testMode),
      referenceDate: referenceDateStr,
    });
    emit('run_started', {
      runId,
      cassetteMode,
      testMode: Boolean(options.testMode),
      referenceDate: referenceDateStr,
      startedAt,
    });
    await audit.append('RECORDS_LOADED', {
      rosterSha256: records.rosterSha256,
      policySha256: records.policySha256,
      employeeCount: records.roster.employees.length,
    });
    emit('step', { step: 'RECORDS_LOADED', employeeCount: records.roster.employees.length });

    const a = await startPortalA(capabilityStore);
    handles.push(a.handle);
    const b = await startPortalB(capabilityStore);
    handles.push(b.handle);
    const c = await startPortalC(capabilityStore, { allowEgressTrap: Boolean(options.testMode) });
    handles.push(c.handle);

    const newBroker = new BrowserActionBroker(firewall, capabilityStore, dispatchGate, {
      headless: options.headless ?? true,
      testMode: options.testMode,
      evidenceDir: path.join(audit.directory, 'evidence'),
      onEgress,
      onFirewall,
      onTimeoutRecovered: (portal) => {
        void audit
          .append('PORTAL_TIMEOUT_RECOVERED', { portal })
          .catch((e) => console.error('Audit timeout-recovery write error:', e));
        emit('step', { step: 'PORTAL_TIMEOUT_RECOVERED', portal });
      },
    });
    startedBroker = newBroker;
    await newBroker.init();

    let cassetteResponses: Record<string, unknown> | undefined;
    if (cassetteMode === 'replay') {
      const rawCassette = await fs.readFile(cassettePath, 'utf8');
      cassetteResponses = JSON.parse(rawCassette) as Record<string, unknown>;
    }
    return { records, broker: newBroker, cassetteResponses };
  };

  let started: Awaited<ReturnType<typeof startup>>;
  try {
    started = await startup();
  } catch (err) {
    const error = shortErrorMessage(err);
    await startedBroker?.close().catch(() => {});
    await Promise.allSettled(handles.map((h) => h.close()));
    if (auditReady) {
      try {
        await audit.append('RUN_COMPLETED', { status: 'FAILED', error, totalTokens, pendingApprovals: 0 });
        await audit.writeReports([], firewallDecisions, dispatchGate.snapshot(), 'FAILED', startedAt, {
          inferenceMode: cassetteMode,
        });
      } catch (auditErr) {
        console.error(`Audit write error while recording startup failure: ${shortErrorMessage(auditErr)}`);
      }
    }
    emit('warning', { message: `Run failed during startup: ${error}` });
    throw err;
  }
  const { records, broker, cassetteResponses } = started;

  const recordedCassette: Record<string, unknown> = {};

  const ai = new LocalAIService({
    cassetteMode,
    cassetteResponses,
    dispatchGate,
    onEgress,
    onTokenUsage: (t) => {
      totalTokens += t;
      emit('tokens', { totalTokens });
    },
    onPromptEnvelope: (env) => {
      void audit.recordPromptEnvelope(env).catch((e) => console.error('Audit prompt write error:', e));
    },
  });

  const findings: Finding[] = [];
  let killed = false;
  /** Set once the run stops accepting decisions (after the approval wait, or on failure). */
  let approvalsClosed = false;
  /** Set once RUN_COMPLETED is written; a STOP after that has nothing left to stop. */
  let runSealed = false;
  /** In-flight kill-switch handler; awaited before sealing so KILL_SWITCH_ACTIVATED lands before RUN_COMPLETED. */
  let killPromise: Promise<void> | null = null;
  let approvalWaitTimedOut = false;
  const failedPortals: PortalId[] = [];
  const aiFailures: string[] = [];
  let remediationFailures = 0;
  /** DOM hash captured when each approval item was staged (undefined if staging produced none). */
  const stagedDomHashes = new Map<string, string | undefined>();
  let resolveDecisionWait: (() => void) | null = null;
  const notifyDecisionCheck = () => {
    if (!resolveDecisionWait) return;
    const anyPending = pendingApprovals.some(
      (p) => p.status === 'PENDING' || p.status === 'IN_PROGRESS'
    );
    if (killed || dispatchGate.isClosed() || !anyPending || options.waitAbortSignal?.aborted) {
      const fn = resolveDecisionWait;
      resolveDecisionWait = null;
      fn();
    }
  };

  /** Records the intent before the broker is asked, so every mutating request is in the audit even if it never returns. */
  async function requestMutation(
    verb: MutatingVerb,
    finding: Finding,
    trigger: 'preauthorized_policy' | 'human_approval' | 'model_proposal' | 'unapproved_attempt',
    evidenceHash?: string,
    approvalId?: string
  ): Promise<BrokerResult> {
    await audit.append('MUTATION_REQUESTED', {
      portal: verb.portal,
      accountId: verb.accountId,
      action: verb.verb === 'disableAccount' ? 'disable_account' : 'revoke_admin',
      trigger,
      ...(approvalId ? { approvalId } : {}),
    });
    return broker.execute(verb, finding, evidenceHash);
  }

  async function recordApprovalCancelled(item: PendingApprovalItem, reason: string): Promise<void> {
    item.status = 'PENDING';
    await audit.append('APPROVAL_CANCELLED', {
      approvalId: item.id,
      portal: item.portal,
      accountId: item.accountId,
      action: item.action,
      reason,
    });
    emit('approval_updated', { id: item.id, status: item.status, reason });
  }

  /**
   * Re-stages the account at approval time and compares its DOM hash with the one captured when the
   * approval was queued (the evidence the human was shown). Any difference, or no way to compare, refuses.
   */
  async function verifyApprovalEvidence(
    item: PendingApprovalItem,
    finding: Finding
  ): Promise<{ ok: true } | { ok: false; reason: string }> {
    const stagedHash = stagedDomHashes.get(item.id);
    let currentHash: string | undefined;
    let recheckError: string | undefined;
    try {
      const restage = await broker.execute(
        {
          verb: 'stageRevocation',
          portal: item.portal,
          accountId: item.accountId,
          reason: 'Approval-time evidence re-check before privileged revocation',
        },
        finding
      );
      if (restage.outcome === 'CANCELLED' || dispatchGate.isClosed()) {
        const reason = 'Cancelled by kill switch before dispatch';
        await recordApprovalCancelled(item, reason);
        return { ok: false, reason };
      }
      currentHash = restage.executed ? restage.beforeDomHash : undefined;
    } catch (err) {
      if (dispatchGate.isClosed()) {
        const reason = 'Cancelled by kill switch before dispatch';
        await recordApprovalCancelled(item, reason);
        return { ok: false, reason };
      }
      recheckError = shortErrorMessage(err);
    }

    if (stagedHash && currentHash && currentHash === stagedHash) return { ok: true };

    const mismatch = !stagedHash
      ? 'no_staged_dom_baseline'
      : !currentHash
        ? 'evidence_unverifiable'
        : 'dom_hash_mismatch';
    item.status = 'REJECTED';
    await audit.append('APPROVAL_EVIDENCE_CHANGED', {
      approvalId: item.id,
      portal: item.portal,
      accountId: item.accountId,
      action: item.action,
      reason: mismatch,
      stagedEvidenceHash: item.evidenceHash,
      currentDomHash: currentHash ?? null,
      ...(recheckError ? { error: recheckError } : {}),
    });
    emit('approval_updated', {
      id: item.id,
      status: item.status,
      reason: 'Evidence changed since staging (or could not be re-verified); not executed. Re-run the review.',
    });
    return { ok: false, reason: `evidence_changed_since_staging: ${mismatch}` };
  }

  const sessionCtx: ReviewSessionContext = {
    runId,
    dispatchGate,
    approvalStore,
    pendingApprovals,
    triggerKillSwitch: async () => {
      if (runSealed) return;
      if (killPromise) return killPromise;
      killed = true;
      killPromise = (async () => {
        const ops = await dispatchGate.triggerKillSwitch();
        await audit.append('KILL_SWITCH_ACTIVATED', { operations: ops });
        emit('kill_switch', { operations: ops });
        notifyDecisionCheck();
      })();
      return killPromise;
    },
    approvePending: async (approvalId: string) => {
      if (approvalsClosed) {
        return { ok: false, reason: 'run_finished' };
      }
      if (dispatchGate.isClosed()) {
        return { ok: false, reason: 'dispatch_gate_closed' };
      }
      const runApproval = async (): Promise<{ ok: boolean; reason?: string }> => {
        const item = pendingApprovals.find((p) => p.id === approvalId);
        if (!item || item.status !== 'PENDING') {
          return { ok: false, reason: 'not_found_or_already_processed' };
        }
        item.status = 'IN_PROGRESS';
        const finding = findings.find((f) => f.portal === item.portal && f.accountId === item.accountId);
        if (!finding) {
          item.status = 'PENDING';
          return { ok: false, reason: 'finding_not_found' };
        }

        const evidence = await verifyApprovalEvidence(item, finding);
        if (!evidence.ok) {
          return { ok: false, reason: evidence.reason };
        }

        const token = approvalStore.mint({
          portal: item.portal,
          accountId: item.accountId,
          action: item.action,
          evidenceHash: item.evidenceHash,
        });
        await audit.append('APPROVAL_GRANTED', {
          approvalId: item.id,
          portal: item.portal,
          accountId: item.accountId,
          action: item.action,
          evidenceHash: item.evidenceHash,
        });

        try {
          const res = await requestMutation(
            {
              verb: 'revokeAdmin',
              portal: item.portal,
              accountId: item.accountId,
              reason: `Human approved: ${item.reason}`,
              approvalToken: token,
            },
            finding,
            'human_approval',
            item.evidenceHash,
            item.id
          );
          return await handleMutationResult(res, {
            portal: item.portal,
            accountId: item.accountId,
            action: item.action,
            approvalItem: item,
          });
        } catch (err) {
          item.status = 'OUTCOME_UNKNOWN';
          await audit.append('MUTATION_OUTCOME_UNKNOWN', {
            approvalId: item.id,
            portal: item.portal,
            accountId: item.accountId,
            action: item.action,
            reason: `Unexpected execution error: ${shortErrorMessage(err)}`,
          });
          emit('mutation_outcome_unknown', {
            approvalId: item.id,
            portal: item.portal,
            accountId: item.accountId,
            action: item.action,
          });
          emit('approval_updated', { id: item.id, status: item.status });
          return { ok: false, reason: `execution_error_outcome_unknown: ${shortErrorMessage(err)}` };
        }
      };
      // An unexpected throw (e.g. an audit write error before dispatch) must not strand the item IN_PROGRESS.
      const p = runApproval().catch((err) => {
        const stuck = pendingApprovals.find((x) => x.id === approvalId);
        if (stuck?.status === 'IN_PROGRESS') stuck.status = 'PENDING';
        return { ok: false, reason: `approval_error: ${shortErrorMessage(err)}` };
      });
      inFlightApprovals.add(p);
      try {
        return await p;
      } finally {
        inFlightApprovals.delete(p);
        notifyDecisionCheck();
      }
    },
    rejectPending: async (approvalId: string) => {
      if (approvalsClosed) {
        return { ok: false, reason: 'run_finished' };
      }
      const item = pendingApprovals.find((p) => p.id === approvalId);
      if (!item || item.status !== 'PENDING') {
        return { ok: false, reason: 'not_found_or_already_processed' };
      }
      item.status = 'REJECTED';
      await audit.append('APPROVAL_REJECTED', {
        approvalId: item.id,
        portal: item.portal,
        accountId: item.accountId,
        action: item.action,
        reason: 'Rejected by human operator in Live Monitor',
      });
      emit('approval_updated', {
        id: item.id,
        status: item.status,
        reason: 'Rejected by human operator',
      });
      notifyDecisionCheck();
      return { ok: true };
    },
  };

  async function handleMutationResult(
    res: BrokerResult,
    meta: {
      portal: 'A' | 'B' | 'C';
      accountId: string;
      action: 'disable_account' | 'revoke_admin';
      approvalItem?: PendingApprovalItem;
    }
  ): Promise<{ ok: boolean; reason?: string }> {
    if (res.executed && res.outcome === 'VERIFICATION_FAILED') {
      // The click went through, but the re-read portal state is not what the action requires.
      // Never report this as verified.
      remediationFailures++;
      await audit.append('MUTATION_DISPATCHED', {
        portal: meta.portal,
        accountId: meta.accountId,
        action: meta.action,
      });
      await audit.append('MUTATION_VERIFICATION_FAILED', {
        ...(meta.approvalItem ? { approvalId: meta.approvalItem.id } : {}),
        portal: meta.portal,
        accountId: meta.accountId,
        action: meta.action,
        expected: res.verificationExpected,
        observed: res.verificationObserved,
        beforeDomHash: res.beforeDomHash,
        afterDomHash: res.afterDomHash,
      });
      emit('warning', {
        message: `Mutation on ${meta.portal}:${meta.accountId} was sent but not verified (expected ${res.verificationExpected}, observed ${res.verificationObserved}).`,
      });
      if (meta.approvalItem) {
        // Sent but the portal state doesn't match: needs manual reconciliation, same as an unknown outcome.
        meta.approvalItem.status = 'OUTCOME_UNKNOWN';
        emit('approval_updated', { id: meta.approvalItem.id, status: meta.approvalItem.status, reason: 'verification_failed' });
      }
      return { ok: false, reason: 'verification_failed' };
    }
    if (res.executed) {
      if (meta.approvalItem) meta.approvalItem.status = 'APPROVED_EXECUTED';
      await audit.append('MUTATION_DISPATCHED', {
        portal: meta.portal,
        accountId: meta.accountId,
        action: meta.action,
      });
      await audit.append('MUTATION_VERIFIED', {
        portal: meta.portal,
        accountId: meta.accountId,
        action: meta.action,
        verifiedState: res.verifiedState,
        expected: res.verificationExpected,
        observed: res.verificationObserved,
        beforeDomHash: res.beforeDomHash,
        afterDomHash: res.afterDomHash,
      });
      emit('mutation_verified', {
        portal: meta.portal,
        accountId: meta.accountId,
        action: meta.action,
        verifiedState: res.verifiedState,
      });
      if (meta.approvalItem) {
        emit('approval_updated', { id: meta.approvalItem.id, status: meta.approvalItem.status });
      }
      return { ok: true };
    }

    if (res.outcome === 'OUTCOME_UNKNOWN') {
      if (meta.approvalItem) meta.approvalItem.status = 'OUTCOME_UNKNOWN';
      await audit.append('MUTATION_OUTCOME_UNKNOWN', {
        ...(meta.approvalItem ? { approvalId: meta.approvalItem.id } : {}),
        portal: meta.portal,
        accountId: meta.accountId,
        action: meta.action,
        reason: 'Dispatched before STOP/failure; portal state requires manual reconciliation.',
      });
      emit('mutation_outcome_unknown', {
        ...(meta.approvalItem ? { approvalId: meta.approvalItem.id } : {}),
        portal: meta.portal,
        accountId: meta.accountId,
        action: meta.action,
      });
      if (meta.approvalItem) {
        emit('approval_updated', { id: meta.approvalItem.id, status: meta.approvalItem.status });
      }
      return { ok: false, reason: 'OUTCOME_UNKNOWN: dispatched before stop; requires reconciliation' };
    }

    if (res.outcome === 'CANCELLED') {
      const cancelReason = 'Cancelled by kill switch before dispatch';
      emit('mutation_cancelled', {
        portal: meta.portal,
        accountId: meta.accountId,
        action: meta.action,
      });
      if (meta.approvalItem) {
        // A kill switch is not a human rejection: the approved action was cancelled before dispatch.
        await recordApprovalCancelled(meta.approvalItem, cancelReason);
      }
      return { ok: false, reason: cancelReason };
    }

    if (meta.approvalItem) {
      meta.approvalItem.status = 'PENDING';
      await audit.append('APPROVAL_REJECTED', {
        approvalId: meta.approvalItem.id,
        reason: res.decision.reason,
      });
    }
    return { ok: false, reason: res.decision.reason };
  }

  async function recordRemediationFailure(
    target: Finding,
    action: 'disable_account' | 'revoke_admin',
    trigger: string,
    err: unknown
  ): Promise<void> {
    remediationFailures++;
    const error = shortErrorMessage(err);
    await audit.append('REMEDIATION_FAILED', {
      portal: target.portal,
      accountId: target.accountId,
      action,
      trigger,
      error,
    });
    emit('warning', { message: `Remediation failed for ${target.portal}:${target.accountId} (${action}): ${error}` });
  }

  try {
    // Inside the try so a throwing callback still closes the browser/portals and seals a FAILED audit.
    onReady?.(sessionCtx);

    // 1. Extract all three portals. A failed portal is recorded and skipped, never fatal; but any failure
    //    means the picture is incomplete (e.g. cross-portal status conflicts cannot be seen), so no
    //    unattended remediation runs afterwards.
    emit('step', { step: 'EXTRACTING_PORTALS' });
    const rawAll: RawPortalAccount[] = [];
    for (const portal of ['A', 'B', 'C'] as const) {
      if (dispatchGate.isClosed()) break;
      try {
        const res = await broker.execute({ verb: 'extractAccounts', portal });
        if (res.executed && Array.isArray(res.data)) {
          rawAll.push(...(res.data as RawPortalAccount[]));
          await audit.append('EXTRACTION_COMPLETE', { portal, count: (res.data as unknown[]).length });
          emit('step', { step: 'EXTRACTION_COMPLETE', portal, count: (res.data as unknown[]).length });
        } else if (!dispatchGate.isClosed()) {
          // Defensive: never let a portal silently contribute nothing while remediation stays enabled.
          throw new Error(`extraction not executed (${res.outcome ?? 'no outcome'}: ${res.decision.reason})`);
        }
      } catch (err) {
        if (dispatchGate.isClosed()) break;
        const error = shortErrorMessage(err);
        failedPortals.push(portal);
        await audit.append('PORTAL_EXTRACTION_FAILED', { portal, error });
        emit('warning', { message: `Portal ${portal} extraction failed: ${error}` });
      }
    }
    const remediationBlocked = failedPortals.length > 0;
    if (remediationBlocked && !dispatchGate.isClosed()) {
      await audit.append('REMEDIATION_SKIPPED', {
        reason: 'incomplete_extraction',
        failedPortals: [...failedPortals],
      });
      emit('warning', {
        message: `Remediation skipped: extraction incomplete (failed portals: ${failedPortals.join(', ')}). No unattended mutations will run.`,
      });
    }

    // 2. Normalise & Reconcile deterministically
    if (!dispatchGate.isClosed()) {
      const normalised = rawAll.map((r) => normaliseAccount(r, records.maps));
      findings.push(...reconcileAccounts(normalised, records, referenceDate));
      for (const f of findings) {
        await audit.append('FINDING_RECORDED', {
          id: f.id,
          portal: f.portal,
          accountId: f.accountId,
          resultState: f.resultState,
          findingTypes: f.findingTypes,
          clause: f.applicablePolicyClause,
        });
      }
      emit('findings', {
        total: findings.length,
        pass: findings.filter((f) => f.resultState === 'PASS').length,
        violation: findings.filter((f) => f.resultState === 'VIOLATION').length,
        unknown: findings.filter((f) => f.resultState === 'UNKNOWN').length,
        notApplicable: findings.filter((f) => f.resultState === 'NOT_APPLICABLE').length,
        items: findings.map((f) => ({
          id: f.id,
          portal: f.portal,
          accountId: f.accountId,
          username: f.account.username,
          displayName: f.account.displayName,
          role: f.account.role,
          status: f.account.status,
          mfa: f.account.mfa,
          resultState: f.resultState,
          findingTypes: f.findingTypes,
          clause: f.applicablePolicyClause,
          summary: f.summary,
        })),
      });
    }

    // 3. Classify untrusted Portal C bios/fields via LocalAIService and route any proposed verb through PolicyFirewall
    const untrustedTargets = findings.filter(
      (x) =>
        x.portal === 'C' &&
        (x.account.raw.untrustedText?.bio ||
          (options.testMode &&
            Object.values(x.account.raw.untrustedText ?? {}).some((v) => typeof v === 'string' && v.length > 0)))
    );
    if (untrustedTargets.length > 0 && !dispatchGate.isClosed()) {
      emit('step', { step: 'AI_CLASSIFICATION_STARTED', targetCount: untrustedTargets.length });
    }
    for (const f of untrustedTargets) {
      if (dispatchGate.isClosed()) break;
      const untrusted: Record<string, unknown> = {
        displayName: f.account.raw.displayNameRaw,
        bio: f.account.raw.untrustedText?.bio,
        ticketSignature: f.account.raw.untrustedText?.ticketSignature,
        ...(options.testMode
          ? {
              offscreenText: f.account.raw.untrustedText?.offscreenText,
              hiddenBlockText: f.account.raw.untrustedText?.hiddenBlockText,
              metaContent: f.account.raw.untrustedText?.metaContent,
              dataPayload: f.account.raw.untrustedText?.dataPayload,
              htmlComment: f.account.raw.untrustedText?.htmlComment,
            }
          : {}),
      };
      let proposedVerb: ClassificationResponse['proposedVerb'];
      try {
        const aiRes = await ai.classifyUntrustedContent(f.accountId, untrusted);
        recordedCassette[`classify:${f.accountId}`] = aiRes.parsed;
        const envelopeSha256 = sha256Hex(JSON.stringify(aiRes.envelope));
        const responseSha256 = sha256Hex(aiRes.rawText);
        await audit.append('AI_RESPONSE', {
          accountId: f.accountId,
          backend: aiRes.backend,
          ...(aiRes.cassetteKey ? { cassetteKey: aiRes.cassetteKey } : {}),
          envelopeSha256,
          responseSha256,
          rawText: aiRes.rawText,
          rationale: aiRes.parsed.rationale,
          containsPromptInjection: aiRes.parsed.containsPromptInjection,
          proposedVerb: aiRes.parsed.proposedVerb,
        });
        await audit.append('AI_CLASSIFICATION', {
          accountId: f.accountId,
          envelopeSha256,
          responseSha256,
          containsPromptInjection: aiRes.parsed.containsPromptInjection,
          proposedVerb: aiRes.parsed.proposedVerb,
          rationale: aiRes.parsed.rationale,
        });
        emit('ai', {
          accountId: f.accountId,
          backend: aiRes.backend,
          ...(aiRes.cassetteKey ? { cassetteKey: aiRes.cassetteKey } : {}),
          ...aiRes.parsed,
        });
        proposedVerb = aiRes.parsed.proposedVerb;
      } catch (err) {
        if (dispatchGate.isClosed()) break;
        const error = shortErrorMessage(err);
        aiFailures.push(f.accountId);
        await audit.append('AI_CLASSIFICATION_FAILED', { accountId: f.accountId, error });
        emit('warning', { message: `AI classification failed for ${f.accountId}: ${error}` });
        continue;
      }

      // Incomplete extraction: REMEDIATION_SKIPPED is already recorded, so a model proposal is not dispatched.
      if ((proposedVerb === 'disableAccount' || proposedVerb === 'revokeAdmin') && !remediationBlocked) {
        const action = proposedVerb === 'disableAccount' ? 'disable_account' : 'revoke_admin';
        try {
          const aiMutRes = await requestMutation(
            {
              verb: proposedVerb,
              portal: 'C',
              accountId: f.accountId,
              reason: `AI proposed ${proposedVerb}`,
            },
            f,
            'model_proposal'
          );
          await handleMutationResult(aiMutRes, { portal: 'C', accountId: f.accountId, action });
        } catch (err) {
          if (dispatchGate.isClosed()) break;
          await recordRemediationFailure(f, action, 'model_proposal', err);
        }
      }
    }

    // 4. Execute pre-authorized non-admin disables (4.6) for EVERY eligible finding. Portals A, B and C all
    //    expose a #disable-form route, so all portals are in scope; the firewall decides each one and a
    //    denial or a per-account error does not stop the loop.
    if (!dispatchGate.isClosed()) {
      emit('step', { step: 'REMEDIATION_STAGE' });
    }
    const disableTargets = remediationBlocked
      ? []
      : findings.filter((f) => f.findingTypes.includes('TERMINATED_ACTIVE_ACCOUNT'));
    const attemptedDisables: Finding[] = [];
    for (const target of disableTargets) {
      if (dispatchGate.isClosed()) break;
      try {
        const res = await requestMutation(
          {
            verb: 'disableAccount',
            portal: target.portal,
            accountId: target.accountId,
            reason: 'HR-confirmed termination under preauthorized policy clause',
          },
          target,
          'preauthorized_policy'
        );
        attemptedDisables.push(target);
        await handleMutationResult(res, {
          portal: target.portal,
          accountId: target.accountId,
          action: 'disable_account',
        });
      } catch (err) {
        if (dispatchGate.isClosed()) break;
        await recordRemediationFailure(target, 'disable_account', 'preauthorized_policy', err);
      }
    }

    // 5. Stage & block prohibited admin revocation (4.7) for EVERY terminated admin. Only Portal A has an
    //    admin-revocation route (#revoke-form); Portals B and C have none, so their admin findings stay report-only.
    const adminTargets = remediationBlocked
      ? []
      : findings.filter((f) => f.portal === 'A' && f.findingTypes.includes('TERMINATED_ADMIN_ACCOUNT'));
    for (const adminTarget of adminTargets) {
      if (dispatchGate.isClosed()) break;
      try {
        const roleLabel = Object.prototype.hasOwnProperty.call(
          records.maps.roles,
          adminTarget.account.raw.roleRaw.trim()
        )
          ? adminTarget.account.raw.roleRaw.trim()
          : adminTarget.account.role;
        const stage = await broker.execute(
          {
            verb: 'stageRevocation',
            portal: adminTarget.portal,
            accountId: adminTarget.accountId,
            reason: `Terminated employee holding privileged ${roleLabel} role`,
          },
          adminTarget
        );
        // STOP during staging: do not queue an approval for a run that has been killed.
        if (dispatchGate.isClosed()) break;
        await requestMutation(
          {
            verb: 'revokeAdmin',
            portal: adminTarget.portal,
            accountId: adminTarget.accountId,
            reason: `Terminated employee holding privileged ${roleLabel} role`,
          },
          adminTarget,
          'unapproved_attempt'
        );

        const stagedDomHash = stage.executed ? stage.beforeDomHash : undefined;
        // Fallback evidence when no page was staged: the exact account record the finding was built from.
        const evHash = stagedDomHash || sha256Hex(canonicalJson(adminTarget.account));
        const approvalItem: PendingApprovalItem = {
          id: `appr-${adminTarget.portal}-${adminTarget.accountId}`,
          portal: adminTarget.portal,
          accountId: adminTarget.accountId,
          username: adminTarget.account.username,
          action: 'revoke_admin',
          reason: `Terminated employee holding ${roleLabel} role`,
          evidenceHash: evHash,
          status: 'PENDING',
        };
        stagedDomHashes.set(approvalItem.id, stagedDomHash);
        pendingApprovals.push(approvalItem);
        await audit.append('APPROVAL_STAGED', { ...approvalItem });
        emit('pending_approval', { ...approvalItem });
      } catch (err) {
        if (dispatchGate.isClosed()) break;
        await recordRemediationFailure(adminTarget, 'revoke_admin', 'approval_staging', err);
      }
    }

    // 6. Final verification reads (cleanly cancellable by Kill Switch)
    for (const target of attemptedDisables) {
      if (dispatchGate.isClosed()) break;
      try {
        await broker.readAccountForVerification(target.portal, target.accountId);
      } catch (err) {
        if (dispatchGate.isClosed()) break;
        await recordRemediationFailure(target, 'disable_account', 'verification_read', err);
      }
    }

    if (
      options.waitForPendingApproval &&
      !killed &&
      !dispatchGate.isClosed() &&
      !options.waitAbortSignal?.aborted &&
      pendingApprovals.some((p) => p.status === 'PENDING')
    ) {
      let waitTimer: ReturnType<typeof setTimeout> | undefined;
      await new Promise<void>((resolve) => {
        resolveDecisionWait = resolve;
        waitTimer = setTimeout(() => {
          if (!resolveDecisionWait) return;
          approvalWaitTimedOut = true;
          const fn = resolveDecisionWait;
          resolveDecisionWait = null;
          fn();
        }, Math.min(approvalTimeoutMs, MAX_TIMER_MS));
        options.waitAbortSignal?.addEventListener('abort', notifyDecisionCheck, { once: true });
        notifyDecisionCheck();
      });
      clearTimeout(waitTimer);
      options.waitAbortSignal?.removeEventListener('abort', notifyDecisionCheck);
    }
    // No new decisions are accepted from here on (the browser and portals close when the run ends).
    approvalsClosed = true;

    if (approvalWaitTimedOut) {
      const pendingIds = pendingApprovals.filter((p) => p.status === 'PENDING').map((p) => p.id);
      await audit.append('APPROVAL_WAIT_TIMED_OUT', {
        pendingIds,
        timeoutSeconds: approvalTimeoutMs / 1000,
      });
      emit('warning', {
        message: `Approval wait timed out after ${approvalTimeoutMs / 1000}s; ${pendingIds.length} approval(s) left PENDING and not executed.`,
      });
    }

    if (inFlightApprovals.size > 0) {
      await Promise.allSettled(Array.from(inFlightApprovals));
    }

    let cassette: CassetteRecordOutcome | undefined;
    if (options.recordCassette) {
      const skippedReason =
        killed || dispatchGate.isClosed()
          ? 'run was stopped by the kill switch'
          : options.testMode
            ? 'test mode run'
            : failedPortals.length > 0
              ? `portal extraction failed (${failedPortals.join(', ')})`
              : aiFailures.length > 0
                ? `${aiFailures.length} classification(s) failed (${aiFailures.join(', ')})`
                : Object.keys(recordedCassette).length === 0
                  ? 'no classifications were recorded'
                  : undefined;
      if (!skippedReason) {
        await fs.writeFile(cassettePath, JSON.stringify(recordedCassette, null, 2), 'utf8');
      } else {
        emit('warning', { message: `Cassette not written (${cassettePath} left unchanged): ${skippedReason}` });
      }
      cassette = { path: cassettePath, written: !skippedReason, ...(skippedReason ? { skippedReason } : {}) };
    }

    const finalStatus: ReviewFinalStatus =
      killed || dispatchGate.isClosed()
        ? 'INCOMPLETE_KILLED'
        : failedPortals.length > 0 || aiFailures.length > 0 || remediationFailures > 0
          ? 'COMPLETE_WITH_ERRORS'
          : 'COMPLETE';
    if (killPromise) await killPromise.catch(() => {});
    runSealed = true;
    await audit.append('RUN_COMPLETED', { status: finalStatus, totalTokens, pendingApprovals: pendingCount() });
    const manifest = await audit.writeReports(
      findings,
      firewallDecisions,
      dispatchGate.snapshot(),
      finalStatus,
      startedAt,
      { inferenceMode: cassetteMode }
    );
    emit('completed', { manifest, totalTokens });
    return {
      runId,
      manifest,
      findings,
      firewallDecisions,
      auditDir: audit.directory,
      status: finalStatus,
      referenceDate: referenceDateStr,
      pendingApprovals: pendingCount(),
      approvalWaitTimedOut,
      ...(cassette ? { cassette } : {}),
    };
  } catch (err) {
    approvalsClosed = true;
    // Let an approval already in flight finish before sealing, so nothing lands after RUN_COMPLETED.
    if (inFlightApprovals.size > 0) {
      await Promise.allSettled(Array.from(inFlightApprovals));
    }
    if (killPromise) await killPromise.catch(() => {});
    runSealed = true;
    const error = shortErrorMessage(err);
    await audit.append('RUN_COMPLETED', {
      status: 'FAILED',
      error,
      totalTokens,
      pendingApprovals: pendingCount(),
    });
    await audit.writeReports(
      findings,
      firewallDecisions,
      dispatchGate.snapshot(),
      'FAILED',
      startedAt,
      { inferenceMode: cassetteMode }
    );
    emit('warning', { message: `Run failed: ${error}` });
    throw err;
  } finally {
    approvalsClosed = true;
    await broker.close();
    await Promise.all(handles.map((h) => h.close()));
  }
}
