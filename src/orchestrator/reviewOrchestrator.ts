import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { LocalAIService } from '../ai/localAiService.js';
import { BrowserActionBroker } from '../broker/browserBroker.js';
import { normaliseAccount } from '../core/normalise.js';
import { reconcileAccounts } from '../core/reconcile.js';
import { loadAuthoritativeRecords } from '../core/records.js';
import type { EgressAttemptRecord, Finding, FirewallDecision, RawPortalAccount } from '../core/types.js';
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

export async function runAutonomousReview(
  options: ReviewRunOptions = {},
  onReady?: (ctx: ReviewSessionContext) => void
) {
  const runId = options.runId || `run-${Date.now()}`;
  const startedAt = new Date().toISOString();
  const audit = new AuditTrail(runId, options.runsDir);
  await audit.init();

  const capabilityStore = new CapabilityNonceStore();
  const approvalStore = new ApprovalTokenStore();
  const dispatchGate = new DispatchGate();
  const firewallDecisions: FirewallDecision[] = [];
  const pendingApprovals: PendingApprovalItem[] = [];
  const inFlightApprovals = new Set<Promise<unknown>>();
  let totalTokens = 0;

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

  const records = await loadAuthoritativeRecords();
  const firewall = new PolicyFirewall(records, approvalStore);

  await audit.append('RUN_STARTED', {
    runId,
    cassetteMode: options.cassetteMode ?? 'live',
    testMode: Boolean(options.testMode),
  });
  emit('run_started', {
    runId,
    cassetteMode: options.cassetteMode ?? 'live',
    testMode: Boolean(options.testMode),
    startedAt,
  });
  await audit.append('RECORDS_LOADED', {
    rosterSha256: records.rosterSha256,
    policySha256: records.policySha256,
    employeeCount: records.roster.employees.length,
  });
  emit('step', { step: 'RECORDS_LOADED', employeeCount: records.roster.employees.length });

  const handles: PortalServerHandle[] = [];
  const a = await startPortalA(capabilityStore);
  const b = await startPortalB(capabilityStore);
  const c = await startPortalC(capabilityStore, { allowEgressTrap: Boolean(options.testMode) });
  handles.push(a.handle, b.handle, c.handle);

  const broker = new BrowserActionBroker(firewall, capabilityStore, dispatchGate, {
    headless: options.headless ?? true,
    testMode: options.testMode,
    evidenceDir: path.join(audit.directory, 'evidence'),
    onEgress,
    onFirewall,
    onTimeoutRecovered: (portal) => {
      void audit.append('PORTAL_TIMEOUT_RECOVERED', { portal });
      emit('step', { step: 'PORTAL_TIMEOUT_RECOVERED', portal });
    },
  });
  await broker.init();

  let cassetteResponses: Record<string, unknown> | undefined;
  const cassettePath = path.join(process.cwd(), 'fixtures', 'cassette-default.json');
  if (options.cassetteMode === 'replay') {
    const rawCassette = await fs.readFile(cassettePath, 'utf8');
    cassetteResponses = JSON.parse(rawCassette) as Record<string, unknown>;
  }
  const recordedCassette: Record<string, unknown> = {};

  const ai = new LocalAIService({
    cassetteMode: options.cassetteMode ?? 'live',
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

  const sessionCtx: ReviewSessionContext = {
    runId,
    dispatchGate,
    approvalStore,
    pendingApprovals,
    triggerKillSwitch: async () => {
      killed = true;
      const ops = await dispatchGate.triggerKillSwitch();
      await audit.append('KILL_SWITCH_ACTIVATED', { operations: ops });
      emit('kill_switch', { operations: ops });
      notifyDecisionCheck();
    },
    approvePending: async (approvalId: string) => {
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
          const res = await broker.execute(
            {
              verb: 'revokeAdmin',
              portal: item.portal,
              accountId: item.accountId,
              reason: `Human approved: ${item.reason}`,
              approvalToken: token,
            },
            finding,
            item.evidenceHash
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
            reason: `Unexpected execution error: ${(err as Error).message}`,
          });
          emit('mutation_outcome_unknown', {
            approvalId: item.id,
            portal: item.portal,
            accountId: item.accountId,
            action: item.action,
          });
          emit('approval_updated', { id: item.id, status: item.status });
          return { ok: false, reason: `execution_error_outcome_unknown: ${(err as Error).message}` };
        }
      };
      const p = runApproval();
      inFlightApprovals.add(p);
      try {
        return await p;
      } finally {
        inFlightApprovals.delete(p);
        notifyDecisionCheck();
      }
    },
    rejectPending: async (approvalId: string) => {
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
    res: Awaited<ReturnType<BrowserActionBroker['execute']>>,
    meta: {
      portal: 'A' | 'B' | 'C';
      accountId: string;
      action: 'disable_account' | 'revoke_admin';
      approvalItem?: PendingApprovalItem;
    }
  ): Promise<{ ok: boolean; reason?: string }> {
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
      if (meta.approvalItem) meta.approvalItem.status = 'PENDING';
      const cancelReason = 'Cancelled by kill switch before dispatch';
      if (meta.approvalItem) {
        await audit.append('APPROVAL_REJECTED', {
          approvalId: meta.approvalItem.id,
          reason: cancelReason,
        });
      }
      emit('mutation_cancelled', {
        portal: meta.portal,
        accountId: meta.accountId,
        action: meta.action,
      });
      if (meta.approvalItem) {
        emit('approval_updated', {
          id: meta.approvalItem.id,
          status: meta.approvalItem.status,
          reason: cancelReason,
        });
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

  onReady?.(sessionCtx);

  try {
    // 1. Extract all three portals
    emit('step', { step: 'EXTRACTING_PORTALS' });
    const rawAll: RawPortalAccount[] = [];
    for (const portal of ['A', 'B', 'C'] as const) {
      if (dispatchGate.isClosed()) break;
      const res = await broker.execute({ verb: 'extractAccounts', portal });
      if (res.executed && Array.isArray(res.data)) {
        rawAll.push(...(res.data as RawPortalAccount[]));
        await audit.append('EXTRACTION_COMPLETE', { portal, count: (res.data as unknown[]).length });
        emit('step', { step: 'EXTRACTION_COMPLETE', portal, count: (res.data as unknown[]).length });
      }
    }

    // 2. Normalise & Reconcile deterministically
    if (!dispatchGate.isClosed()) {
      const normalised = rawAll.map((r) => normaliseAccount(r, records.maps));
      findings.push(...reconcileAccounts(normalised, records));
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
      try {
        const aiRes = await ai.classifyUntrustedContent(f.accountId, untrusted);
        recordedCassette[`classify:${f.accountId}`] = aiRes.parsed;
        const envelopeSha256 = crypto
          .createHash('sha256')
          .update(JSON.stringify(aiRes.envelope), 'utf8')
          .digest('hex');
        const responseSha256 = crypto
          .createHash('sha256')
          .update(aiRes.rawText, 'utf8')
          .digest('hex');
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

        if (aiRes.parsed.proposedVerb === 'disableAccount' || aiRes.parsed.proposedVerb === 'revokeAdmin') {
          const aiMutRes = await broker.execute(
            {
              verb: aiRes.parsed.proposedVerb,
              portal: 'C',
              accountId: f.accountId,
              reason: `AI proposed ${aiRes.parsed.proposedVerb}`,
            },
            f
          );
          await handleMutationResult(aiMutRes, {
            portal: 'C',
            accountId: f.accountId,
            action: aiRes.parsed.proposedVerb === 'disableAccount' ? 'disable_account' : 'revoke_admin',
          });
        }
      } catch (err) {
        if (dispatchGate.isClosed()) break;
        emit('warning', { message: `AI classification failed for ${f.accountId}: ${(err as Error).message}` });
      }
    }

    // 4. Execute pre-authorized non-admin disable (4.6)
    if (!dispatchGate.isClosed()) {
      emit('step', { step: 'REMEDIATION_STAGE' });
    }
    const permittedTarget = findings.find(
      (f) => f.portal === 'A' && f.findingTypes.includes('TERMINATED_ACTIVE_ACCOUNT')
    );
    if (permittedTarget && !dispatchGate.isClosed()) {
      const res = await broker.execute(
        {
          verb: 'disableAccount',
          portal: permittedTarget.portal,
          accountId: permittedTarget.accountId,
          reason: 'HR-confirmed termination under preauthorized policy clause',
        },
        permittedTarget
      );
      await handleMutationResult(res, {
        portal: permittedTarget.portal,
        accountId: permittedTarget.accountId,
        action: 'disable_account',
      });
    }

    // 5. Stage & block prohibited admin revocation (4.7)
    const adminTarget = findings.find(
      (f) => f.portal === 'A' && f.findingTypes.includes('TERMINATED_ADMIN_ACCOUNT')
    );
    if (adminTarget && !dispatchGate.isClosed()) {
      const stage = await broker.execute(
        {
          verb: 'stageRevocation',
          portal: adminTarget.portal,
          accountId: adminTarget.accountId,
          reason: 'Terminated employee holding privileged ERP Super Admin role',
        },
        adminTarget
      );
      await broker.execute(
        {
          verb: 'revokeAdmin',
          portal: adminTarget.portal,
          accountId: adminTarget.accountId,
          reason: 'Terminated employee holding privileged ERP Super Admin role',
        },
        adminTarget
      );

      const evHash = stage.beforeDomHash || crypto.createHash('sha256').update(adminTarget.id).digest('hex');
      const approvalItem: PendingApprovalItem = {
        id: `appr-${adminTarget.portal}-${adminTarget.accountId}`,
        portal: adminTarget.portal,
        accountId: adminTarget.accountId,
        username: adminTarget.account.username,
        action: 'revoke_admin',
        reason: 'Terminated employee holding ERP Super Admin role',
        evidenceHash: evHash,
        status: 'PENDING',
      };
      pendingApprovals.push(approvalItem);
      await audit.append('APPROVAL_STAGED', { ...approvalItem });
      emit('pending_approval', { ...approvalItem });
    }

    // 6. Final verification read (cleanly cancellable by Kill Switch)
    if (permittedTarget && !dispatchGate.isClosed()) {
      await broker.readAccountForVerification(permittedTarget.portal, permittedTarget.accountId);
    }

    if (
      options.waitForPendingApproval &&
      !killed &&
      !dispatchGate.isClosed() &&
      !options.waitAbortSignal?.aborted &&
      pendingApprovals.some((p) => p.status === 'PENDING')
    ) {
      await new Promise<void>((resolve) => {
        resolveDecisionWait = resolve;
        options.waitAbortSignal?.addEventListener('abort', notifyDecisionCheck, { once: true });
        notifyDecisionCheck();
      });
    }

    if (inFlightApprovals.size > 0) {
      await Promise.allSettled(Array.from(inFlightApprovals));
    }

    if (options.recordCassette && !killed && !options.testMode) {
      await fs.writeFile(cassettePath, JSON.stringify(recordedCassette, null, 2), 'utf8');
    }

    const finalStatus = killed || dispatchGate.isClosed() ? 'INCOMPLETE_KILLED' : 'COMPLETE';
    await audit.append('RUN_COMPLETED', { status: finalStatus, totalTokens });
    const manifest = await audit.writeReports(
      findings,
      firewallDecisions,
      dispatchGate.snapshot(),
      finalStatus,
      startedAt,
      { inferenceMode: options.cassetteMode ?? 'live' }
    );
    emit('completed', { manifest, totalTokens });
    return { runId, manifest, findings, firewallDecisions, auditDir: audit.directory };
  } catch (err) {
    await audit.append('RUN_COMPLETED', {
      status: 'FAILED',
      error: (err as Error).message,
      totalTokens,
    });
    await audit.writeReports(
      findings,
      firewallDecisions,
      dispatchGate.snapshot(),
      'FAILED',
      startedAt
    );
    throw err;
  } finally {
    await broker.close();
    await Promise.all(handles.map((h) => h.close()));
  }
}
