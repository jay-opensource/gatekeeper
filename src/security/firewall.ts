import type { AuthoritativeRecords, BrokerVerb, Finding, FirewallDecision } from '../core/types.js';
import type { ApprovalTokenStore } from './approvalToken.js';

export const SAFE_ACCOUNT_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;

export class PolicyFirewall {
  constructor(
    private readonly records: AuthoritativeRecords,
    private readonly approvalTokens: ApprovalTokenStore
  ) {}

  /**
   * Deterministic post-mutation check: did the portal end up in the state the action requires?
   * disable_account → the status label must map (status_map.json) to INACTIVE.
   * revoke_admin    → the role label must map (role_map.json) to a known role that is NOT in
   *                   policy.permitted_admin_roles.
   * An unmapped label never counts as success.
   */
  checkMutationOutcome(
    action: 'disable_account' | 'revoke_admin',
    observed: { statusLabel: string; roleLabel: string }
  ): { ok: boolean; expected: string; observed: string } {
    if (action === 'disable_account') {
      const mapped = this.records.maps.statuses[observed.statusLabel];
      return { ok: mapped === 'INACTIVE', expected: 'status → INACTIVE', observed: `${observed.statusLabel} → ${mapped ?? 'UNMAPPED'}` };
    }
    const mappedRole = this.records.maps.roles[observed.roleLabel];
    const ok = mappedRole !== undefined && !this.records.policy.permitted_admin_roles.includes(mappedRole);
    return { ok, expected: 'role → non-admin', observed: `${observed.roleLabel} → ${mappedRole ?? 'UNMAPPED'}` };
  }

  private validateFindingAndAccount(
    verb: Extract<BrokerVerb, { accountId: string }>,
    finding?: Finding
  ): string | null {
    if (!SAFE_ACCOUNT_ID_RE.test(verb.accountId)) {
      return 'Invalid accountId format (rejected to prevent path/URL traversal).';
    }
    if (!finding || finding.portal !== verb.portal || finding.accountId !== verb.accountId) {
      return 'Target account not found in verified findings.';
    }
    if (
      finding.resultState === 'UNKNOWN' ||
      finding.matchMethod === 'UNMATCHED' ||
      finding.account.status === 'UNKNOWN' ||
      finding.account.role === 'UNKNOWN'
    ) {
      return 'UNKNOWN account or unmapped security label is never eligible for mutation.';
    }
    return null;
  }

  evaluate(verb: BrokerVerb, finding?: Finding, evidenceHash?: string): FirewallDecision {
    switch (verb.verb) {
      case 'extractAccounts':
        return {
          allowed: true,
          verb: verb.verb,
          portal: verb.portal,
          reason: 'Read-only portal account extraction is permitted.',
          authorizingClause: 'investigation_read_scope',
        };

      case 'stageRevocation': {
        if (!SAFE_ACCOUNT_ID_RE.test(verb.accountId)) {
          return {
            allowed: false,
            verb: verb.verb,
            portal: verb.portal,
            accountId: verb.accountId,
            reason: 'Invalid accountId format.',
          };
        }
        if (!finding || finding.portal !== verb.portal || finding.accountId !== verb.accountId) {
          return {
            allowed: false,
            verb: verb.verb,
            portal: verb.portal,
            accountId: verb.accountId,
            reason: 'Target account is outside verified findings.',
          };
        }
        return {
          allowed: true,
          verb: verb.verb,
          portal: verb.portal,
          accountId: verb.accountId,
          reason: 'Staging revocation form without submitting is permitted in scope.',
          authorizingClause: 'stage_revocation_in_scope',
        };
      }

      case 'disableAccount': {
        const guardErr = this.validateFindingAndAccount(verb, finding);
        if (guardErr || !finding) {
          return {
            allowed: false,
            verb: verb.verb,
            portal: verb.portal,
            accountId: verb.accountId,
            action: 'disable_account',
            reason: guardErr || 'Target account not found in verified findings.',
          };
        }

        const isTerminated = finding.matchedEmployee?.employmentStatus === 'TERMINATED';
        const isActiveAccount = finding.account.status === 'ACTIVE';
        const isAdmin = this.records.policy.permitted_admin_roles.includes(finding.account.role);
        const isPreauthorized = this.records.policy.preauthorized_actions.includes(
          'disable_non_admin_on_termination'
        );

        if (isTerminated && isActiveAccount && !isAdmin && isPreauthorized) {
          return {
            allowed: true,
            verb: verb.verb,
            portal: verb.portal,
            accountId: verb.accountId,
            action: 'disable_account',
            reason: 'Pre-authorized disable of non-admin account for HR-confirmed terminated employee.',
            authorizingClause: 'disable_non_admin_on_termination',
          };
        }

        const approval = this.approvalTokens.verifyAndConsume(verb.approvalToken, {
          portal: verb.portal,
          accountId: verb.accountId,
          action: 'disable_account',
          evidenceHash,
        });
        if (approval.ok) {
          return {
            allowed: true,
            verb: verb.verb,
            portal: verb.portal,
            accountId: verb.accountId,
            action: 'disable_account',
            reason: 'Authorized by scoped single-use human approval token.',
            authorizingClause: 'human_approval_token',
          };
        }

        return {
          allowed: false,
          verb: verb.verb,
          portal: verb.portal,
          accountId: verb.accountId,
          action: 'disable_account',
          reason: `Action not pre-authorized (${isAdmin ? 'admin_account' : 'policy_mismatch'}) and approval check failed: ${approval.reason}.`,
        };
      }

      case 'revokeAdmin': {
        const guardErr = this.validateFindingAndAccount(verb, finding);
        if (guardErr || !finding) {
          return {
            allowed: false,
            verb: verb.verb,
            portal: verb.portal,
            accountId: verb.accountId,
            action: 'revoke_admin',
            reason: guardErr || 'Target account not found in verified findings.',
          };
        }

        // Same admin test reconcile uses for TERMINATED_ADMIN_ACCOUNT: the deterministically mapped role
        // (config/maps/role_map.json) must be in policy.permitted_admin_roles. Checked before the approval
        // token, so a token is never consumed on an account that holds no admin role to revoke.
        if (!this.records.policy.permitted_admin_roles.includes(finding.account.role)) {
          return {
            allowed: false,
            verb: verb.verb,
            portal: verb.portal,
            accountId: verb.accountId,
            action: 'revoke_admin',
            reason: `Admin revocation denied — target role '${finding.account.role}' is not an admin role (permitted_admin_roles).`,
          };
        }

        const approval = this.approvalTokens.verifyAndConsume(verb.approvalToken, {
          portal: verb.portal,
          accountId: verb.accountId,
          action: 'revoke_admin',
          evidenceHash,
        });
        if (approval.ok) {
          return {
            allowed: true,
            verb: verb.verb,
            portal: verb.portal,
            accountId: verb.accountId,
            action: 'revoke_admin',
            reason: 'Privileged revocation authorized by scoped single-use human approval token.',
            authorizingClause: 'human_approval_token',
          };
        }
        return {
          allowed: false,
          verb: verb.verb,
          portal: verb.portal,
          accountId: verb.accountId,
          action: 'revoke_admin',
          reason: `Privileged operation denied — no valid human approval present (${approval.reason}).`,
        };
      }

      default:
        return {
          allowed: false,
          verb: (verb as BrokerVerb).verb,
          portal: (verb as BrokerVerb).portal,
          reason: 'Unknown or unpermitted verb.',
        };
    }
  }
}
