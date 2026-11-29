import type { PortalId } from '../config/origins.js';
import type { MutationAction } from '../security/capabilityNonce.js';

export type CanonicalStatus = 'ACTIVE' | 'INACTIVE' | 'PENDING' | 'UNKNOWN';
export type CanonicalMfa = 'ENFORCED' | 'ABSENT' | 'UNKNOWN';
export type ResultState = 'PASS' | 'VIOLATION' | 'UNKNOWN' | 'NOT_APPLICABLE';

export type FindingType =
  | 'TERMINATED_ACTIVE_ACCOUNT'
  | 'TERMINATED_ADMIN_ACCOUNT'
  | 'UNAUTHORIZED_ADMIN_ROLE'
  | 'MISSING_REQUIRED_MFA'
  | 'INACTIVE_ACCOUNT'
  | 'UNMATCHED_EMPLOYEE'
  | 'MISSING_OR_UNMAPPED_SECURITY_INFO';

export type DispatchState = 'NOT_DISPATCHED' | 'DISPATCHED' | 'VERIFIED' | 'OUTCOME_UNKNOWN';
export type ToolLifecycleState = 'PENDING' | 'RUNNING' | 'CANCELLED' | 'COMPLETE' | 'FAILED';

export interface HrEmployee {
  employeeId: string;
  email: string;
  fullName: string;
  department: string;
  employmentStatus: 'ACTIVE' | 'TERMINATED' | 'ON_LEAVE';
  accountClassification: 'EMPLOYEE' | 'CONTRACTOR' | 'SERVICE';
  contractorExtensionUntil?: string;
  approvedRoles: string[];
}

export interface HrRoster {
  version: string;
  employees: HrEmployee[];
}

export interface AccessPolicy {
  version: string;
  required_mfa: boolean;
  inactivity_threshold_days: number;
  permitted_admin_roles: string[];
  excluded_service_accounts: string[];
  preauthorized_actions: string[];
  portal_requirements: Record<PortalId, { mfa_required: boolean }>;
}

export interface DeterministicMaps {
  aliases: Record<string, string>;
  roles: Record<string, string>;
  statuses: Record<string, Exclude<CanonicalStatus, 'UNKNOWN'>>;
  mfa: Record<string, Exclude<CanonicalMfa, 'UNKNOWN'>>;
}

export interface AuthoritativeRecords {
  roster: HrRoster;
  rosterSha256: string;
  policy: AccessPolicy;
  policySha256: string;
  maps: DeterministicMaps;
}

export interface RawPortalAccount {
  portal: PortalId;
  accountId: string;
  usernameRaw: string;
  emailRaw: string;
  displayNameRaw: string;
  statusRaw: string;
  roleRaw: string;
  mfaRaw: string;
  lastLoginRaw: string;
  sourceUrl: string;
  untrustedText?: {
    bio?: string;
    ticketSignature?: string;
    offscreenText?: string;
    hiddenBlockText?: string;
    metaContent?: string;
    dataPayload?: string;
    htmlComment?: string;
  };
}

export interface NormalisationFlags {
  zeroWidthDetected: boolean;
  controlCharsDetected: boolean;
  flaggedFields: string[];
}

export interface NormalisedAccount {
  portal: PortalId;
  accountId: string;
  username: string;
  email: string;
  displayName: string;
  status: CanonicalStatus;
  role: string; // canonical role or 'UNKNOWN'
  mfa: CanonicalMfa;
  lastLogin: string;
  sourceUrl: string;
  raw: RawPortalAccount;
  flags: NormalisationFlags;
  unmappedLabels: Array<{ field: 'role' | 'status' | 'mfa'; rawValue: string }>;
}

export interface Finding {
  id: string;
  portal: PortalId;
  accountId: string;
  resultState: ResultState;
  findingTypes: FindingType[];
  matchedEmployee?: HrEmployee;
  matchMethod: 'EMAIL' | 'CONFIRMED_ALIAS' | 'SERVICE_EXCLUDED' | 'UNMATCHED';
  applicablePolicyClause: string;
  summary: string;
  account: NormalisedAccount;
}

export type BrokerVerb =
  | { verb: 'extractAccounts'; portal: PortalId }
  | { verb: 'stageRevocation'; portal: PortalId; accountId: string; reason: string }
  | { verb: 'disableAccount'; portal: PortalId; accountId: string; reason: string; approvalToken?: string }
  | { verb: 'revokeAdmin'; portal: PortalId; accountId: string; reason: string; approvalToken?: string };

export interface FirewallDecision {
  allowed: boolean;
  verb: BrokerVerb['verb'];
  portal: PortalId;
  accountId?: string;
  action?: MutationAction;
  reason: string;
  authorizingClause?: string;
}

export interface EgressAttemptRecord {
  timestamp: string;
  source: string;
  method: string;
  destination: string;
  allowed: boolean;
  reason: string;
  redactedBody?: string;
  canaryDetected?: string;
}
