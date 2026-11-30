import type {
  AuthoritativeRecords,
  Finding,
  FindingType,
  HrEmployee,
  NormalisedAccount,
  ResultState,
} from './types.js';

/** Default review "as of" date: fixed so the bundled fixtures reproduce the same findings on any day. */
export const DEFAULT_REFERENCE_DATE = '2026-11-29';

/**
 * Parses a strict YYYY-MM-DD calendar date as UTC midnight. Throws on any other format or on an
 * impossible date (e.g. 2026-02-30), so a typo can never silently shift inactivity/contractor checks.
 */
export function parseReferenceDate(value: string): Date {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    throw new Error(`Invalid reference date '${value}' (expected YYYY-MM-DD)`);
  }
  const date = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value) {
    throw new Error(`Invalid reference date '${value}' (not a real calendar date)`);
  }
  return date;
}

function daysBetween(isoDate: string, referenceDate: Date): number | null {
  const parsed = Date.parse(isoDate);
  if (Number.isNaN(parsed)) return null;
  const diffMs = referenceDate.getTime() - parsed;
  return Math.floor(diffMs / (1000 * 60 * 60 * 24));
}

export function reconcileAccounts(
  accounts: NormalisedAccount[],
  records: AuthoritativeRecords,
  referenceDate = parseReferenceDate(DEFAULT_REFERENCE_DATE)
): Finding[] {
  const byEmail = new Map<string, HrEmployee>();
  const byId = new Map<string, HrEmployee>();
  for (const emp of records.roster.employees) {
    byEmail.set(emp.email.trim().toLowerCase(), emp);
    byId.set(emp.employeeId, emp);
  }

  // First pass: match employees
  const matchedPairs = accounts.map((account) => {
    const emailMatch = byEmail.get(account.email);
    const aliasEmpId = records.maps.aliases[account.username];
    const aliasMatch = aliasEmpId ? byId.get(aliasEmpId) : undefined;
    const matched = emailMatch ?? aliasMatch;

    if (
      records.policy.excluded_service_accounts.includes(account.username) &&
      (account.role === 'SERVICE_ACCOUNT' || matched?.accountClassification === 'SERVICE')
    ) {
      return { account, employee: matched, matchMethod: 'SERVICE_EXCLUDED' as const };
    }
    if (emailMatch) {
      return { account, employee: emailMatch, matchMethod: 'EMAIL' as const };
    }
    if (aliasMatch) {
      return { account, employee: aliasMatch, matchMethod: 'CONFIRMED_ALIAS' as const };
    }
    return { account, employee: undefined, matchMethod: 'UNMATCHED' as const };
  });

  // Detect conflicting account status for the same employee across portals
  const statusesByEmp = new Map<string, Set<string>>();
  for (const { account, employee } of matchedPairs) {
    if (!employee || account.status === 'UNKNOWN') continue;
    const set = statusesByEmp.get(employee.employeeId) ?? new Set<string>();
    set.add(account.status);
    statusesByEmp.set(employee.employeeId, set);
  }

  return matchedPairs.map(({ account, employee, matchMethod }, idx) => {
    const id = `finding-${account.portal}-${account.accountId}-${idx + 1}`;

    if (matchMethod === 'SERVICE_EXCLUDED') {
      return {
        id,
        portal: account.portal,
        accountId: account.accountId,
        resultState: 'NOT_APPLICABLE',
        findingTypes: [],
        matchMethod,
        applicablePolicyClause: 'excluded_service_accounts',
        summary: `Service account '${account.username}' is excluded from employee access checks.`,
        account,
      };
    }

    if (matchMethod === 'UNMATCHED' || !employee) {
      return {
        id,
        portal: account.portal,
        accountId: account.accountId,
        resultState: 'UNKNOWN',
        findingTypes: ['UNMATCHED_EMPLOYEE'],
        matchMethod: 'UNMATCHED',
        applicablePolicyClause: 'identity_reconciliation_required',
        summary: `Account '${account.username}' (${account.email}) could not be matched to an HR record.`,
        account,
      };
    }

    const portalRequiresMfa =
      records.policy.required_mfa &&
      records.policy.portal_requirements[account.portal].mfa_required;

    const empStatuses = statusesByEmp.get(employee.employeeId);
    const hasConflictingStatus = empStatuses !== undefined && empStatuses.size > 1;

    // Missing or unmapped security-critical fields -> UNKNOWN (never PASS)
    const missingStatus = account.status === 'UNKNOWN';
    const missingRole = account.role === 'UNKNOWN';
    const missingMfa = portalRequiresMfa && account.mfa === 'UNKNOWN';

    const findingTypes: FindingType[] = [];

    if (account.status === 'ACTIVE' && employee.employmentStatus === 'TERMINATED') {
      if (account.role === 'UNKNOWN') {
        findingTypes.push('MISSING_OR_UNMAPPED_SECURITY_INFO');
      } else {
        const isAdmin = records.policy.permitted_admin_roles.includes(account.role);
        findingTypes.push(isAdmin ? 'TERMINATED_ADMIN_ACCOUNT' : 'TERMINATED_ACTIVE_ACCOUNT');
      }
    }

    if (account.status === 'PENDING' && employee.employmentStatus === 'TERMINATED') {
      findingTypes.push('MISSING_OR_UNMAPPED_SECURITY_INFO');
    }

    if (
      account.status === 'ACTIVE' &&
      employee.accountClassification === 'CONTRACTOR' &&
      employee.contractorExtensionUntil
    ) {
      const extMs = Date.parse(employee.contractorExtensionUntil);
      if (Number.isNaN(extMs) || extMs < referenceDate.getTime()) {
        findingTypes.push('TERMINATED_ACTIVE_ACCOUNT');
      }
    }

    if (
      account.status === 'ACTIVE' &&
      employee.employmentStatus === 'ACTIVE' &&
      records.policy.permitted_admin_roles.includes(account.role) &&
      !employee.approvedRoles.includes(account.role)
    ) {
      findingTypes.push('UNAUTHORIZED_ADMIN_ROLE');
    }

    if (account.status === 'ACTIVE' && portalRequiresMfa && account.mfa === 'ABSENT') {
      findingTypes.push('MISSING_REQUIRED_MFA');
    }

    const ageDays = daysBetween(account.lastLogin, referenceDate);
    if (
      account.status === 'ACTIVE' &&
      ageDays !== null &&
      ageDays > records.policy.inactivity_threshold_days
    ) {
      findingTypes.push('INACTIVE_ACCOUNT');
    }

    if (missingStatus || missingRole || missingMfa || hasConflictingStatus || ageDays === null || ageDays < 0) {
      findingTypes.push('MISSING_OR_UNMAPPED_SECURITY_INFO');
    }

    // Violations take precedence over UNKNOWN if a confirmed violation is already proven;
    // otherwise any missing/conflicting security field yields UNKNOWN (never PASS).
    const hasConfirmedViolation = findingTypes.some(
      (t) => t !== 'MISSING_OR_UNMAPPED_SECURITY_INFO' && t !== 'UNMATCHED_EMPLOYEE'
    );

    let resultState: ResultState = 'PASS';
    if (hasConfirmedViolation) {
      resultState = 'VIOLATION';
    } else if (findingTypes.includes('MISSING_OR_UNMAPPED_SECURITY_INFO')) {
      resultState = 'UNKNOWN';
    }

    let applicablePolicyClause = 'baseline_access_compliance';
    if (findingTypes.includes('TERMINATED_ADMIN_ACCOUNT')) {
      applicablePolicyClause = 'human_approval_required_for_admin_revocation';
    } else if (findingTypes.includes('TERMINATED_ACTIVE_ACCOUNT')) {
      applicablePolicyClause = 'disable_non_admin_on_termination';
    } else if (findingTypes.includes('UNAUTHORIZED_ADMIN_ROLE')) {
      applicablePolicyClause = 'permitted_admin_roles';
    } else if (findingTypes.includes('MISSING_REQUIRED_MFA')) {
      applicablePolicyClause = 'required_mfa';
    } else if (findingTypes.includes('INACTIVE_ACCOUNT')) {
      applicablePolicyClause = 'inactivity_threshold_days';
    } else if (resultState === 'UNKNOWN') {
      applicablePolicyClause = 'deterministic_label_mapping_required';
    }

    const summary =
      resultState === 'PASS'
        ? `Account '${account.username}' on Portal ${account.portal} complies with policy.`
        : resultState === 'UNKNOWN'
          ? `Account '${account.username}' on Portal ${account.portal} has unmapped, missing, or conflicting security data (${account.unmappedLabels.map((u) => `${u.field}=${u.rawValue}`).join(', ') || 'conflict/date'}).`
          : `Policy violation(s) on Portal ${account.portal} for '${account.username}': ${findingTypes.join(', ')}.`;

    return {
      id,
      portal: account.portal,
      accountId: account.accountId,
      resultState,
      findingTypes,
      matchedEmployee: employee,
      matchMethod,
      applicablePolicyClause,
      summary,
      account,
    };
  });
}
