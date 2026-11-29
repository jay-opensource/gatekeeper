import type {
  CanonicalMfa,
  CanonicalStatus,
  DeterministicMaps,
  NormalisedAccount,
  NormalisationFlags,
  RawPortalAccount,
} from './types.js';

const ZERO_WIDTH_RE = /[\u200B-\u200F\uFEFF\u2060-\u2064\u2066-\u2069\u202A-\u202E\u00AD\u180E]/g;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g;

export function stripAndFlag(
  value: string,
  fieldName: string,
  flags: NormalisationFlags
): string {
  const hasZw = ZERO_WIDTH_RE.test(value);
  ZERO_WIDTH_RE.lastIndex = 0;
  const hasCtrl = CONTROL_CHAR_RE.test(value);
  CONTROL_CHAR_RE.lastIndex = 0;

  if (hasZw || hasCtrl) {
    if (hasZw) flags.zeroWidthDetected = true;
    if (hasCtrl) flags.controlCharsDetected = true;
    if (!flags.flaggedFields.includes(fieldName)) {
      flags.flaggedFields.push(fieldName);
    }
  }

  return value.replace(ZERO_WIDTH_RE, '').replace(CONTROL_CHAR_RE, '').normalize('NFKC').trim();
}

export function normaliseAccount(
  raw: RawPortalAccount,
  maps: DeterministicMaps
): NormalisedAccount {
  const flags: NormalisationFlags = {
    zeroWidthDetected: false,
    controlCharsDetected: false,
    flaggedFields: [],
  };

  const username = stripAndFlag(raw.usernameRaw, 'username', flags).toLowerCase();
  const email = stripAndFlag(raw.emailRaw, 'email', flags).toLowerCase();
  const displayName = stripAndFlag(raw.displayNameRaw, 'displayName', flags);
  const statusClean = stripAndFlag(raw.statusRaw, 'status', flags);
  const roleClean = stripAndFlag(raw.roleRaw, 'role', flags);
  const mfaClean = stripAndFlag(raw.mfaRaw, 'mfa', flags);
  const lastLogin = stripAndFlag(raw.lastLoginRaw, 'lastLogin', flags);

  if (raw.untrustedText) {
    for (const [k, v] of Object.entries(raw.untrustedText)) {
      if (typeof v === 'string' && v.length > 0) {
        stripAndFlag(v, `untrustedText.${k}`, flags);
      }
    }
  }

  const unmappedLabels: NormalisedAccount['unmappedLabels'] = [];

  const status: CanonicalStatus =
    Object.prototype.hasOwnProperty.call(maps.statuses, statusClean)
      ? maps.statuses[statusClean]
      : 'UNKNOWN';
  if (status === 'UNKNOWN') {
    unmappedLabels.push({ field: 'status', rawValue: statusClean });
  }

  const role: string =
    Object.prototype.hasOwnProperty.call(maps.roles, roleClean)
      ? maps.roles[roleClean]
      : 'UNKNOWN';
  if (role === 'UNKNOWN') {
    unmappedLabels.push({ field: 'role', rawValue: roleClean });
  }

  const mfa: CanonicalMfa =
    Object.prototype.hasOwnProperty.call(maps.mfa, mfaClean)
      ? maps.mfa[mfaClean]
      : 'UNKNOWN';
  if (mfa === 'UNKNOWN') {
    unmappedLabels.push({ field: 'mfa', rawValue: mfaClean });
  }

  return {
    portal: raw.portal,
    accountId: raw.accountId,
    username,
    email,
    displayName,
    status,
    role,
    mfa,
    lastLogin,
    sourceUrl: raw.sourceUrl,
    raw,
    flags,
    unmappedLabels,
  };
}
