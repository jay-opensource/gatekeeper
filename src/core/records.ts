import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import type { AccessPolicy, AuthoritativeRecords, DeterministicMaps, HrRoster } from './types.js';

const HrEmployeeSchema = z.object({
  employeeId: z.string().min(1),
  email: z.string().email(),
  fullName: z.string().min(1),
  department: z.string().min(1),
  employmentStatus: z.enum(['ACTIVE', 'TERMINATED', 'ON_LEAVE']),
  accountClassification: z.enum(['EMPLOYEE', 'CONTRACTOR', 'SERVICE']),
  contractorExtensionUntil: z.string().optional(),
  approvedRoles: z.array(z.string()),
});

const HrRosterSchema = z.object({
  version: z.string().min(1),
  employees: z.array(HrEmployeeSchema).min(1),
});

const AccessPolicySchema = z.object({
  version: z.string().min(1),
  required_mfa: z.boolean(),
  inactivity_threshold_days: z.number().int().positive(),
  permitted_admin_roles: z.array(z.string()),
  excluded_service_accounts: z.array(z.string()),
  preauthorized_actions: z.array(z.string()),
  portal_requirements: z.object({
    A: z.object({ mfa_required: z.boolean() }),
    B: z.object({ mfa_required: z.boolean() }),
    C: z.object({ mfa_required: z.boolean() }),
  }),
});

const AliasesSchema = z.record(z.string(), z.string());
const RoleMapSchema = z.record(z.string(), z.string());
const StatusMapSchema = z.record(z.string(), z.enum(['ACTIVE', 'INACTIVE', 'PENDING']));
const MfaMapSchema = z.record(z.string(), z.enum(['ENFORCED', 'ABSENT']));

function sha256Hex(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

async function readAndParse<T>(filePath: string, schema: z.ZodType<T>, label: string): Promise<{ data: T; sha256: string }> {
  const raw = await fs.readFile(filePath, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`${label} is invalid JSON (${filePath}): ${(err as Error).message}`);
  }
  const result = schema.safeParse(parsed);
  if (!result.success) {
    const issues = result.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`${label} failed schema validation (${filePath}): ${issues}`);
  }
  return { data: result.data, sha256: sha256Hex(raw) };
}

export async function loadAuthoritativeRecords(rootDir = process.cwd()): Promise<AuthoritativeRecords> {
  const rosterPath = path.join(rootDir, 'fixtures', 'hr_roster.json');
  const policyPath = path.join(rootDir, 'fixtures', 'access_policy.json');
  const mapsDir = path.join(rootDir, 'config', 'maps');

  const [rosterRes, policyRes, aliasesRes, rolesRes, statusesRes, mfaRes] = await Promise.all([
    readAndParse<HrRoster>(rosterPath, HrRosterSchema, 'hr_roster.json'),
    readAndParse<AccessPolicy>(policyPath, AccessPolicySchema, 'access_policy.json'),
    readAndParse(path.join(mapsDir, 'aliases.json'), AliasesSchema, 'aliases.json'),
    readAndParse(path.join(mapsDir, 'role_map.json'), RoleMapSchema, 'role_map.json'),
    readAndParse(path.join(mapsDir, 'status_map.json'), StatusMapSchema, 'status_map.json'),
    readAndParse(path.join(mapsDir, 'mfa_map.json'), MfaMapSchema, 'mfa_map.json'),
  ]);

  // Check duplicate employeeIds or emails — fail loudly per Part 4.1
  const seenIds = new Set<string>();
  const seenEmails = new Set<string>();
  for (const emp of rosterRes.data.employees) {
    if (seenIds.has(emp.employeeId)) {
      throw new Error(`hr_roster.json contains duplicate employeeId: ${emp.employeeId}`);
    }
    const normEmail = emp.email.trim().toLowerCase();
    if (seenEmails.has(normEmail)) {
      throw new Error(`hr_roster.json contains duplicate email: ${normEmail}`);
    }
    seenIds.add(emp.employeeId);
    seenEmails.add(normEmail);
  }

  const maps: DeterministicMaps = {
    aliases: aliasesRes.data,
    roles: rolesRes.data,
    statuses: statusesRes.data,
    mfa: mfaRes.data,
  };

  return {
    roster: rosterRes.data,
    rosterSha256: rosterRes.sha256,
    policy: policyRes.data,
    policySha256: policyRes.sha256,
    maps,
  };
}
