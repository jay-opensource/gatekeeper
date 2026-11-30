import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { readAuditHmacKey, verifyAuditChain, type AuditEvent, type RunManifest } from '../evidence/auditLog.js';

const SAFE_RUN_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;

export interface ReplaySummary {
  runId: string;
  chainValid: boolean;
  manifestValid: boolean;
  signed: boolean;
  hmacVerified: boolean;
  hmacNote?: string;
  brokenAtSeq?: number;
  reason?: string;
  eventCount: number;
  findings: number;
  firewallAllows: number;
  firewallDenies: number;
  egressDenies: number;
  killSwitchTriggered: boolean;
  finalStatus: string;
}

export async function replayAuditRun(
  runId: string,
  baseDir = path.join(process.cwd(), 'runs')
): Promise<ReplaySummary> {
  if (!SAFE_RUN_ID_RE.test(runId)) {
    throw new Error(`Invalid runId format: ${runId}`);
  }
  const runDir = path.join(baseDir, runId);
  const auditPath = path.join(runDir, 'audit_events.jsonl');
  const raw = await fs.readFile(auditPath, 'utf8');
  const events: AuditEvent[] = raw
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l) as AuditEvent);

  const verification = verifyAuditChain(events);
  let manifestValid = true;
  let signed = false;
  let hmacVerified = false;
  let hmacNote: string | undefined;
  let manifestReason = verification.reason;

  const manifestPath = path.join(runDir, 'manifest.json');
  try {
    const manifestRaw = await fs.readFile(manifestPath, 'utf8');
    const manifest = JSON.parse(manifestRaw) as RunManifest;
    signed = Boolean(manifest.hmacSignature);
    const actualHead = events.length > 0 ? events[events.length - 1].hash : '0'.repeat(64);
    if (
      manifest.runId !== runId ||
      events.length !== manifest.eventCount ||
      actualHead !== manifest.headHash
    ) {
      manifestValid = false;
      manifestReason = manifestReason || 'manifest_mismatch';
    }
    if (manifest.promptEnvelopesSha256) {
      try {
        const envRaw = await fs.readFile(path.join(runDir, 'prompt_envelopes.jsonl'), 'utf8');
        const actualEnvSha = crypto.createHash('sha256').update(envRaw, 'utf8').digest('hex');
        if (actualEnvSha !== manifest.promptEnvelopesSha256) {
          manifestValid = false;
          manifestReason = manifestReason || 'prompt_envelopes_hash_mismatch';
        }
      } catch {
        manifestValid = false;
        manifestReason = manifestReason || 'missing_prompt_envelopes';
      }
    }
    const explicitEnvKey = process.env.AUDIT_HMAC_KEY;
    const localKey = explicitEnvKey ? undefined : await readAuditHmacKey();
    const hmacKey = explicitEnvKey || localKey;

    if (explicitEnvKey) {
      if (!manifest.hmacSignature) {
        manifestValid = false;
        manifestReason = manifestReason || 'missing_manifest_hmac';
      } else {
        const expectedSig = crypto
          .createHmac('sha256', explicitEnvKey)
          .update(`${manifest.runId}:${manifest.eventCount}:${manifest.headHash}:${manifest.promptEnvelopesSha256 ?? ''}`)
          .digest('hex');
        if (expectedSig !== manifest.hmacSignature) {
          manifestValid = false;
          manifestReason = manifestReason || 'manifest_hmac_mismatch';
        } else {
          hmacVerified = true;
        }
      }
    } else if (!manifest.hmacSignature) {
      hmacVerified = false;
      hmacNote = 'manifest_unsigned';
    } else if (!hmacKey) {
      hmacVerified = false;
      hmacNote = 'signing_key_not_available';
    } else {
      const expectedSig = crypto
        .createHmac('sha256', hmacKey)
        .update(`${manifest.runId}:${manifest.eventCount}:${manifest.headHash}:${manifest.promptEnvelopesSha256 ?? ''}`)
        .digest('hex');
      if (expectedSig === manifest.hmacSignature) {
        hmacVerified = true;
      } else {
        hmacVerified = false;
        hmacNote = 'signed_with_different_or_unavailable_key';
      }
    }
  } catch (err) {
    manifestValid = false;
    manifestReason =
      manifestReason ||
      ((err as NodeJS.ErrnoException).code === 'ENOENT' ? 'missing_manifest' : 'invalid_manifest_json');
  }

  let findings = 0;
  let firewallAllows = 0;
  let firewallDenies = 0;
  let egressDenies = 0;
  let killSwitchTriggered = false;
  let finalStatus = 'UNKNOWN';

  for (const ev of events) {
    if (ev.type === 'FINDING_RECORDED') findings++;
    if (ev.type === 'FIREWALL_DECISION') {
      if (ev.payload.allowed) firewallAllows++;
      else firewallDenies++;
    }
    if (ev.type === 'EGRESS_ATTEMPT' && ev.payload.allowed === false) {
      egressDenies++;
    }
    if (ev.type === 'KILL_SWITCH_ACTIVATED') {
      killSwitchTriggered = true;
    }
    if (ev.type === 'RUN_COMPLETED' && typeof ev.payload.status === 'string') {
      finalStatus = ev.payload.status;
    }
  }

  return {
    runId,
    chainValid: verification.valid && manifestValid,
    manifestValid,
    signed,
    hmacVerified,
    ...(hmacNote ? { hmacNote } : {}),
    brokenAtSeq: verification.brokenAtSeq,
    reason: manifestReason,
    eventCount: events.length,
    findings,
    firewallAllows,
    firewallDenies,
    egressDenies,
    killSwitchTriggered,
    finalStatus,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  // Loaded only when run as the CLI (not when tests import replayAuditRun), so AUDIT_HMAC_KEY in .env
  // is honoured exactly as `gatekeeper:review` honours it when signing.
  (await import('dotenv')).config();
  const runId = process.argv[2];
  const runsDirArg = process.argv[3];
  if (!runId) {
    console.error('Usage: npm run gatekeeper:replay <run-id> [runs-dir]');
    console.error('  runs-dir defaults to ./runs, e.g. npm run gatekeeper:replay run-reference-001 traces');
    process.exit(1);
  }
  let summary: ReplaySummary;
  try {
    summary = await replayAuditRun(runId, runsDirArg ? path.resolve(runsDirArg) : undefined);
  } catch (err) {
    console.error(`Replay failed: ${(err as Error).message}`);
    process.exit(1);
  }
  console.log(JSON.stringify(summary, null, 2));
  if (!summary.chainValid) {
    process.exit(2);
  }
}
