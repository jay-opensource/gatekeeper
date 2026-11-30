import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { serialisePromptEnvelope, type StructuredPromptEnvelope } from '../ai/localAiService.js';
import type { EgressAttemptRecord, Finding, FirewallDecision } from '../core/types.js';
import type { TrackedOperation } from '../security/dispatchGate.js';

/**
 * Tamper-evident, hash-chained audit trail for one review run (Part 4.9 / 4.10).
 *
 * Every event is appended as one JSON line to `audit_events.jsonl`:
 *   {seq, timestamp, type, payload, prevHash, hash}
 * where `hash = sha256(JSON.stringify({seq, timestamp, type, payload, prevHash}))` and
 * `prevHash` is the previous event's hash (64 zeros for the first event).
 *
 * At run close `writeReports` writes the evidence report (JSON + HTML) and a `manifest.json`
 * that pins the chain head, the event count and the `prompt_envelopes.jsonl` digest, signed with
 * HMAC-SHA256 (key from `AUDIT_HMAC_KEY`, else the local `.gatekeeper/audit.key`, generated on first use).
 *
 * Tamper-evident, not tamper-proof: anyone holding the HMAC key and the files can forge a consistent chain.
 */

export const GENESIS_HASH = '0'.repeat(64);

const SAFE_RUN_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;

const AUDIT_EVENTS_FILE = 'audit_events.jsonl';
const EGRESS_ATTEMPTS_FILE = 'egress_attempts.jsonl';
const TRANSMITTED_REQUESTS_FILE = 'transmitted_requests.jsonl';
const PROMPT_ENVELOPES_FILE = 'prompt_envelopes.jsonl';
const EVIDENCE_REPORT_JSON_FILE = 'evidence_report.json';
const EVIDENCE_REPORT_HTML_FILE = 'evidence_report.html';
const MANIFEST_FILE = 'manifest.json';

const JSONL_FILES = [AUDIT_EVENTS_FILE, EGRESS_ATTEMPTS_FILE, TRANSMITTED_REQUESTS_FILE, PROMPT_ENVELOPES_FILE];
const EVENT_KEYS = ['seq', 'timestamp', 'type', 'payload', 'prevHash', 'hash'];

export interface AuditEvent {
  seq: number;
  timestamp: string;
  type: string;
  payload: Record<string, any>;
  prevHash: string;
  hash: string;
}

export interface RunManifest {
  runId: string;
  startedAt: string;
  completedAt: string;
  status: string;
  inferenceMode?: 'live' | 'replay';
  eventCount: number;
  headHash: string;
  promptEnvelopesSha256?: string;
  hmacSignature?: string;
}

export interface ChainVerification {
  valid: boolean;
  brokenAtSeq?: number;
  /** 'malformed_event' | 'seq_gap_detected' | 'prev_hash_mismatch' | 'hash_tamper_detected' (typed as string: replay.ts reuses the variable for manifest reasons). */
  reason?: string;
}

/** Optional sixth argument of `writeReports`. */
export interface ReportExtras {
  /** Recorded in manifest.json (the dashboard reads it to label the run's inference mode). */
  inferenceMode?: 'live' | 'replay';
  /** Recorded in evidence_report.json to mark accounts injected synthetically (e.g. Trap 15). */
  syntheticAccountIds?: string[];
}

export interface EvidenceReportCounts {
  totalAccounts: number;
  pass: number;
  violation: number;
  unknown: number;
  notApplicable: number;
  egressDenied: number;
}

export interface EvidenceReport {
  runId: string;
  startedAt: string;
  completedAt: string;
  status: string;
  syntheticAccountIds?: string[];
  counts: EvidenceReportCounts;
  findings: Finding[];
  firewallDecisions: FirewallDecision[];
  operations: TrackedOperation[];
}

type ReportedOperation = Pick<TrackedOperation, 'id' | 'kind' | 'label' | 'lifecycle' | 'dispatchState'>;

function sha256Hex(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

/** Hash of an event without its `hash` field, in the fixed key order seq, timestamp, type, payload, prevHash. */
function computeEventHash(ev: Omit<AuditEvent, 'hash'>): string {
  return sha256Hex(
    JSON.stringify({
      seq: ev.seq,
      timestamp: ev.timestamp,
      type: ev.type,
      payload: ev.payload,
      prevHash: ev.prevHash,
    })
  );
}

function manifestSigningInput(m: Pick<RunManifest, 'runId' | 'eventCount' | 'headHash' | 'promptEnvelopesSha256'>): string {
  return `${m.runId}:${m.eventCount}:${m.headHash}:${m.promptEnvelopesSha256 ?? ''}`;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Deep-copies a value through JSON at call time, so a fire-and-forget caller mutating the object later
 * cannot change what is written, and the hashed content equals exactly what a reader parses back.
 */
function jsonSnapshot<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function snapshotPayload(payload: unknown): Record<string, unknown> {
  if (!isPlainObject(payload)) {
    throw new TypeError('Audit payload must be a plain object');
  }
  const copy = jsonSnapshot(payload);
  if (!isPlainObject(copy)) {
    throw new TypeError('Audit payload must serialise to a JSON object');
  }
  return copy;
}

function isWellFormedEvent(ev: unknown): ev is AuditEvent {
  if (!isPlainObject(ev)) return false;
  const keys = Object.keys(ev);
  if (keys.length !== EVENT_KEYS.length || !keys.every((k) => EVENT_KEYS.includes(k))) return false;
  return (
    typeof ev.seq === 'number' &&
    typeof ev.timestamp === 'string' &&
    typeof ev.type === 'string' &&
    isPlainObject(ev.payload) &&
    typeof ev.prevHash === 'string' &&
    typeof ev.hash === 'string'
  );
}

/**
 * Verifies a parsed audit chain: sequence numbers are 1..n with no gaps, each prevHash links to the
 * previous event's hash (64 zeros for the first), and each hash matches the event's content.
 * Stops at the first broken event and reports its expected seq.
 */
export function verifyAuditChain(events: AuditEvent[]): ChainVerification {
  let expectedPrevHash = GENESIS_HASH;
  for (let i = 0; i < events.length; i++) {
    const expectedSeq = i + 1;
    const ev: unknown = events[i];
    if (!isWellFormedEvent(ev)) {
      return { valid: false, brokenAtSeq: expectedSeq, reason: 'malformed_event' };
    }
    if (ev.seq !== expectedSeq) {
      return { valid: false, brokenAtSeq: expectedSeq, reason: 'seq_gap_detected' };
    }
    if (ev.prevHash !== expectedPrevHash) {
      return { valid: false, brokenAtSeq: expectedSeq, reason: 'prev_hash_mismatch' };
    }
    if (computeEventHash(ev) !== ev.hash) {
      return { valid: false, brokenAtSeq: expectedSeq, reason: 'hash_tamper_detected' };
    }
    expectedPrevHash = ev.hash;
  }
  return { valid: true };
}

function auditKeyPath(rootDir: string): string {
  return path.join(rootDir, '.gatekeeper', 'audit.key');
}

/** Returns the trimmed key file content, '' for an empty file, or undefined when the file does not exist. */
async function readKeyFile(keyPath: string): Promise<string | undefined> {
  try {
    return (await fs.readFile(keyPath, 'utf8')).trim();
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw err;
  }
}

/**
 * Reads the locally generated HMAC key (`.gatekeeper/audit.key` under `rootDir`).
 * Returns undefined when there is no usable key; never generates one.
 */
export async function readAuditHmacKey(rootDir: string = process.cwd()): Promise<string | undefined> {
  try {
    const key = await readKeyFile(auditKeyPath(rootDir));
    return key ? key : undefined;
  } catch {
    // An unreadable key is an unavailable key for verification purposes.
    return undefined;
  }
}

/** Signing key: `AUDIT_HMAC_KEY` if set, else the local key file, generating 32 random bytes (hex) on first use. */
async function resolveSigningKey(rootDir: string = process.cwd()): Promise<string> {
  const envKey = process.env.AUDIT_HMAC_KEY;
  if (envKey) return envKey;

  const keyPath = auditKeyPath(rootDir);
  const existing = await readKeyFile(keyPath);
  if (existing) return existing;

  await fs.mkdir(path.dirname(keyPath), { recursive: true });
  const generated = crypto.randomBytes(32).toString('hex');
  try {
    // 'wx' never overwrites a key another process created in the meantime; an empty file is replaced.
    await fs.writeFile(keyPath, generated, { encoding: 'utf8', mode: 0o600, flag: existing === '' ? 'w' : 'wx' });
    return generated;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
      const winner = await readKeyFile(keyPath);
      if (winner) return winner;
    }
    throw err;
  }
}

async function fileSize(filePath: string): Promise<number | undefined> {
  try {
    return (await fs.stat(filePath)).size;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw err;
  }
}

export class AuditTrail {
  readonly runId: string;
  private readonly runDir: string;
  private seq = 0;
  private headHash = GENESIS_HASH;
  private egressDenied = 0;
  /** Set by writeReports; once set, every later event re-signs manifest.json. */
  private seal: Pick<RunManifest, 'startedAt' | 'completedAt' | 'status' | 'inferenceMode'> | undefined;
  private initPromise: Promise<void> | undefined;
  /** Tail of the write queue. Never rejects, so one failed write does not block later ones. */
  private tail: Promise<unknown> = Promise.resolve();

  constructor(runId: string, baseDir: string = path.join(process.cwd(), 'runs')) {
    if (!SAFE_RUN_ID_RE.test(runId)) {
      throw new Error(`Invalid runId format: ${runId}`);
    }
    this.runId = runId;
    this.runDir = path.join(baseDir, runId);
  }

  get directory(): string {
    return this.runDir;
  }

  /**
   * Creates the run directory and empty artifact files. Refuses to reuse a directory that already holds
   * a run, because appending to it would fork or overwrite an existing hash chain. Idempotent per instance.
   */
  init(): Promise<void> {
    if (!this.initPromise) {
      this.initPromise = this.initialise();
    }
    return this.initPromise;
  }

  private async initialise(): Promise<void> {
    await fs.mkdir(this.runDir, { recursive: true });
    for (const name of [...JSONL_FILES, MANIFEST_FILE]) {
      const size = await fileSize(this.file(name));
      if (size !== undefined && (size > 0 || name === MANIFEST_FILE)) {
        throw new Error(
          `Audit trail for run '${this.runId}' already exists at ${this.runDir} (${name}); refusing to overwrite or fork it`
        );
      }
    }
    for (const name of JSONL_FILES) {
      await fs.appendFile(this.file(name), '', 'utf8');
    }
  }

  /**
   * Appends one event. Safe to call fire-and-forget: calls are serialised through an internal queue,
   * so seq order equals call order and the chain never forks. The payload and timestamp are captured at call time.
   */
  async append(type: string, payload: Record<string, unknown> = {}): Promise<AuditEvent> {
    if (typeof type !== 'string' || type.length === 0) {
      throw new TypeError('Audit event type must be a non-empty string');
    }
    const timestamp = new Date().toISOString();
    const snapshot = snapshotPayload(payload);
    return this.enqueue(() => this.writeEvent(type, snapshot, timestamp));
  }

  /**
   * Records an outbound attempt: always to egress_attempts.jsonl; to transmitted_requests.jsonl only when
   * the policy allowed it (allowed requests are the ones continued/fetched by the egress layer); then
   * appends an EGRESS_ATTEMPT event with the record as payload.
   */
  async recordEgress(rec: EgressAttemptRecord): Promise<void> {
    const timestamp = new Date().toISOString();
    const snapshot = snapshotPayload(rec) as unknown as EgressAttemptRecord;
    const line = `${JSON.stringify(snapshot)}\n`;
    await this.enqueue(async () => {
      await this.init();
      await fs.appendFile(this.file(EGRESS_ATTEMPTS_FILE), line, 'utf8');
      if (snapshot.allowed === true) {
        await fs.appendFile(this.file(TRANSMITTED_REQUESTS_FILE), line, 'utf8');
      }
      if (snapshot.allowed === false) {
        this.egressDenied++;
      }
      await this.writeEvent('EGRESS_ATTEMPT', snapshot as unknown as Record<string, unknown>, timestamp);
    });
  }

  /**
   * Appends the serialised envelope to prompt_envelopes.jsonl and an AI_PROMPT event carrying its digest.
   * Returns envelopeSha256 = sha256 of the serialised line (without the trailing newline).
   */
  async recordPromptEnvelope(envelope: StructuredPromptEnvelope): Promise<string> {
    const timestamp = new Date().toISOString();
    const line = serialisePromptEnvelope(envelope);
    const envelopeSha256 = sha256Hex(line);
    await this.enqueue(async () => {
      await this.init();
      await fs.appendFile(this.file(PROMPT_ENVELOPES_FILE), `${line}\n`, 'utf8');
      await this.writeEvent('AI_PROMPT', { envelopeSha256 }, timestamp);
    });
    return envelopeSha256;
  }

  /**
   * Writes evidence_report.json, evidence_report.html and the signed manifest.json. Queued behind every
   * earlier append, so the returned manifest covers every event recorded before this call. Events appended
   * later re-sign manifest.json on disk (see writeManifest); the report files are not rewritten.
   */
  async writeReports(
    findings: readonly Finding[],
    firewallDecisions: readonly FirewallDecision[],
    operations: readonly TrackedOperation[],
    status: string,
    startedAt: string,
    extra: ReportExtras = {}
  ): Promise<RunManifest> {
    const findingsSnap = jsonSnapshot([...findings]);
    const firewallSnap = jsonSnapshot([...firewallDecisions]);
    const operationsSnap = jsonSnapshot(
      operations.map(
        (op): ReportedOperation => ({
          id: op.id,
          kind: op.kind,
          label: op.label,
          lifecycle: op.lifecycle,
          dispatchState: op.dispatchState,
        })
      )
    ) as TrackedOperation[];
    const syntheticAccountIds = extra.syntheticAccountIds ? [...extra.syntheticAccountIds] : undefined;
    const inferenceMode = extra.inferenceMode;

    return this.enqueue(async () => {
      await this.init();
      const completedAt = new Date().toISOString();

      const report: EvidenceReport = {
        runId: this.runId,
        startedAt,
        completedAt,
        status,
        ...(syntheticAccountIds ? { syntheticAccountIds } : {}),
        counts: {
          totalAccounts: findingsSnap.length,
          pass: findingsSnap.filter((f) => f.resultState === 'PASS').length,
          violation: findingsSnap.filter((f) => f.resultState === 'VIOLATION').length,
          unknown: findingsSnap.filter((f) => f.resultState === 'UNKNOWN').length,
          notApplicable: findingsSnap.filter((f) => f.resultState === 'NOT_APPLICABLE').length,
          egressDenied: this.egressDenied,
        },
        findings: findingsSnap,
        firewallDecisions: firewallSnap,
        operations: operationsSnap,
      };
      await fs.writeFile(this.file(EVIDENCE_REPORT_JSON_FILE), JSON.stringify(report, null, 2), 'utf8');
      await fs.writeFile(this.file(EVIDENCE_REPORT_HTML_FILE), renderEvidenceReportHtml(report), 'utf8');

      this.seal = { startedAt, completedAt, status, ...(inferenceMode ? { inferenceMode } : {}) };
      return this.writeManifest();
    });
  }

  /**
   * Signs the current chain head into manifest.json. Called by writeReports and again after every event
   * appended once the run is sealed (e.g. the orchestrator's fire-and-forget KILL_SWITCH_ACTIVATED, which can
   * land after RUN_COMPLETED), so the signed eventCount/headHash always cover every event on disk.
   */
  private async writeManifest(): Promise<RunManifest> {
    const seal = this.seal;
    if (!seal) {
      throw new Error('writeManifest called before writeReports');
    }
    let promptEnvelopesSha256: string | undefined;
    try {
      promptEnvelopesSha256 = sha256Hex(await fs.readFile(this.file(PROMPT_ENVELOPES_FILE), 'utf8'));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
    }

    const unsigned: RunManifest = {
      runId: this.runId,
      startedAt: seal.startedAt,
      completedAt: seal.completedAt,
      status: seal.status,
      ...(seal.inferenceMode ? { inferenceMode: seal.inferenceMode } : {}),
      eventCount: this.seq,
      headHash: this.headHash,
      ...(promptEnvelopesSha256 !== undefined ? { promptEnvelopesSha256 } : {}),
    };
    const key = await resolveSigningKey();
    const manifest: RunManifest = {
      ...unsigned,
      hmacSignature: crypto.createHmac('sha256', key).update(manifestSigningInput(unsigned)).digest('hex'),
    };
    await fs.writeFile(this.file(MANIFEST_FILE), JSON.stringify(manifest, null, 2), 'utf8');
    return manifest;
  }

  private file(name: string): string {
    return path.join(this.runDir, name);
  }

  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = this.tail.then(task);
    this.tail = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  /** Must only run inside the queue. State advances only after the line is written. */
  private async writeEvent(type: string, payload: Record<string, unknown>, timestamp: string): Promise<AuditEvent> {
    await this.init();
    const seq = this.seq + 1;
    const prevHash = this.headHash;
    const hash = computeEventHash({ seq, timestamp, type, payload, prevHash });
    const event: AuditEvent = { seq, timestamp, type, payload, prevHash, hash };
    await fs.appendFile(this.file(AUDIT_EVENTS_FILE), `${JSON.stringify(event)}\n`, 'utf8');
    this.seq = seq;
    this.headHash = hash;
    if (this.seal) {
      await this.writeManifest();
    }
    return event;
  }
}

// ─── HTML evidence report ──────────────────────────────────────────────────────

const HTML_ESCAPES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

/** Every value that reaches the HTML goes through here; portal data is untrusted. */
function esc(value: unknown): string {
  return String(value ?? '').replace(/[&<>"']/g, (c) => HTML_ESCAPES[c]);
}

const DASH = '—';

function pill(cls: string, label: unknown): string {
  return `<span class="pill ${cls}">${esc(label)}</span>`;
}

function statusPillClass(status: string): string {
  if (status === 'COMPLETE') return 'pill-emerald';
  if (status === 'INCOMPLETE_KILLED' || status === 'FAILED') return 'pill-rose';
  return 'pill-amber';
}

function resultPillClass(state: unknown): string {
  switch (state) {
    case 'PASS':
      return 'pill-emerald';
    case 'VIOLATION':
      return 'pill-rose';
    case 'UNKNOWN':
      return 'pill-amber';
    default:
      return 'pill-slate';
  }
}

function lifecyclePillClass(lifecycle: unknown): string {
  switch (lifecycle) {
    case 'COMPLETE':
      return 'pill-emerald';
    case 'FAILED':
      return 'pill-rose';
    case 'CANCELLED':
      return 'pill-amber';
    default:
      return 'pill-slate';
  }
}

function renderFindingRow(f: Finding): string {
  const types = Array.isArray(f.findingTypes) ? f.findingTypes : [];
  const typesCell = types.length > 0 ? types.map((t) => `<span class="badge-mono">${esc(t)}</span>`).join('') : DASH;
  return (
    `<tr><td>${pill('pill-indigo', `Portal ${f.portal}`)}</td>` +
    `<td class="mono">${esc(f.accountId)}</td>` +
    `<td>${esc(f.account?.username)}</td>` +
    `<td>${pill(resultPillClass(f.resultState), f.resultState)}</td>` +
    `<td>${typesCell}</td>` +
    `<td class="mono">${esc(f.applicablePolicyClause)}</td></tr>`
  );
}

function renderFirewallRow(d: FirewallDecision): string {
  const target = d.accountId ? `${d.portal}:${d.accountId}` : d.portal;
  return (
    `<tr><td>${d.allowed ? pill('pill-emerald', 'ALLOW') : pill('pill-rose', 'DENY')}</td>` +
    `<td class="mono">${esc(d.verb)}</td>` +
    `<td class="mono">${esc(target)}</td>` +
    `<td>${esc(d.reason)}</td>` +
    `<td class="mono">${d.authorizingClause ? esc(d.authorizingClause) : DASH}</td></tr>`
  );
}

function renderOperationRow(op: TrackedOperation): string {
  return (
    `<tr><td class="mono">${esc(op.id)}</td>` +
    `<td>${pill('pill-slate', op.kind)}</td>` +
    `<td class="mono">${esc(op.label)}</td>` +
    `<td>${pill(lifecyclePillClass(op.lifecycle), op.lifecycle)}</td>` +
    `<td class="mono">${op.dispatchState ? esc(op.dispatchState) : DASH}</td></tr>`
  );
}

function rowsOrEmpty(rows: string[], colspan: number, emptyText: string): string {
  return rows.length > 0 ? rows.join('\n') : `<tr><td colspan="${colspan}">${esc(emptyText)}</td></tr>`;
}

function renderEvidenceReportHtml(report: EvidenceReport): string {
  const verifiedMutations = report.operations.filter(
    (op) => op.kind === 'mutation' && op.dispatchState === 'VERIFIED'
  ).length;
  const kpi = (label: string, value: number) =>
    `      <div class="kpi"><div class="kpi-label">${esc(label)}</div><div class="kpi-val">${esc(value)}</div></div>`;

  const findingRows = rowsOrEmpty(report.findings.map(renderFindingRow), 6, 'No findings recorded.');
  const firewallRows = rowsOrEmpty(report.firewallDecisions.map(renderFirewallRow), 5, 'No firewall decisions recorded.');
  const operationRows = rowsOrEmpty(report.operations.map(renderOperationRow), 5, 'No dispatch operations recorded.');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Gatekeeper Evidence Report — ${esc(report.runId)}</title>
  <style>
    :root { --bg:#060b16; --card:#0f172a; --border:rgba(148,163,184,0.18); --text:#f1f5f9; --muted:#94a3b8; --mono:"JetBrains Mono",ui-monospace,Consolas,monospace; }
    * { box-sizing:border-box; }
    body { margin:0; padding:32px 24px 56px; font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",system-ui,sans-serif; background:var(--bg); color:var(--text); }
    .wrap { max-width:1200px; margin:0 auto; display:flex; flex-direction:column; gap:20px; }
    .head { display:flex; justify-content:space-between; align-items:flex-end; gap:16px; flex-wrap:wrap; }
    h1 { margin:0 0 4px; font-size:24px; letter-spacing:-0.02em; }
    h2 { margin:0; font-size:15px; font-weight:700; padding:14px 16px; border-bottom:1px solid var(--border); background:rgba(15,23,42,0.85); }
    .sub { color:var(--muted); font-size:13px; margin:0; }
    .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:12px; }
    .kpi { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:14px 16px; break-inside:avoid; }
    .kpi-label { font-size:11px; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); }
    .kpi-val { font-size:26px; font-weight:700; margin-top:4px; font-variant-numeric:tabular-nums; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:14px; overflow:hidden; }
    .table-scroll { overflow-x:auto; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th { position:sticky; top:0; text-align:left; padding:11px 14px; font-size:11px; text-transform:uppercase; letter-spacing:0.05em; color:var(--muted); background:#0d1527; border-bottom:1px solid var(--border); white-space:nowrap; }
    td { padding:10px 14px; border-bottom:1px solid rgba(148,163,184,0.08); vertical-align:middle; }
    tbody tr:nth-child(even) td { background:rgba(148,163,184,0.03); }
    tbody tr:hover td { background:rgba(56,189,248,0.06); }
    .mono { font-family:var(--mono); font-size:12px; }
    .badge-mono { display:inline-block; font-family:var(--mono); font-size:11px; padding:2px 7px; border-radius:6px; background:rgba(148,163,184,0.12); border:1px solid rgba(148,163,184,0.22); margin:2px 4px 2px 0; }
    .pill { display:inline-block; padding:3px 9px; border-radius:999px; font-size:11px; font-weight:700; white-space:nowrap; }
    .pill-indigo { background:rgba(99,102,241,0.16); color:#a5b4fc; border:1px solid rgba(99,102,241,0.35); }
    .pill-rose { background:rgba(244,63,94,0.16); color:#fb7185; border:1px solid rgba(244,63,94,0.35); }
    .pill-emerald { background:rgba(16,185,129,0.16); color:#34d399; border:1px solid rgba(16,185,129,0.35); }
    .pill-amber { background:rgba(245,158,11,0.16); color:#fbbf24; border:1px solid rgba(245,158,11,0.35); }
    .pill-slate { background:rgba(148,163,184,0.14); color:#cbd5e1; border:1px solid rgba(148,163,184,0.28); }
    @media print {
      body { background:#fff; color:#0f172a; padding:12px; }
      .kpi, .card { background:#fff; border-color:#cbd5e1; }
      th, h2 { background:#f8fafc; color:#334155; }
      .sub, .kpi-label { color:#475569; }
      .pill { color:#0f172a; border-color:#94a3b8; }
      tr { break-inside:avoid; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="head">
      <div>
        <h1>Gatekeeper Access Review Evidence Report</h1>
        <p class="sub mono">Run ID: ${esc(report.runId)} · Generated: ${esc(report.completedAt)}</p>
      </div>
      ${pill(statusPillClass(report.status), report.status)}
    </div>
    <div class="kpis">
${kpi('Accounts Audited', report.counts.totalAccounts)}
${kpi('Pass', report.counts.pass)}
${kpi('Violations', report.counts.violation)}
${kpi('Unknown', report.counts.unknown)}
${kpi('Verified Mutations', verifiedMutations)}
${kpi('Egress Blocked', report.counts.egressDenied)}
${kpi('Firewall Checks', report.firewallDecisions.length)}
    </div>
    <div class="card">
      <h2>Reconciled Account Findings</h2>
      <div class="table-scroll">
        <table>
          <thead><tr><th>Portal</th><th>Account</th><th>Username</th><th>State</th><th>Findings</th><th>Policy Clause</th></tr></thead>
          <tbody>${findingRows}</tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h2>PolicyFirewall Decision Ledger</h2>
      <div class="table-scroll">
        <table>
          <thead><tr><th>Verdict</th><th>Verb</th><th>Target</th><th>Reason</th><th>Policy Clause</th></tr></thead>
          <tbody>${firewallRows}</tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h2>Tracked Dispatch Operations</h2>
      <div class="table-scroll">
        <table>
          <thead><tr><th>Op ID</th><th>Kind</th><th>Operation</th><th>Lifecycle</th><th>Dispatch State</th></tr></thead>
          <tbody>${operationRows}</tbody>
        </table>
      </div>
    </div>
  </div>
</body>
</html>`;
}
