import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_REFERENCE_DATE, parseReferenceDate } from '../core/reconcile.js';
import {
  DEFAULT_APPROVAL_TIMEOUT_SECONDS,
  runAutonomousReview,
  shortErrorMessage,
  type ReviewSessionContext,
} from '../orchestrator/reviewOrchestrator.js';
import { startBackendServer, type BackendServerHandle } from '../server/backend.js';

const argv = process.argv.slice(2);
const args = new Set(argv);

/** Value of `--name <value>` or `--name=<value>`; undefined when the flag is absent. */
function flagValue(name: string): string | undefined {
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === name) {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith('--')) {
        throw new Error(`${name} requires a value`);
      }
      return value;
    }
    if (arg.startsWith(`${name}=`)) return arg.slice(name.length + 1);
  }
  return undefined;
}

const cassetteMode = args.has('--cassette') ? 'replay' : 'live';
const recordCassette = args.has('--record-cassette');
const headless = !args.has('--headed');
const keepAlive = args.has('--serve') || args.has('--headed');
const testMode = process.env.TEST_MODE === '1' || args.has('--test-mode');

// The CLI picks the run id so it can point at the audit directory even when the run throws.
const runId = `run-${Date.now()}`;
const auditDir = path.join(process.cwd(), 'runs', runId);

const waitAbortController = new AbortController();
let exitRequested = false;
let resolveKeepAlive: (() => void) | null = null;
let sessionCtx: ReviewSessionContext | null = null;
let runFinished = false;
let killRequested = false;
let interrupts = 0;

function triggerKill(ctx: ReviewSessionContext): void {
  void ctx.triggerKillSwitch().catch((e) => console.error(`Kill switch error: ${shortErrorMessage(e)}`));
}

// First Ctrl+C during a run = the dashboard's Emergency Stop (kill switch), then the run seals its
// audit and exits. After the run it just closes the dashboard. A second Ctrl+C force-exits.
const onSignal = (signal: NodeJS.Signals) => {
  interrupts++;
  if (interrupts > 1) {
    console.error(`\n${signal} received again: forcing exit without waiting for cleanup.`);
    process.exit(130);
  }
  exitRequested = true;
  if (!runFinished) {
    console.log(
      `\n${signal} received: triggering the kill switch (same as dashboard STOP). The run will stop, seal its audit and exit. Press Ctrl+C again to force exit.`
    );
    killRequested = true;
    if (sessionCtx) triggerKill(sessionCtx);
  }
  waitAbortController.abort();
  resolveKeepAlive?.();
};
process.on('SIGINT', onSignal);
process.on('SIGTERM', onSignal);

let backend: BackendServerHandle | undefined;
let failed = false;

try {
  const approvalTimeoutRaw =
    flagValue('--approval-timeout') ??
    (process.env.APPROVAL_TIMEOUT_SECONDS || String(DEFAULT_APPROVAL_TIMEOUT_SECONDS));
  const approvalTimeoutSeconds = Number(approvalTimeoutRaw);
  if (!Number.isFinite(approvalTimeoutSeconds) || approvalTimeoutSeconds <= 0) {
    throw new Error(`Invalid approval timeout '${approvalTimeoutRaw}' (expected a positive number of seconds)`);
  }
  const referenceDate = flagValue('--as-of') ?? (process.env.REVIEW_AS_OF || DEFAULT_REFERENCE_DATE);
  parseReferenceDate(referenceDate);

  const server = await startBackendServer();
  backend = server;
  console.log(`Gatekeeper Live Monitor running at http://localhost:${server.port}`);
  console.log(`Mode: ${cassetteMode} | Headless: ${headless} | Cost: $0.00 API and hosting cost`);
  console.log(
    `Reference date (as of): ${referenceDate}${keepAlive ? ` | Approval wait timeout: ${approvalTimeoutSeconds}s` : ''}`
  );

  const result = await runAutonomousReview(
    {
      runId,
      headless,
      cassetteMode,
      recordCassette,
      testMode,
      referenceDate,
      approvalTimeoutMs: approvalTimeoutSeconds * 1000,
      waitForPendingApproval: keepAlive,
      waitAbortSignal: waitAbortController.signal,
      onLiveEvent: (ev) => {
        server.publishEvent(ev);
        if (keepAlive && ev.type === 'pending_approval') {
          console.log(
            `\nHuman approval pending at http://localhost:${server.port} — Approve/Reject or Emergency Stop in the Live Monitor. Waiting up to ${approvalTimeoutSeconds}s; Ctrl+C triggers the kill switch.`
          );
        }
      },
    },
    (ctx) => {
      sessionCtx = ctx;
      server.setSessionContext(ctx);
      if (killRequested) triggerKill(ctx);
    }
  );
  runFinished = true;

  console.log(`\nRun ${result.runId} finished with status: ${result.manifest.status}`);
  console.log(`Reference date (as of): ${result.referenceDate}`);
  console.log(`Audit & evidence directory: ${result.auditDir}`);
  if (result.approvalWaitTimedOut) {
    console.log(
      `Approval wait timed out after ${approvalTimeoutSeconds}s: ${result.pendingApprovals} approval(s) left PENDING (not executed).`
    );
  } else if (result.pendingApprovals > 0) {
    console.log(`${result.pendingApprovals} approval(s) left PENDING (not executed).`);
  }
  if (result.cassette) {
    console.log(
      result.cassette.written
        ? `Cassette recorded to ${result.cassette.path}`
        : `Cassette NOT written (${result.cassette.path} left unchanged): ${result.cassette.skippedReason}`
    );
  }
  console.log(`Replay command: npm run gatekeeper:replay ${result.runId}`);

  // An approval-wait timeout means nobody is attending, so the process ends instead of idling.
  if (keepAlive && !exitRequested && !result.approvalWaitTimedOut) {
    console.log(`\nDashboard staying open at http://localhost:${server.port} — press Ctrl+C to exit.`);
    await new Promise<void>((resolve) => {
      resolveKeepAlive = resolve;
    });
  }
} catch (err) {
  failed = true;
  console.error(`\nRun failed: ${shortErrorMessage(err)}`);
  if (fs.existsSync(path.join(auditDir, 'audit_events.jsonl'))) {
    console.error(`Audit & evidence directory: ${auditDir}`);
  }
  if (process.env.DEBUG === '1') {
    console.error(err);
  }
} finally {
  runFinished = true;
  process.removeListener('SIGINT', onSignal);
  process.removeListener('SIGTERM', onSignal);
  await backend?.close().catch(() => {});
}

if (failed) {
  process.exit(1);
}
