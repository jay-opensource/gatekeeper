import 'dotenv/config';
import { runAutonomousReview } from '../orchestrator/reviewOrchestrator.js';
import { startBackendServer } from '../server/backend.js';

const args = new Set(process.argv.slice(2));
const cassetteMode = args.has('--cassette') ? 'replay' : 'live';
const recordCassette = args.has('--record-cassette');
const headless = !args.has('--headed');
const keepAlive = args.has('--serve') || args.has('--headed');
const testMode = process.env.TEST_MODE === '1' || args.has('--test-mode');

const backend = await startBackendServer();
console.log(`Gatekeeper Live Monitor running at http://localhost:${backend.port}`);
console.log(`Mode: ${cassetteMode} | Headless: ${headless} | Cost: $0.00 API and hosting cost`);

const waitAbortController = new AbortController();
let exitRequested = false;
let resolveKeepAlive: (() => void) | null = null;
const onSignal = () => {
  exitRequested = true;
  waitAbortController.abort();
  resolveKeepAlive?.();
};
process.once('SIGINT', onSignal);
process.once('SIGTERM', onSignal);

try {
  const result = await runAutonomousReview(
    {
      headless,
      cassetteMode,
      recordCassette,
      testMode,
      waitForPendingApproval: keepAlive,
      waitAbortSignal: waitAbortController.signal,
      onLiveEvent: (ev) => {
        backend.publishEvent(ev);
        if (keepAlive && ev.type === 'pending_approval') {
          console.log(
            `\nHuman approval pending at http://localhost:${backend.port} — Approve/Reject or Emergency Stop in the Live Monitor (or press Ctrl+C to finish without approval).`
          );
        }
      },
    },
    (ctx) => backend.setSessionContext(ctx)
  );

  console.log(`\nRun ${result.runId} finished with status: ${result.manifest.status}`);
  console.log(`Audit & evidence directory: ${result.auditDir}`);
  console.log(`Replay command: npm run gatekeeper:replay ${result.runId}`);

  if (keepAlive && !exitRequested) {
    console.log(`\nDashboard staying open at http://localhost:${backend.port} — press Ctrl+C to exit.`);
    await new Promise<void>((resolve) => {
      resolveKeepAlive = resolve;
    });
  }
} finally {
  process.removeListener('SIGINT', onSignal);
  process.removeListener('SIGTERM', onSignal);
  await backend.close();
}
