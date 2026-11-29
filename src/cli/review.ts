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

try {
  const result = await runAutonomousReview(
    {
      headless,
      cassetteMode,
      recordCassette,
      testMode,
      onLiveEvent: (ev) => backend.publishEvent(ev),
    },
    (ctx) => backend.setSessionContext(ctx)
  );

  console.log(`\nRun ${result.runId} finished with status: ${result.manifest.status}`);
  console.log(`Audit & evidence directory: ${result.auditDir}`);
  console.log(`Replay command: npm run gatekeeper:replay ${result.runId}`);

  if (keepAlive) {
    console.log(`\nDashboard staying open at http://localhost:${backend.port} — press Ctrl+C to exit.`);
    await new Promise<void>((resolve) => {
      process.once('SIGINT', () => resolve());
      process.once('SIGTERM', () => resolve());
    });
  }
} finally {
  await backend.close();
}
