import crypto from 'node:crypto';
import type http from 'node:http';
import express, { type Request, type Response } from 'express';
import { BACKEND_ORIGIN } from '../config/origins.js';
import type { LiveEvent, ReviewSessionContext } from '../orchestrator/reviewOrchestrator.js';

export interface BackendServerHandle {
  port: number;
  csrfToken: string;
  publishEvent: (ev: LiveEvent) => void;
  setSessionContext: (ctx: ReviewSessionContext) => void;
  close: () => Promise<void>;
}

export async function startBackendServer(
  port = Number(process.env.BACKEND_PORT || 4000)
): Promise<BackendServerHandle> {
  const app = express();
  app.use(express.json());

  const csrfToken = crypto.randomBytes(24).toString('base64url');
  const sseClients = new Set<Response>();
  const eventHistory: LiveEvent[] = [];
  let sessionCtx: ReviewSessionContext | null = null;

  function validateOriginAndCsrf(req: Request, res: Response): boolean {
    const origin = req.headers.origin;
    if (origin && origin !== BACKEND_ORIGIN) {
      res.status(403).json({ error: 'forbidden_origin' });
      return false;
    }
    const token = req.headers['x-csrf-token'];
    if (typeof token !== 'string' || token !== csrfToken) {
      res.status(403).json({ error: 'invalid_csrf_token' });
      return false;
    }
    return true;
  }

  app.get('/health', (_req: Request, res: Response) => {
    res.json({ ok: true });
  });

  app.get('/events', (req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    for (const ev of eventHistory) {
      res.write(`event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`);
    }
    sseClients.add(res);
    req.on('close', () => {
      sseClients.delete(res);
    });
  });

  app.post('/api/kill', async (req: Request, res: Response) => {
    if (!validateOriginAndCsrf(req, res)) return;
    if (!sessionCtx) {
      res.status(409).json({ error: 'no_active_run' });
      return;
    }
    await sessionCtx.triggerKillSwitch();
    res.json({ ok: true, operations: sessionCtx.dispatchGate.snapshot() });
  });

  app.post('/api/approve', async (req: Request, res: Response) => {
    if (!validateOriginAndCsrf(req, res)) return;
    if (!sessionCtx) {
      res.status(409).json({ error: 'no_active_run' });
      return;
    }
    const approvalId = typeof req.body?.approvalId === 'string' ? req.body.approvalId : '';
    const result = await sessionCtx.approvePending(approvalId);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.get('/', (_req: Request, res: Response) => {
    const scriptNonce = crypto.randomBytes(16).toString('base64');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'self'; script-src 'nonce-${scriptNonce}'; style-src 'unsafe-inline'; frame-ancestors 'none'`
    );
    res.send(`<!doctype html>
<html>
<head>
  <title>Gatekeeper — Live Monitor</title>
  <meta name="csrf-token" content="${csrfToken}" />
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }
    .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
    .kill-btn { background: #dc2626; color: white; border: none; padding: 10px 18px; font-weight: bold; border-radius: 6px; cursor: pointer; }
    .approve-btn { background: #16a34a; color: white; border: none; padding: 6px 12px; font-weight: 600; border-radius: 4px; cursor: pointer; margin-left: 12px; }
    .card { background: #1e293b; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
    .log { font-family: monospace; font-size: 13px; max-height: 360px; overflow-y: auto; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; background: #334155; margin-right: 8px; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>Gatekeeper Live Monitor</h1>
      <span class="badge">$0.00 API and hosting cost (local Ollama)</span>
      <span class="badge" id="token-count">Tokens: 0</span>
    </div>
    <button class="kill-btn" id="kill-btn">EMERGENCY STOP (KILL SWITCH)</button>
  </div>
  <div class="card">
    <h3>Pending Human Approvals</h3>
    <div id="approvals">None</div>
  </div>
  <div class="card">
    <h3>Live Event Stream</h3>
    <div class="log" id="events"></div>
  </div>
  <script nonce="${scriptNonce}">
    const csrf = document.querySelector('meta[name="csrf-token"]').content;
    const eventsEl = document.getElementById('events');
    const approvalsEl = document.getElementById('approvals');
    const tokenEl = document.getElementById('token-count');

    document.getElementById('kill-btn').onclick = async () => {
      await fetch('/api/kill', { method: 'POST', headers: { 'x-csrf-token': csrf } });
    };

    const es = new EventSource('/events');
    const appendLine = (label, data) => {
      const div = document.createElement('div');
      div.textContent = '[' + new Date().toLocaleTimeString() + '] ' + label + ' ' + JSON.stringify(data);
      eventsEl.prepend(div);
    };

    ['step','findings','ai','firewall','egress','mutation_verified','kill_switch','completed'].forEach((t) => {
      es.addEventListener(t, (e) => appendLine(t.toUpperCase(), JSON.parse(e.data).data));
    });
    es.addEventListener('tokens', (e) => {
      tokenEl.textContent = 'Tokens: ' + JSON.parse(e.data).data.totalTokens;
    });
    es.addEventListener('pending_approval', (e) => {
      const item = JSON.parse(e.data).data;
      if (approvalsEl.textContent === 'None') approvalsEl.textContent = '';
      const row = document.createElement('div');
      const strong = document.createElement('strong');
      strong.textContent = item.portal + ':' + item.accountId;
      const detail = document.createTextNode(' (' + item.username + ') — ' + item.reason);
      const btn = document.createElement('button');
      btn.className = 'approve-btn';
      btn.textContent = 'Approve & Execute';
      btn.onclick = async () => {
        btn.disabled = true;
        const r = await fetch('/api/approve', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrf },
          body: JSON.stringify({ approvalId: item.id }),
        });
        btn.textContent = r.ok ? 'Approved & Executed' : 'Denied/Failed';
      };
      row.appendChild(strong);
      row.appendChild(detail);
      row.appendChild(btn);
      approvalsEl.appendChild(row);
    });
  </script>
</body>
</html>`);
  });

  const server: http.Server = await new Promise((resolve, reject) => {
    const s = app.listen(port, 'localhost', () => resolve(s));
    s.on('error', reject);
  });

  return {
    port,
    csrfToken,
    publishEvent: (ev: LiveEvent) => {
      eventHistory.push(ev);
      const payload = `event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`;
      for (const client of sseClients) {
        client.write(payload);
      }
    },
    setSessionContext: (ctx: ReviewSessionContext) => {
      sessionCtx = ctx;
    },
    close: () =>
      new Promise<void>((res, rej) => {
        for (const client of sseClients) client.end();
        sseClients.clear();
        server.close((err) => (err ? rej(err) : res()));
      }),
  };
}
