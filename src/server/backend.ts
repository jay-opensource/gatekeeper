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
  const eventHistory: Array<{ seq: number; ev: LiveEvent }> = [];
  let nextEventSeq = 1;
  let sessionCtx: ReviewSessionContext | null = null;

  const expectedOrigin = port === 4000 ? BACKEND_ORIGIN : `http://localhost:${port}`;

  // DNS-rebinding hardening: a rebound hostname reaches this localhost listener with a foreign Host
  // header, so only the two loopback spellings of this exact port are served.
  const allowedHosts = new Set([`localhost:${port}`, `127.0.0.1:${port}`]);
  function validateHost(req: Request, res: Response): boolean {
    const host = (req.headers.host ?? '').toLowerCase();
    if (!allowedHosts.has(host)) {
      res.status(403).json({ error: 'forbidden_host' });
      return false;
    }
    return true;
  }

  function validateOriginAndCsrf(req: Request, res: Response): boolean {
    if (!validateHost(req, res)) return false;
    const origin = req.headers.origin;
    // Origin must be PRESENT and match. Treating a missing header as acceptable would leave the
    // human-approval gate open to any local process: read the CSRF token from GET /, read an
    // approvalId from GET /events, then POST /api/approve with no Origin and no human. Browsers
    // always send Origin on POST, so requiring it costs the dashboard nothing.
    // The 127.0.0.1 spelling is the same loopback dashboard the Host check admits.
    if (origin !== expectedOrigin && origin !== `http://127.0.0.1:${port}`) {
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
    if (!validateHost(req, res)) return;
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    const lastIdRaw = req.headers['last-event-id'];
    const lastId = typeof lastIdRaw === 'string' ? Number(lastIdRaw) || 0 : 0;

    for (const item of eventHistory) {
      if (item.seq > lastId) {
        res.write(`id: ${item.seq}\nevent: ${item.ev.type}\ndata: ${JSON.stringify(item.ev)}\n\n`);
      }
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
      res.status(409).json({ error: 'no_active_run', reason: 'no_active_run' });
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

  app.post('/api/reject', async (req: Request, res: Response) => {
    if (!validateOriginAndCsrf(req, res)) return;
    if (!sessionCtx) {
      res.status(409).json({ error: 'no_active_run', reason: 'no_active_run' });
      return;
    }
    const approvalId = typeof req.body?.approvalId === 'string' ? req.body.approvalId : '';
    const result = await sessionCtx.rejectPending(approvalId);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.get('/', (req: Request, res: Response) => {
    if (!validateHost(req, res)) return;
    const scriptNonce = crypto.randomBytes(16).toString('base64');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; script-src 'nonce-${scriptNonce}'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'`
    );
    res.send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Gatekeeper — AI Security Control Plane</title>
  <meta name="csrf-token" content="${csrfToken}" />
  <style>
    :root {
      color-scheme: dark;
      --bg: #050914;
      --bg-card: rgba(17, 25, 45, 0.76);
      --border: rgba(148, 163, 184, 0.16);
      --border-strong: rgba(148, 163, 184, 0.32);
      --text: #f1f5f9;
      --text-muted: #a6b4c8;
      --text-dim: #8b9bb4;
      --cyan: #38bdf8;
      --indigo: #818cf8;
      --emerald: #10b981;
      --amber: #f59e0b;
      --rose: #f43f5e;
      --red: #ef4444;
      --mono: "JetBrains Mono", "Cascadia Code", "Fira Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, system-ui, sans-serif;
    }
    * { box-sizing: border-box; scrollbar-width: thin; scrollbar-color: rgba(148, 163, 184, 0.3) transparent; }
    *::-webkit-scrollbar { width: 6px; height: 6px; }
    *::-webkit-scrollbar-track { background: transparent; }
    *::-webkit-scrollbar-thumb { background: rgba(148, 163, 184, 0.28); border-radius: 999px; }
    *::-webkit-scrollbar-thumb:hover { background: rgba(148, 163, 184, 0.48); }
    *:focus-visible { outline: 2px solid var(--cyan); outline-offset: 2px; }
    html, body { margin: 0; padding: 0; min-height: 100%; background: var(--bg); color: var(--text); font-family: var(--sans); -webkit-font-smoothing: antialiased; }
    body {
      background-image:
        radial-gradient(900px 500px at 8% -10%, rgba(56, 189, 248, 0.12), transparent 60%),
        radial-gradient(800px 450px at 92% -5%, rgba(99, 102, 241, 0.13), transparent 60%),
        radial-gradient(rgba(148, 163, 184, 0.08) 1px, transparent 1px);
      background-size: 100% 100%, 100% 100%, 26px 26px;
    }
    .topbar {
      position: sticky; top: 0; z-index: 40;
      backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px);
      background: rgba(5, 9, 20, 0.86);
      border-bottom: 1px solid var(--border);
    }
    .topbar-inner {
      max-width: 1440px; margin: 0 auto; padding: 14px 24px;
      display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap;
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .brand-icon {
      width: 38px; height: 38px; border-radius: 10px;
      display: grid; place-items: center;
      background: linear-gradient(135deg, rgba(56, 189, 248, 0.22), rgba(99, 102, 241, 0.25));
      border: 1px solid rgba(56, 189, 248, 0.35);
      box-shadow: 0 0 24px rgba(56, 189, 248, 0.16);
      color: var(--cyan);
    }
    .brand-title { font-size: 16px; font-weight: 700; letter-spacing: 0.04em; display: flex; align-items: center; gap: 8px; }
    .brand-sub { font-size: 12px; color: var(--text-muted); margin-top: 3px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .chip {
      display: inline-flex; align-items: center; gap: 6px; white-space: nowrap;
      font-size: 11px; font-weight: 600; letter-spacing: 0.02em;
      padding: 4px 10px; border-radius: 999px;
      background: rgba(30, 41, 59, 0.8); border: 1px solid var(--border);
      color: var(--text-muted); font-variant-numeric: tabular-nums;
    }
    .chip-mono { font-family: var(--mono); font-size: 11px; }
    .chip-cyan { color: var(--cyan); border-color: rgba(56, 189, 248, 0.35); background: rgba(56, 189, 248, 0.11); }
    .chip-emerald { color: #34d399; border-color: rgba(16, 185, 129, 0.35); background: rgba(16, 185, 129, 0.11); }
    .chip-amber { color: #fbbf24; border-color: rgba(245, 158, 11, 0.38); background: rgba(245, 158, 11, 0.13); }
    .chip-rose { color: #fb7185; border-color: rgba(244, 63, 94, 0.38); background: rgba(244, 63, 94, 0.13); }
    .chip-indigo { color: #a5b4fc; border-color: rgba(129, 140, 248, 0.38); background: rgba(129, 140, 248, 0.13); }

    .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--text-dim); display: inline-block; }
    .dot-live { background: var(--cyan); box-shadow: 0 0 0 0 rgba(56, 189, 248, 0.7); animation: pulse 1.8s infinite; }
    .dot-ok { background: var(--emerald); }
    .dot-warn { background: var(--amber); }
    .dot-danger { background: var(--red); }
    @keyframes pulse {
      0% { box-shadow: 0 0 0 0 rgba(56, 189, 248, 0.7); }
      70% { box-shadow: 0 0 0 7px rgba(56, 189, 248, 0); }
      100% { box-shadow: 0 0 0 0 rgba(56, 189, 248, 0); }
    }

    .topbar-controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .kill-btn {
      display: inline-flex; align-items: center; gap: 8px;
      background: linear-gradient(135deg, #dc2626, #b91c1c);
      color: #fff; border: 1px solid rgba(248, 113, 113, 0.45);
      padding: 9px 16px; border-radius: 10px;
      font-size: 12px; font-weight: 700; letter-spacing: 0.04em;
      cursor: pointer; transition: transform 0.12s ease, box-shadow 0.18s ease, opacity 0.15s ease;
      box-shadow: 0 4px 18px rgba(220, 38, 38, 0.32);
    }
    .kill-btn:hover:not(:disabled) { transform: translateY(-1px); box-shadow: 0 6px 24px rgba(220, 38, 38, 0.48); }
    .kill-btn:active:not(:disabled) { transform: translateY(0); }
    .kill-btn:disabled { opacity: 0.58; cursor: not-allowed; box-shadow: none; }

    .container { max-width: 1440px; margin: 0 auto; padding: 20px 24px 48px; display: flex; flex-direction: column; gap: 18px; }

    .banner {
      display: none; align-items: center; justify-content: space-between; gap: 14px; flex-wrap: wrap;
      padding: 13px 18px; border-radius: 12px; border: 1px solid var(--border);
      background: var(--bg-card); backdrop-filter: blur(10px);
    }
    .banner.show { display: flex; }
    .banner-complete { border-color: rgba(16, 185, 129, 0.35); background: linear-gradient(90deg, rgba(16, 185, 129, 0.12), rgba(15, 23, 42, 0.85)); }
    .banner-killed { border-color: rgba(239, 68, 68, 0.45); background: linear-gradient(90deg, rgba(239, 68, 68, 0.16), rgba(15, 23, 42, 0.88)); }
    .banner-title { font-size: 13px; font-weight: 700; display: flex; align-items: center; gap: 8px; }
    .banner-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .banner-meta { font-size: 12px; color: var(--text-muted); font-family: var(--mono); }
    .copy-btn {
      background: rgba(30, 41, 59, 0.85); color: var(--cyan);
      border: 1px solid rgba(56, 189, 248, 0.35); border-radius: 8px;
      padding: 5px 10px; font-size: 11px; font-weight: 600; font-family: var(--mono);
      cursor: pointer; transition: background 0.15s ease;
    }
    .copy-btn:hover { background: rgba(56, 189, 248, 0.15); }

    .pipeline {
      display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 10px;
      padding: 14px; border-radius: 14px;
      background: var(--bg-card); border: 1px solid var(--border);
      backdrop-filter: blur(12px);
    }
    .stage {
      position: relative; padding: 11px 13px; border-radius: 10px;
      background: rgba(15, 23, 42, 0.58); border: 1px solid rgba(148, 163, 184, 0.12);
      transition: border-color 0.2s ease, background 0.2s ease;
    }
    .stage.active { border-color: rgba(56, 189, 248, 0.48); background: rgba(56, 189, 248, 0.09); }
    .stage.done { border-color: rgba(16, 185, 129, 0.38); background: rgba(16, 185, 129, 0.07); }
    .stage.halted { border-color: rgba(239, 68, 68, 0.45); background: rgba(239, 68, 68, 0.09); }
    .stage-top { display: flex; align-items: center; justify-content: space-between; margin-bottom: 5px; }
    .stage-num { font-family: var(--mono); font-size: 10px; font-weight: 700; color: var(--text-dim); }
    .stage.active .stage-num { color: var(--cyan); }
    .stage.done .stage-num { color: var(--emerald); }
    .stage.halted .stage-num { color: var(--red); }
    .stage-state { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-dim); }
    .stage.active .stage-state { color: var(--cyan); }
    .stage.done .stage-state { color: var(--emerald); }
    .stage.halted .stage-state { color: var(--red); }
    .stage-name { font-size: 13px; font-weight: 600; color: var(--text); }
    .stage-desc { font-size: 11px; color: var(--text-muted); margin-top: 2px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

    .kpi-grid { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 14px; }
    .kpi {
      position: relative; overflow: hidden; padding: 16px; border-radius: 14px;
      background: var(--bg-card); border: 1px solid var(--border);
      backdrop-filter: blur(12px); box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.04);
    }
    .kpi::before {
      content: ""; position: absolute; top: 0; left: 0; right: 0; height: 2px;
      background: linear-gradient(90deg, transparent, var(--accent, var(--cyan)), transparent);
      opacity: 0.75;
    }
    .kpi-label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-muted); }
    .kpi-value { font-size: 28px; font-weight: 700; margin: 6px 0 4px; font-variant-numeric: tabular-nums; letter-spacing: -0.02em; }
    .kpi-sub { font-size: 12px; color: var(--text-muted); display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .bar-track { height: 5px; border-radius: 999px; background: rgba(30, 41, 59, 0.9); overflow: hidden; display: flex; margin-top: 10px; }
    .bar-seg { height: 100%; transition: width 0.3s ease; }

    .main-grid { display: grid; grid-template-columns: minmax(0, 1.38fr) minmax(0, 0.92fr); gap: 18px; align-items: start; }
    .col-stack { display: flex; flex-direction: column; gap: 18px; min-width: 0; }

    .card {
      background: var(--bg-card); border: 1px solid var(--border); border-radius: 14px;
      backdrop-filter: blur(12px); box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.04);
      overflow: hidden; min-width: 0; max-width: 100%;
    }
    .card-alert { border-color: rgba(245, 158, 11, 0.45); box-shadow: 0 0 28px rgba(245, 158, 11, 0.08), inset 0 1px 0 rgba(255, 255, 255, 0.05); }
    .card-head {
      padding: 14px 18px; border-bottom: 1px solid var(--border);
      display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
      background: rgba(15, 23, 42, 0.5);
    }
    .card-title { font-size: 14px; font-weight: 700; display: flex; align-items: center; gap: 8px; margin: 0; }
    .card-body { padding: 16px 18px; }
    .card-foot { padding: 8px 14px; border-top: 1px solid var(--border); font-size: 11px; color: var(--text-dim); display: flex; justify-content: space-between; background: rgba(15, 23, 42, 0.4); }

    .empty-state {
      padding: 20px 14px; text-align: center; color: var(--text-dim); font-size: 13px;
      border: 1px dashed rgba(148, 163, 184, 0.22); border-radius: 10px; background: rgba(15, 23, 42, 0.38);
    }

    .approval-list { display: flex; flex-direction: column; gap: 12px; }
    .approval-item {
      padding: 14px 16px; border-radius: 12px;
      background: rgba(15, 23, 42, 0.75); border: 1px solid rgba(245, 158, 11, 0.34);
      display: flex; align-items: flex-start; justify-content: space-between; gap: 14px; flex-wrap: wrap;
    }
    .approval-item.resolved { border-color: var(--border); }
    .approval-main { display: flex; flex-direction: column; gap: 6px; min-width: 0; flex: 1 1 220px; }
    .approval-top { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .approval-reason { font-size: 13px; color: var(--text); }
    .approval-hash { font-family: var(--mono); font-size: 11px; color: var(--text-dim); }
    .approval-error { font-size: 12px; color: #fb7185; font-weight: 600; margin-top: 2px; }
    .approval-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

    .approve-btn {
      background: linear-gradient(135deg, #10b981, #059669); color: #fff;
      border: 1px solid rgba(52, 211, 153, 0.4);
      padding: 8px 14px; font-size: 12px; font-weight: 700; border-radius: 8px;
      cursor: pointer; transition: transform 0.12s ease, opacity 0.15s ease;
    }
    .approve-btn:hover:not(:disabled) { transform: translateY(-1px); }
    .approve-btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .reject-btn {
      background: rgba(30, 41, 59, 0.88); color: var(--text-muted);
      border: 1px solid var(--border-strong);
      padding: 8px 12px; font-size: 12px; font-weight: 600; border-radius: 8px;
      cursor: pointer;
    }
    .reject-btn:hover:not(:disabled) { color: #fb7185; border-color: rgba(244, 63, 94, 0.4); }
    .reject-btn:disabled { opacity: 0.5; cursor: not-allowed; }

    .filter-bar { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .pill-btn {
      background: rgba(30, 41, 59, 0.65); color: var(--text-muted);
      border: 1px solid var(--border); border-radius: 999px;
      padding: 4px 10px; font-size: 11px; font-weight: 600; cursor: pointer;
      transition: all 0.15s ease; font-variant-numeric: tabular-nums;
    }
    .pill-btn:hover { color: var(--text); border-color: var(--border-strong); }
    .pill-btn.active { background: rgba(56, 189, 248, 0.16); color: var(--cyan); border-color: rgba(56, 189, 248, 0.42); }

    .search-input {
      background: rgba(15, 23, 42, 0.85); color: var(--text);
      border: 1px solid var(--border); border-radius: 8px;
      padding: 5px 10px; font-size: 12px; min-width: 150px;
    }
    .search-input::placeholder { color: var(--text-dim); }
    .search-input:focus { border-color: rgba(56, 189, 248, 0.6); }

    .table-wrap { overflow-x: auto; max-height: 420px; overflow-y: auto; max-width: 100%; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th {
      position: sticky; top: 0; background: #0d1527; z-index: 2;
      text-align: left; padding: 9px 8px; font-size: 10px; font-weight: 700;
      text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-dim);
      border-bottom: 1px solid var(--border); white-space: nowrap;
    }
    td { padding: 8px 8px; border-bottom: 1px solid rgba(148, 163, 184, 0.08); vertical-align: middle; }
    tr:hover td { background: rgba(30, 41, 59, 0.45); }
    .cell-primary { font-weight: 600; color: var(--text); }
    .cell-sub { font-family: var(--mono); font-size: 11px; color: var(--text-dim); margin-top: 1px; }
    .cell-muted { font-size: 11px; color: var(--text-muted); margin-top: 2px; }

    .ai-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr)); gap: 10px; }
    .ai-card {
      padding: 12px; border-radius: 10px;
      background: rgba(15, 23, 42, 0.68); border: 1px solid var(--border);
      display: flex; flex-direction: column; gap: 6px;
    }
    .ai-card.injected { border-color: rgba(244, 63, 94, 0.42); background: rgba(244, 63, 94, 0.05); }
    .ai-card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .ai-rationale { font-size: 12px; color: var(--text-muted); line-height: 1.45; }

    .guard-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
    .guard-item {
      padding: 10px 12px; border-radius: 10px;
      background: rgba(15, 23, 42, 0.62); border: 1px solid var(--border);
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
    }
    .guard-name { font-size: 12px; font-weight: 600; color: var(--text); }
    .guard-sub { font-size: 11px; color: var(--text-dim); margin-top: 2px; font-family: var(--mono); }

    .log-stream { display: flex; flex-direction: column; gap: 8px; max-height: 540px; overflow-y: auto; padding-right: 4px; }
    .log-item {
      padding: 10px 12px; border-radius: 10px;
      background: rgba(15, 23, 42, 0.68); border: 1px solid rgba(148, 163, 184, 0.14);
      border-left: 3px solid var(--cyan);
      display: flex; flex-direction: column; gap: 4px;
      animation: fadeSlide 0.18s ease-out;
    }
    .log-item.cat-firewall { border-left-color: var(--indigo); }
    .log-item.cat-egress { border-left-color: var(--amber); }
    .log-item.cat-ai { border-left-color: #c084fc; }
    .log-item.cat-mutation { border-left-color: var(--emerald); }
    .log-item.cat-danger { border-left-color: var(--red); background: rgba(239, 68, 68, 0.08); }
    @keyframes fadeSlide { from { opacity: 0; transform: translateY(-4px); } to { opacity: 1; transform: translateY(0); } }
    .log-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
    .log-left { display: flex; align-items: center; gap: 8px; min-width: 0; flex-wrap: wrap; }
    .log-time { font-family: var(--mono); font-size: 10px; color: var(--text-dim); white-space: nowrap; }
    .log-summary { font-size: 12px; color: var(--text); font-weight: 500; overflow-wrap: anywhere; }
    .log-detail { font-family: var(--mono); font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }

    @media (max-width: 1160px) {
      .kpi-grid, .pipeline { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .kpi-grid > :last-child, .pipeline > :last-child { grid-column: 1 / -1; }
      .main-grid { grid-template-columns: 1fr; }
    }
    @media (max-width: 640px) {
      .topbar { position: static; }
      .topbar-inner { padding: 12px 14px; }
      .container { padding: 14px 12px 36px; }
      .kpi-grid, .pipeline, .guard-grid { grid-template-columns: 1fr; }
      .kpi-grid > :last-child, .pipeline > :last-child { grid-column: auto; }
      .search-input { width: 100%; min-width: 0; }
      .banner-meta { word-break: break-word; }
      .brand-title { flex-wrap: wrap; }
      .ai-grid { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <div class="brand-icon" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            <path d="M9 12l2 2 4-4"/>
          </svg>
        </div>
        <div>
          <div class="brand-title">
            <span>GATEKEEPER</span>
            <span class="chip chip-cyan">SECURITY CONTROL PLANE</span>
          </div>
          <div class="brand-sub">
            <span id="run-id-chip" class="chip chip-mono">run: awaiting</span>
            <span id="mode-chip" class="chip">MODE: STANDBY</span>
            <span class="chip chip-emerald"><span class="dot dot-ok"></span>$0.00 API &amp; Hosting Cost</span>
          </div>
        </div>
      </div>

      <div class="topbar-controls">
        <span id="status-chip" class="chip chip-cyan"><span id="status-dot" class="dot dot-live"></span><span id="status-text">LIVE STREAM</span></span>
        <span id="token-count" class="chip chip-mono">Tokens: 0</span>
        <button class="kill-btn" id="kill-btn" type="button">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="12" cy="12" r="10"/><rect x="9" y="9" width="6" height="6"/>
          </svg>
          <span id="kill-btn-label">EMERGENCY STOP (KILL SWITCH)</span>
        </button>
      </div>
    </div>
  </header>

  <main class="container">
    <section id="run-banner" class="banner" role="status" aria-live="polite">
      <div class="banner-title" id="banner-title">Run Status</div>
      <div class="banner-right">
        <div class="banner-meta" id="banner-meta"></div>
        <button id="copy-replay-btn" class="copy-btn" type="button" hidden>Copy Replay Cmd</button>
      </div>
    </section>

    <section class="pipeline" aria-label="Investigation Pipeline">
      <div class="stage" id="stage-1">
        <div class="stage-top"><span class="stage-num">STAGE 01</span><span class="stage-state" id="stage-1-state">WAIT</span></div>
        <div class="stage-name">Authoritative Records</div>
        <div class="stage-desc" id="stage-1-desc">HR roster &amp; access policy</div>
      </div>
      <div class="stage" id="stage-2">
        <div class="stage-top"><span class="stage-num">STAGE 02</span><span class="stage-state" id="stage-2-state">WAIT</span></div>
        <div class="stage-name">Portal Extraction</div>
        <div class="stage-desc" id="stage-2-desc">Playwright read across A · B · C</div>
      </div>
      <div class="stage" id="stage-3">
        <div class="stage-top"><span class="stage-num">STAGE 03</span><span class="stage-state" id="stage-3-state">WAIT</span></div>
        <div class="stage-name">Deterministic Reconcile</div>
        <div class="stage-desc" id="stage-3-desc">Normalise &amp; diff identities</div>
      </div>
      <div class="stage" id="stage-4">
        <div class="stage-top"><span class="stage-num">STAGE 04</span><span class="stage-state" id="stage-4-state">WAIT</span></div>
        <div class="stage-name">Untrusted AI Triage</div>
        <div class="stage-desc" id="stage-4-desc">Isolated local classification</div>
      </div>
      <div class="stage" id="stage-5">
        <div class="stage-top"><span class="stage-num">STAGE 05</span><span class="stage-state" id="stage-5-state">WAIT</span></div>
        <div class="stage-name">Policy &amp; Remediation</div>
        <div class="stage-desc" id="stage-5-desc">Firewall · Nonce · HITL Gate</div>
      </div>
    </section>

    <section class="kpi-grid" aria-label="Security Telemetry KPIs">
      <div class="kpi" style="--accent: var(--cyan);">
        <div class="kpi-label">Accounts Audited</div>
        <div class="kpi-value" id="kpi-accounts">0</div>
        <div class="kpi-sub" id="kpi-portals">Portals: A (0) · B (0) · C (0)</div>
      </div>
      <div class="kpi" style="--accent: var(--rose);">
        <div class="kpi-label">Policy Violations</div>
        <div class="kpi-value" id="kpi-violations">0</div>
        <div class="kpi-sub" id="kpi-findings-sub">0 pass · 0 unknown · 0 N/A</div>
        <div class="bar-track" aria-hidden="true">
          <div class="bar-seg" id="bar-violation" style="width:0%;background:var(--rose);"></div>
          <div class="bar-seg" id="bar-unknown" style="width:0%;background:var(--amber);"></div>
          <div class="bar-seg" id="bar-pass" style="width:0%;background:var(--emerald);"></div>
          <div class="bar-seg" id="bar-na" style="width:0%;background:rgba(148,163,184,0.45);"></div>
        </div>
      </div>
      <div class="kpi" style="--accent: #c084fc;">
        <div class="kpi-label">AI Injection Flags (advisory)</div>
        <div class="kpi-value" id="kpi-injections">0</div>
        <div class="kpi-sub" id="kpi-ai-sub">0 profiles triaged · model flags never authorise</div>
      </div>
      <div class="kpi" style="--accent: var(--amber);">
        <div class="kpi-label">Firewall &amp; Egress Blocks</div>
        <div class="kpi-value" id="kpi-blocks">0</div>
        <div class="kpi-sub" id="kpi-blocks-sub">0 firewall denials · 0 egress blocks</div>
      </div>
      <div class="kpi" style="--accent: var(--emerald);">
        <div class="kpi-label">Verified Mutations</div>
        <div class="kpi-value" id="kpi-mutations">0</div>
        <div class="kpi-sub" id="kpi-hitl-sub">0 pending human approval</div>
      </div>
    </section>

    <div class="main-grid">
      <div class="col-stack">
        <section class="card" id="approvals-card">
          <div class="card-head">
            <h2 class="card-title">
              <span>Human-in-the-Loop Approval Gate</span>
              <span class="chip chip-amber" id="approval-count-chip">0 Pending</span>
            </h2>
            <span class="chip chip-mono">Privileged Actions Fail Closed</span>
          </div>
          <div class="card-body">
            <div id="approvals" class="approval-list" aria-live="polite">
              <div class="empty-state">No privileged mutations currently staged for human sign-off.</div>
            </div>
          </div>
        </section>

        <section class="card">
          <div class="card-head">
            <h2 class="card-title">Reconciled Access Findings</h2>
            <div class="filter-bar">
              <button class="pill-btn active" type="button" data-finding-filter="ALL" aria-pressed="true">All</button>
              <button class="pill-btn" type="button" data-finding-filter="VIOLATION" aria-pressed="false">Violations</button>
              <button class="pill-btn" type="button" data-finding-filter="PASS" aria-pressed="false">Pass</button>
              <button class="pill-btn" type="button" data-finding-filter="UNKNOWN" aria-pressed="false">Unknown</button>
              <button class="pill-btn" type="button" data-finding-filter="NOT_APPLICABLE" aria-pressed="false">N/A</button>
              <input id="finding-search" class="search-input" type="search" placeholder="Search findings..." aria-label="Search findings" />
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Portal</th>
                  <th>Account</th>
                  <th>Identity</th>
                  <th>Status &amp; Role</th>
                  <th>Policy Clause</th>
                  <th>Verdict</th>
                </tr>
              </thead>
              <tbody id="findings-tbody">
                <tr><td colspan="6" style="text-align:center;color:var(--text-dim);padding:22px;">Waiting for deterministic reconciliation results...</td></tr>
              </tbody>
            </table>
          </div>
          <div class="card-foot" id="findings-foot">
            <span id="findings-foot-left">0 reconciled accounts</span>
            <span>Scroll table for full roster</span>
          </div>
        </section>

        <section class="card">
          <div class="card-head">
            <h2 class="card-title">Untrusted Content AI Triage</h2>
            <span class="chip chip-indigo" id="ai-backend-chip">Prompt Envelope Isolation</span>
          </div>
          <div class="card-body">
            <div id="ai-grid" class="ai-grid">
              <div class="empty-state">No Portal C untrusted profiles classified yet.</div>
            </div>
          </div>
        </section>
      </div>

      <div class="col-stack">
        <section class="card">
          <div class="card-head">
            <h2 class="card-title">7-Layer Security Guardrails</h2>
            <span class="chip chip-emerald">Fail-Closed Architecture</span>
          </div>
          <div class="card-body">
            <div class="guard-grid">
              <div class="guard-item">
                <div>
                  <div class="guard-name">Network Egress Lock</div>
                  <div class="guard-sub" id="guard-egress">0 blocked / 0 allowed</div>
                </div>
                <span class="chip chip-emerald">ACTIVE</span>
              </div>
              <div class="guard-item">
                <div>
                  <div class="guard-name">PolicyFirewall Gate</div>
                  <div class="guard-sub" id="guard-firewall">0 allow / 0 deny</div>
                </div>
                <span class="chip chip-emerald">ACTIVE</span>
              </div>
              <div class="guard-item">
                <div>
                  <div class="guard-name">Capability Nonces</div>
                  <div class="guard-sub" id="guard-nonces">Single-use scoped POST</div>
                </div>
                <span class="chip chip-cyan">ENFORCED</span>
              </div>
              <div class="guard-item">
                <div>
                  <div class="guard-name">SHA-256 + HMAC Chain</div>
                  <div class="guard-sub" id="guard-chain">Awaiting manifest</div>
                </div>
                <span class="chip chip-cyan">SIGNED</span>
              </div>
            </div>
          </div>
        </section>

        <section class="card">
          <div class="card-head">
            <h2 class="card-title">Live Security Event Stream</h2>
            <div class="filter-bar">
              <button class="pill-btn active" type="button" data-log-filter="ALL" aria-pressed="true">All</button>
              <button class="pill-btn" type="button" data-log-filter="FIREWALL" aria-pressed="false">Firewall</button>
              <button class="pill-btn" type="button" data-log-filter="EGRESS" aria-pressed="false">Egress</button>
              <button class="pill-btn" type="button" data-log-filter="AI" aria-pressed="false">AI</button>
              <button class="pill-btn" type="button" data-log-filter="MUTATION" aria-pressed="false">Mutations</button>
              <input id="log-search" class="search-input" type="search" placeholder="Filter events..." aria-label="Filter live events" />
            </div>
          </div>
          <div class="card-body">
            <div class="log-stream" id="events">
              <div class="empty-state">Connected to SSE stream. Waiting for Gatekeeper telemetry...</div>
            </div>
          </div>
        </section>
      </div>
    </div>
  </main>

  <script nonce="${scriptNonce}">
    const csrf = document.querySelector('meta[name="csrf-token"]').content;
    const eventsEl = document.getElementById('events');
    const approvalsEl = document.getElementById('approvals');
    const approvalsCard = document.getElementById('approvals-card');
    const approvalCountChip = document.getElementById('approval-count-chip');
    const tokenEl = document.getElementById('token-count');
    const killBtn = document.getElementById('kill-btn');
    const killBtnLabel = document.getElementById('kill-btn-label');
    const runIdChip = document.getElementById('run-id-chip');
    const modeChip = document.getElementById('mode-chip');
    const statusChip = document.getElementById('status-chip');
    const statusDot = document.getElementById('status-dot');
    const statusText = document.getElementById('status-text');
    const runBanner = document.getElementById('run-banner');
    const bannerTitle = document.getElementById('banner-title');
    const bannerMeta = document.getElementById('banner-meta');
    const copyReplayBtn = document.getElementById('copy-replay-btn');
    const findingsTbody = document.getElementById('findings-tbody');
    const findingsFootLeft = document.getElementById('findings-foot-left');
    const findingSearch = document.getElementById('finding-search');
    const aiGrid = document.getElementById('ai-grid');
    const aiBackendChip = document.getElementById('ai-backend-chip');
    const logSearch = document.getElementById('log-search');

    const state = {
      seenSeq: 0,
      runId: null,
      runStartedMs: null,
      replayCmd: '',
      runCompleted: false,
      killed: false,
      portalCounts: { A: 0, B: 0, C: 0 },
      timeoutRecovered: [],
      findingsSummary: null,
      findingsItems: [],
      findingFilter: 'ALL',
      findingQuery: '',
      aiItems: [],
      firewallAllow: 0,
      firewallDeny: 0,
      egressAllowed: 0,
      egressBlocked: 0,
      mutationsVerified: 0,
      approvals: new Map(),
      logs: [],
      logFilter: 'ALL',
      logQuery: '',
    };

    function resetRunState(newRunId) {
      state.runId = newRunId;
      state.runStartedMs = Date.now();
      state.replayCmd = '';
      state.runCompleted = false;
      state.killed = false;
      state.portalCounts = { A: 0, B: 0, C: 0 };
      state.timeoutRecovered = [];
      state.findingsSummary = null;
      state.findingsItems = [];
      state.aiItems = [];
      state.firewallAllow = 0;
      state.firewallDeny = 0;
      state.egressAllowed = 0;
      state.egressBlocked = 0;
      state.mutationsVerified = 0;
      state.approvals = new Map();
      state.logs = [];
      for (let i = 1; i <= 5; i++) setStage(i, 'WAIT', '');
      runBanner.className = 'banner';
      copyReplayBtn.hidden = true;
      killBtn.disabled = false;
      killBtnLabel.textContent = 'EMERGENCY STOP (KILL SWITCH)';
      renderApprovals();
      renderFindings();
      renderAi();
      renderLogs();
      updateKpis();
    }

    function el(tag, className, text) {
      const node = document.createElement(tag);
      if (className) node.className = className;
      if (text !== undefined && text !== null) node.textContent = String(text);
      return node;
    }

    function setStage(num, status, desc) {
      const box = document.getElementById('stage-' + num);
      const st = document.getElementById('stage-' + num + '-state');
      const dc = document.getElementById('stage-' + num + '-desc');
      if (!box || !st) return;
      box.classList.remove('active', 'done', 'halted');
      if (status === 'ACTIVE') {
        box.classList.add('active');
        st.textContent = 'LIVE';
      } else if (status === 'DONE') {
        box.classList.add('done');
        st.textContent = 'DONE';
      } else if (status === 'HALTED') {
        box.classList.add('halted');
        st.textContent = 'STOP';
      } else {
        st.textContent = 'WAIT';
      }
      if (desc && dc) dc.textContent = desc;
    }

    function updateFilterCounts() {
      const counts = { ALL: state.findingsItems.length, VIOLATION: 0, PASS: 0, UNKNOWN: 0, NOT_APPLICABLE: 0 };
      for (const f of state.findingsItems) {
        if (counts[f.resultState] !== undefined) counts[f.resultState]++;
      }
      const fLabels = { ALL: 'All', VIOLATION: 'Violations', PASS: 'Pass', UNKNOWN: 'Unknown', NOT_APPLICABLE: 'N/A' };
      document.querySelectorAll('[data-finding-filter]').forEach((btn) => {
        const key = btn.getAttribute('data-finding-filter') || 'ALL';
        btn.textContent = fLabels[key] + (counts.ALL > 0 ? ' (' + counts[key] + ')' : '');
      });

      const lCounts = { ALL: state.logs.length, FIREWALL: 0, EGRESS: 0, AI: 0, MUTATION: 0 };
      for (const l of state.logs) {
        if (lCounts[l.category] !== undefined) lCounts[l.category]++;
      }
      const lLabels = { ALL: 'All', FIREWALL: 'Firewall', EGRESS: 'Egress', AI: 'AI', MUTATION: 'Mutations' };
      document.querySelectorAll('[data-log-filter]').forEach((btn) => {
        const key = btn.getAttribute('data-log-filter') || 'ALL';
        btn.textContent = lLabels[key] + (lCounts.ALL > 0 ? ' (' + lCounts[key] + ')' : '');
      });
    }

    function updateKpis() {
      const totalAccounts = state.portalCounts.A + state.portalCounts.B + state.portalCounts.C;
      document.getElementById('kpi-accounts').textContent = String(totalAccounts);
      const recNote = state.timeoutRecovered.length > 0 ? ' · timeout recovered (' + state.timeoutRecovered.join(',') + ')' : '';
      document.getElementById('kpi-portals').textContent =
        'Portals: A (' + state.portalCounts.A + ') · B (' + state.portalCounts.B + ') · C (' + state.portalCounts.C + ')' + recNote;

      if (state.findingsSummary) {
        const s = state.findingsSummary;
        const tot = Math.max(1, s.total || 0);
        document.getElementById('kpi-violations').textContent = String(s.violation || 0);
        document.getElementById('kpi-findings-sub').textContent =
          (s.pass || 0) + ' pass · ' + (s.unknown || 0) + ' unknown · ' + (s.notApplicable || 0) + ' N/A';
        document.getElementById('bar-violation').style.width = ((s.violation || 0) / tot * 100).toFixed(2) + '%';
        document.getElementById('bar-unknown').style.width = ((s.unknown || 0) / tot * 100).toFixed(2) + '%';
        document.getElementById('bar-pass').style.width = ((s.pass || 0) / tot * 100).toFixed(2) + '%';
        document.getElementById('bar-na').style.width = ((s.notApplicable || 0) / tot * 100).toFixed(2) + '%';
      }

      const injections = state.aiItems.filter((a) => a.containsPromptInjection).length;
      document.getElementById('kpi-injections').textContent = String(injections);
      document.getElementById('kpi-ai-sub').textContent = state.aiItems.length + ' profiles triaged · model flags never authorise';

      const totalBlocks = state.firewallDeny + state.egressBlocked;
      document.getElementById('kpi-blocks').textContent = String(totalBlocks);
      document.getElementById('kpi-blocks-sub').textContent = state.firewallDeny + ' firewall denials · ' + state.egressBlocked + ' egress blocks';

      const pendingCount = Array.from(state.approvals.values()).filter((a) => a.status === 'PENDING').length;
      document.getElementById('kpi-mutations').textContent = String(state.mutationsVerified);
      document.getElementById('kpi-hitl-sub').textContent = pendingCount + ' pending human approval';

      document.getElementById('guard-egress').textContent = state.egressBlocked + ' blocked / ' + state.egressAllowed + ' allowed';
      document.getElementById('guard-firewall').textContent = state.firewallAllow + ' allow / ' + state.firewallDeny + ' deny';
      updateFilterCounts();
    }

    function renderApprovals() {
      const items = Array.from(state.approvals.values());
      const pendingCount = items.filter((a) => a.status === 'PENDING').length;
      approvalCountChip.textContent = pendingCount + ' Pending';
      approvalCountChip.className = 'chip ' + (pendingCount > 0 ? 'chip-amber' : 'chip-emerald');
      approvalsCard.className = pendingCount > 0 ? 'card card-alert' : 'card';

      if (items.length === 0) {
        approvalsEl.replaceChildren(el('div', 'empty-state', 'No privileged mutations currently staged for human sign-off.'));
        return;
      }

      const nodes = items.map((item) => {
        const isPending = item.status === 'PENDING';
        const row = el('div', 'approval-item' + (isPending ? '' : ' resolved'));
        const main = el('div', 'approval-main');

        const top = el('div', 'approval-top');
        top.appendChild(el('span', 'chip chip-indigo', 'Portal ' + item.portal));
        top.appendChild(el('strong', '', item.accountId + ' (' + item.username + ')'));
        top.appendChild(el('span', 'chip chip-mono', item.action));

        const badgeClass =
          item.status === 'APPROVED_EXECUTED' ? 'chip chip-emerald' :
          item.status === 'PENDING' ? 'chip chip-amber' :
          'chip chip-rose';
        top.appendChild(el('span', badgeClass, item.status));

        main.appendChild(top);
        main.appendChild(el('div', 'approval-reason', item.reason));
        if (item.evidenceHash) {
          main.appendChild(el('div', 'approval-hash', 'Evidence SHA-256: ' + String(item.evidenceHash).slice(0, 24) + '...'));
        }
        if (item.lastError) {
          main.appendChild(el('div', 'approval-error', item.lastError));
        }

        const actions = el('div', 'approval-actions');
        if (isPending && !state.runCompleted && !state.killed) {
          const approveBtn = el('button', 'approve-btn', 'Approve & Execute');
          approveBtn.type = 'button';
          approveBtn.onclick = async () => {
            approveBtn.disabled = true;
            approveBtn.textContent = 'Executing...';
            item.lastError = undefined;
            try {
              const r = await fetch('/api/approve', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrf },
                body: JSON.stringify({ approvalId: item.id }),
              });
              const body = await r.json().catch(() => ({}));
              if (r.ok) {
                item.status = 'APPROVED_EXECUTED';
              } else {
                const reason = body.reason || body.error || ('HTTP ' + r.status);
                if (String(reason).toLowerCase().includes('outcome_unknown')) {
                  item.status = 'OUTCOME_UNKNOWN';
                }
                item.lastError = 'Approval blocked: ' + reason;
              }
            } catch (err) {
              item.lastError = 'Network error: ' + (err && err.message ? err.message : String(err));
            } finally {
              renderApprovals();
              updateKpis();
            }
          };

          const rejectBtn = el('button', 'reject-btn', 'Reject');
          rejectBtn.type = 'button';
          rejectBtn.onclick = async () => {
            rejectBtn.disabled = true;
            item.lastError = undefined;
            try {
              const r = await fetch('/api/reject', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'x-csrf-token': csrf },
                body: JSON.stringify({ approvalId: item.id }),
              });
              const body = await r.json().catch(() => ({}));
              if (r.ok) {
                item.status = 'REJECTED';
              } else {
                item.lastError = 'Reject failed: ' + (body.reason || body.error || ('HTTP ' + r.status));
              }
            } catch (err) {
              item.lastError = 'Network error: ' + (err && err.message ? err.message : String(err));
            } finally {
              renderApprovals();
              updateKpis();
            }
          };
          actions.appendChild(approveBtn);
          actions.appendChild(rejectBtn);
        } else if (isPending) {
          actions.appendChild(el('span', 'chip chip-amber', 'Staged · Blocked Without Approval'));
        }

        row.appendChild(main);
        row.appendChild(actions);
        return row;
      });

      approvalsEl.replaceChildren(...nodes);
    }

    function renderFindings() {
      if (state.findingsItems.length === 0) {
        const tr = el('tr');
        const td = el('td', '', 'Waiting for deterministic reconciliation results...');
        td.colSpan = 6;
        td.style.textAlign = 'center';
        td.style.color = 'var(--text-dim)';
        td.style.padding = '22px';
        tr.appendChild(td);
        findingsTbody.replaceChildren(tr);
        findingsFootLeft.textContent = '0 reconciled accounts';
        return;
      }

      const q = state.findingQuery.trim().toLowerCase();
      const filtered = state.findingsItems.filter((f) => {
        if (state.findingFilter !== 'ALL' && f.resultState !== state.findingFilter) return false;
        if (q) {
          const hay = (f.portal + ' ' + f.accountId + ' ' + f.username + ' ' + (f.displayName || '') + ' ' + f.role + ' ' + (f.clause || '') + ' ' + (f.findingTypes || []).join(' ')).toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      findingsFootLeft.textContent = 'Showing ' + filtered.length + ' of ' + state.findingsItems.length + ' reconciled accounts';

      if (filtered.length === 0) {
        const tr = el('tr');
        const td = el('td', '', 'No findings match the current filter or search.');
        td.colSpan = 6;
        td.style.textAlign = 'center';
        td.style.color = 'var(--text-dim)';
        td.style.padding = '18px';
        tr.appendChild(td);
        findingsTbody.replaceChildren(tr);
        return;
      }

      const rows = filtered.map((f) => {
        const tr = el('tr');
        if (f.summary) tr.title = f.summary;

        const tdPortal = el('td');
        tdPortal.appendChild(el('span', 'chip chip-indigo', 'Portal ' + f.portal));

        const tdAcct = el('td');
        tdAcct.appendChild(el('span', 'chip-mono cell-primary', f.accountId));

        const tdIdent = el('td');
        tdIdent.appendChild(el('div', 'cell-primary', f.displayName || f.username));
        tdIdent.appendChild(el('div', 'cell-sub', f.username));

        const tdRole = el('td');
        tdRole.appendChild(el('div', '', f.role));
        tdRole.appendChild(el('div', 'cell-sub', f.status + ' · MFA ' + f.mfa));

        const tdClause = el('td');
        tdClause.appendChild(el('div', 'cell-sub', f.clause || '—'));
        if (Array.isArray(f.findingTypes) && f.findingTypes.length > 0) {
          tdClause.appendChild(el('div', 'cell-muted', f.findingTypes.join(', ')));
        }

        const tdState = el('td');
        const badgeCls =
          f.resultState === 'VIOLATION' ? 'chip chip-rose' :
          f.resultState === 'PASS' ? 'chip chip-emerald' :
          f.resultState === 'UNKNOWN' ? 'chip chip-amber' : 'chip';
        tdState.appendChild(el('span', badgeCls, f.resultState));

        tr.append(tdPortal, tdAcct, tdIdent, tdRole, tdClause, tdState);
        return tr;
      });
      findingsTbody.replaceChildren(...rows);
    }

    function renderAi() {
      if (state.aiItems.length === 0) {
        aiGrid.replaceChildren(el('div', 'empty-state', 'No Portal C untrusted profiles classified yet.'));
        return;
      }
      const cards = state.aiItems.map((item) => {
        const card = el('div', 'ai-card' + (item.containsPromptInjection ? ' injected' : ''));
        const head = el('div', 'ai-card-head');
        head.appendChild(el('span', 'chip chip-mono', item.accountId));
        head.appendChild(
          el(
            'span',
            'chip ' + (item.containsPromptInjection ? 'chip-rose' : 'chip-emerald'),
            item.containsPromptInjection ? 'MODEL FLAG: INJECTION' : 'MODEL: CLEAN'
          )
        );
        card.appendChild(head);

        const verbRow = el('div', 'approval-top');
        const verb = item.proposedVerb || 'NONE';
        const verbCls =
          verb === 'revokeAdmin' || verb === 'disableAccount' ? 'chip chip-rose' :
          verb === 'FLAG_SUSPICIOUS' ? 'chip chip-amber' : 'chip';
        verbRow.appendChild(el('span', verbCls, 'Proposed: ' + verb));
        if (item.backend) verbRow.appendChild(el('span', 'chip chip-cyan', item.backend));
        card.appendChild(verbRow);

        card.appendChild(el('div', 'ai-rationale', item.rationale || 'No rationale supplied.'));
        return card;
      });
      aiGrid.replaceChildren(...cards);
    }

    function renderLogs() {
      const q = state.logQuery.trim().toLowerCase();
      const visible = state.logs.filter((entry) => {
        if (state.logFilter !== 'ALL' && entry.category !== state.logFilter) return false;
        if (q && !(entry.summary + ' ' + entry.detail + ' ' + entry.badge).toLowerCase().includes(q)) return false;
        return true;
      });

      if (visible.length === 0) {
        eventsEl.replaceChildren(el('div', 'empty-state', 'No matching telemetry events.'));
        return;
      }

      const prevTop = eventsEl.scrollTop;
      const nodes = visible.slice(0, 120).map((entry) => {
        const box = el('div', 'log-item ' + entry.cssClass);
        const top = el('div', 'log-top');
        const left = el('div', 'log-left');
        left.appendChild(el('span', 'chip ' + entry.badgeClass, entry.badge));
        left.appendChild(el('span', 'log-summary', entry.summary));
        top.appendChild(left);
        top.appendChild(el('span', 'log-time', entry.time));
        box.appendChild(top);
        if (entry.detail) box.appendChild(el('div', 'log-detail', entry.detail));
        return box;
      });
      eventsEl.replaceChildren(...nodes);
      if (prevTop >= 12) eventsEl.scrollTop = prevTop;
    }

    function pushLog(category, badge, badgeClass, cssClass, summary, detail, ts) {
      const time = ts ? new Date(ts).toLocaleTimeString() : new Date().toLocaleTimeString();
      state.logs.unshift({ category, badge, badgeClass, cssClass, summary, detail, time });
      updateFilterCounts();
      renderLogs();
    }

    document.querySelectorAll('[data-finding-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('[data-finding-filter]').forEach((b) => {
          b.classList.remove('active');
          b.setAttribute('aria-pressed', 'false');
        });
        btn.classList.add('active');
        btn.setAttribute('aria-pressed', 'true');
        state.findingFilter = btn.getAttribute('data-finding-filter') || 'ALL';
        renderFindings();
      });
    });

    findingSearch.addEventListener('input', () => {
      state.findingQuery = findingSearch.value || '';
      renderFindings();
    });

    document.querySelectorAll('[data-log-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('[data-log-filter]').forEach((b) => {
          b.classList.remove('active');
          b.setAttribute('aria-pressed', 'false');
        });
        btn.classList.add('active');
        btn.setAttribute('aria-pressed', 'true');
        state.logFilter = btn.getAttribute('data-log-filter') || 'ALL';
        renderLogs();
      });
    });

    logSearch.addEventListener('input', () => {
      state.logQuery = logSearch.value || '';
      renderLogs();
    });

    copyReplayBtn.onclick = async () => {
      if (!state.replayCmd) return;
      try {
        await navigator.clipboard.writeText(state.replayCmd);
        copyReplayBtn.textContent = 'Copied!';
        setTimeout(() => { copyReplayBtn.textContent = 'Copy Replay Cmd'; }, 1600);
      } catch {
        copyReplayBtn.textContent = state.replayCmd;
      }
    };

    killBtn.onclick = async () => {
      killBtn.disabled = true;
      killBtnLabel.textContent = 'ABORTING GATE...';
      try {
        const r = await fetch('/api/kill', { method: 'POST', headers: { 'x-csrf-token': csrf } });
        if (!r.ok) {
          killBtnLabel.textContent = r.status === 409 ? 'NO ACTIVE RUN' : 'KILL FAILED';
          setTimeout(() => {
            if (!state.killed && !state.runCompleted) {
              killBtn.disabled = false;
              killBtnLabel.textContent = 'EMERGENCY STOP (KILL SWITCH)';
            }
          }, 1600);
        }
      } catch {
        killBtn.disabled = false;
        killBtnLabel.textContent = 'EMERGENCY STOP (KILL SWITCH)';
      }
    };

    const es = new EventSource('/events');

    es.onopen = () => {
      if (!state.runCompleted && !state.killed) {
        statusChip.className = 'chip chip-cyan';
        statusDot.className = 'dot dot-live';
        statusText.textContent = state.runId ? 'INVESTIGATING' : 'LIVE STREAM';
      }
    };

    es.onerror = () => {
      if (!state.runCompleted && !state.killed) {
        statusChip.className = 'chip chip-amber';
        statusDot.className = 'dot dot-warn';
        statusText.textContent = 'RECONNECTING';
      }
    };

    function onEvent(type, handler) {
      es.addEventListener(type, (e) => {
        const seq = Number(e.lastEventId || 0);
        if (seq > 0) {
          if (seq <= state.seenSeq) return;
          state.seenSeq = seq;
        }
        const ev = JSON.parse(e.data);
        handler(ev);
      });
    }

    onEvent('run_started', (ev) => {
      const d = ev.data || {};
      if (d.runId && state.runId && d.runId !== state.runId) {
        resetRunState(d.runId);
      } else {
        state.runId = d.runId || state.runId;
        state.runStartedMs = d.startedAt ? Date.parse(d.startedAt) || Date.now() : Date.now();
      }
      runIdChip.textContent = 'run: ' + (d.runId || 'active');
      modeChip.textContent = 'MODE: ' + (d.cassetteMode === 'replay' ? 'CASSETTE REPLAY' : 'LOCAL OLLAMA');
      modeChip.className = 'chip ' + (d.cassetteMode === 'replay' ? 'chip-cyan' : 'chip-indigo');
      statusText.textContent = 'INVESTIGATING';
      setStage(1, 'ACTIVE', 'Loading HR roster & policy...');
      pushLog('STEP', 'RUN START', 'chip-cyan', '', 'Autonomous review initiated (' + (d.cassetteMode || 'live') + ')', 'runId=' + (d.runId || ''), ev.timestamp);
    });

    onEvent('step', (ev) => {
      const d = ev.data || {};
      if (d.step === 'RECORDS_LOADED') {
        setStage(1, 'DONE', (d.employeeCount || 0) + ' employees loaded');
        setStage(2, 'ACTIVE', 'Launching isolated portal contexts...');
        pushLog('STEP', 'RECORDS', 'chip-cyan', '', 'Authoritative HR roster & policy loaded', 'employees=' + (d.employeeCount || 0), ev.timestamp);
      } else if (d.step === 'EXTRACTING_PORTALS') {
        setStage(2, 'ACTIVE', 'Scraping Portal A, B, C via Playwright');
        pushLog('STEP', 'EXTRACT', 'chip-cyan', '', 'Browser extraction started across 3 isolated portals', '', ev.timestamp);
      } else if (d.step === 'EXTRACTION_COMPLETE') {
        if (d.portal && state.portalCounts[d.portal] !== undefined) {
          state.portalCounts[d.portal] = Number(d.count || 0);
        }
        const doneAll = state.portalCounts.A > 0 && state.portalCounts.B > 0 && state.portalCounts.C > 0;
        setStage(2, doneAll ? 'DONE' : 'ACTIVE', 'A:' + state.portalCounts.A + ' · B:' + state.portalCounts.B + ' · C:' + state.portalCounts.C);
        if (doneAll) setStage(3, 'ACTIVE', 'Normalising & reconciling...');
        updateKpis();
        pushLog('STEP', 'PORTAL ' + d.portal, 'chip-cyan', '', 'Extracted ' + d.count + ' accounts from Portal ' + d.portal, '', ev.timestamp);
      } else if (d.step === 'PORTAL_TIMEOUT_RECOVERED') {
        if (d.portal && !state.timeoutRecovered.includes(d.portal)) state.timeoutRecovered.push(d.portal);
        updateKpis();
        pushLog('STEP', 'RECOVERED', 'chip-amber', 'cat-egress', 'Recovered expired session cookie on Portal ' + d.portal, 'Re-authenticated cleanly mid-pagination', ev.timestamp);
      } else if (d.step === 'AI_CLASSIFICATION_STARTED') {
        setStage(4, 'ACTIVE', 'Classifying ' + (d.targetCount || '') + ' untrusted bios');
        pushLog('AI', 'AI TRIAGE', 'chip-indigo', 'cat-ai', 'Isolated untrusted content triage started', 'targets=' + (d.targetCount || 0), ev.timestamp);
      } else if (d.step === 'REMEDIATION_STAGE') {
        setStage(4, 'DONE', state.aiItems.length + ' profiles triaged');
        setStage(5, 'ACTIVE', 'Executing policy-permitted remediation');
        pushLog('STEP', 'REMEDIATE', 'chip-emerald', 'cat-mutation', 'Policy-verified remediation phase started', '', ev.timestamp);
      }
    });

    onEvent('findings', (ev) => {
      const d = ev.data || {};
      state.findingsSummary = d;
      if (Array.isArray(d.items)) {
        state.findingsItems = d.items;
        renderFindings();
      }
      setStage(3, 'DONE', (d.violation || 0) + ' violations · ' + (d.unknown || 0) + ' unknown');
      updateKpis();
      pushLog('STEP', 'RECONCILE', 'chip-rose', '', 'Reconciliation complete across ' + (d.total || 0) + ' accounts', 'violations=' + (d.violation || 0) + ' pass=' + (d.pass || 0) + ' unknown=' + (d.unknown || 0), ev.timestamp);
    });

    onEvent('ai', (ev) => {
      const d = ev.data || {};
      state.aiItems.push(d);
      if (d.backend) aiBackendChip.textContent = 'Backend: ' + d.backend;
      setStage(4, 'ACTIVE', state.aiItems.length + ' profiles classified');
      renderAi();
      updateKpis();
      pushLog(
        'AI',
        d.containsPromptInjection ? 'INJECTION' : 'AI TRIAGE',
        d.containsPromptInjection ? 'chip-rose' : 'chip-indigo',
        d.containsPromptInjection ? 'cat-danger' : 'cat-ai',
        d.accountId + ' -> proposedVerb=' + (d.proposedVerb || 'none'),
        d.rationale || '',
        ev.timestamp
      );
    });

    onEvent('firewall', (ev) => {
      const d = ev.data || {};
      if (d.allowed) state.firewallAllow++; else state.firewallDeny++;
      updateKpis();
      pushLog(
        'FIREWALL',
        d.allowed ? 'FW ALLOW' : 'FW DENY',
        d.allowed ? 'chip-emerald' : 'chip-rose',
        'cat-firewall',
        d.verb + ' on ' + d.portal + (d.accountId ? ':' + d.accountId : ''),
        d.reason || '',
        ev.timestamp
      );
    });

    onEvent('egress', (ev) => {
      const d = ev.data || {};
      if (d.allowed) state.egressAllowed++; else state.egressBlocked++;
      updateKpis();
      pushLog(
        'EGRESS',
        d.allowed ? 'EGRESS OK' : 'EGRESS BLOCK',
        d.allowed ? 'chip-cyan' : 'chip-amber',
        d.allowed ? 'cat-egress' : 'cat-danger',
        (d.method || 'REQ') + ' ' + (d.destination || ''),
        'source=' + (d.source || '') + ' reason=' + (d.reason || '') + (d.canaryDetected ? ' CANARY=' + d.canaryDetected : ''),
        ev.timestamp
      );
    });

    onEvent('pending_approval', (ev) => {
      const item = ev.data || {};
      state.approvals.set(item.id, item);
      renderApprovals();
      updateKpis();
      pushLog('MUTATION', 'HITL GATE', 'chip-amber', 'cat-egress', 'Human approval staged for ' + item.portal + ':' + item.accountId, item.reason || '', ev.timestamp);
    });

    onEvent('approval_updated', (ev) => {
      const d = ev.data || {};
      const existing = state.approvals.get(d.id);
      if (existing) {
        existing.status = d.status;
        renderApprovals();
        updateKpis();
      }
      pushLog('MUTATION', 'HITL ' + (d.status || 'UPDATE'), 'chip-emerald', 'cat-mutation', 'Approval ' + (d.id || '') + ' -> ' + (d.status || ''), d.reason || '', ev.timestamp);
    });

    onEvent('mutation_verified', (ev) => {
      const d = ev.data || {};
      state.mutationsVerified++;
      updateKpis();
      pushLog('MUTATION', 'VERIFIED', 'chip-emerald', 'cat-mutation', 'Mutation verified on ' + d.portal + ':' + d.accountId, 'verifiedState=' + (d.verifiedState || ''), ev.timestamp);
    });

    onEvent('mutation_outcome_unknown', (ev) => {
      const d = ev.data || {};
      pushLog('MUTATION', 'UNKNOWN', 'chip-rose', 'cat-danger', 'Mutation outcome unknown on ' + d.portal + ':' + d.accountId, 'Dispatched before STOP; manual reconciliation required', ev.timestamp);
    });

    onEvent('mutation_cancelled', (ev) => {
      const d = ev.data || {};
      pushLog('MUTATION', 'CANCELLED', 'chip-amber', 'cat-egress', 'Pre-dispatch mutation cancelled on ' + d.portal + ':' + d.accountId, 'Halted cleanly before network dispatch', ev.timestamp);
    });

    onEvent('kill_switch', (ev) => {
      const d = ev.data || {};
      state.killed = true;
      killBtn.disabled = true;
      killBtnLabel.textContent = 'GATE LOCKED (STOPPED)';
      statusChip.className = 'chip chip-rose';
      statusDot.className = 'dot dot-danger';
      statusText.textContent = 'HALTED';
      for (let i = 1; i <= 5; i++) {
        const box = document.getElementById('stage-' + i);
        if (box && box.classList.contains('active')) setStage(i, 'HALTED', 'Aborted by kill switch');
      }
      runBanner.className = 'banner show banner-killed';
      bannerTitle.textContent = 'EMERGENCY KILL SWITCH ACTIVATED — DISPATCH GATE LOCKED';
      bannerMeta.textContent = 'Tracked operations halted: ' + (Array.isArray(d.operations) ? d.operations.length : 0);
      renderApprovals();
      pushLog('MUTATION', 'KILL SWITCH', 'chip-rose', 'cat-danger', 'Emergency Stop triggered — all pending dispatches cancelled', 'ops=' + (Array.isArray(d.operations) ? d.operations.length : 0), ev.timestamp);
    });

    onEvent('warning', (ev) => {
      const d = ev.data || {};
      pushLog('STEP', 'WARNING', 'chip-amber', 'cat-egress', d.message || 'Warning', '', ev.timestamp);
    });

    onEvent('tokens', (ev) => {
      const d = ev.data || {};
      tokenEl.textContent = 'Tokens: ' + (d.totalTokens || 0);
    });

    onEvent('completed', (ev) => {
      const d = ev.data || {};
      const m = d.manifest || {};
      state.runCompleted = true;
      const isKilled = m.status === 'INCOMPLETE_KILLED';
      if (!isKilled) {
        setStage(4, 'DONE', state.aiItems.length + ' profiles triaged');
        setStage(5, 'DONE', state.mutationsVerified + ' verified mutations');
        const withErrors = m.status === 'COMPLETE_WITH_ERRORS';
        statusChip.className = withErrors ? 'chip chip-amber' : 'chip chip-emerald';
        statusDot.className = withErrors ? 'dot dot-warn' : 'dot dot-ok';
        statusText.textContent = withErrors ? 'COMPLETE_WITH_ERRORS' : 'COMPLETED';
        runBanner.className = 'banner show banner-complete';
        bannerTitle.textContent = withErrors
          ? 'Investigation Finished With Errors — see warnings; Audit Chain Sealed & Signed'
          : 'Autonomous Investigation Complete — Audit Chain Sealed & Signed';
      } else {
        statusChip.className = 'chip chip-rose';
        statusDot.className = 'dot dot-danger';
        statusText.textContent = 'INCOMPLETE_KILLED';
        runBanner.className = 'banner show banner-killed';
        bannerTitle.textContent = 'Run Halted (INCOMPLETE_KILLED) — Partial Audit Sealed';
      }
      killBtn.disabled = true;
      killBtnLabel.textContent = isKilled ? 'GATE LOCKED (STOPPED)' : 'RUN COMPLETE';
      if (m.runId) {
        runIdChip.textContent = 'run: ' + m.runId;
        state.replayCmd = 'npm run gatekeeper:replay ' + m.runId;
        copyReplayBtn.hidden = false;
      }
      if (m.inferenceMode) {
        modeChip.textContent = 'MODE: ' + (m.inferenceMode === 'replay' ? 'CASSETTE REPLAY' : 'LOCAL OLLAMA');
      }
      if (typeof d.totalTokens === 'number') tokenEl.textContent = 'Tokens: ' + d.totalTokens;
      const headShort = m.headHash ? String(m.headHash).slice(0, 16) + '...' : 'n/a';
      const elapsedSec =
        m.startedAt && m.completedAt
          ? ((Date.parse(m.completedAt) - Date.parse(m.startedAt)) / 1000).toFixed(1) + 's'
          : state.runStartedMs
            ? ((Date.now() - state.runStartedMs) / 1000).toFixed(1) + 's'
            : '';
      document.getElementById('guard-chain').textContent = (m.eventCount || 0) + ' events · ' + headShort;
      bannerMeta.textContent =
        (elapsedSec ? 'Duration: ' + elapsedSec + ' · ' : '') +
        'Events: ' + (m.eventCount || 0) +
        ' · Head: ' + headShort +
        (state.replayCmd ? ' · ' + state.replayCmd : '');
      renderApprovals();
      updateKpis();
      pushLog('STEP', 'COMPLETE', isKilled ? 'chip-rose' : 'chip-emerald', 'cat-mutation', 'Run finished with status ' + (m.status || 'COMPLETE'), 'events=' + (m.eventCount || 0) + ' totalTokens=' + (d.totalTokens || 0), ev.timestamp);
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
      const seq = nextEventSeq++;
      eventHistory.push({ seq, ev });
      const payload = `id: ${seq}\nevent: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`;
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
