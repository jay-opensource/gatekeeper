import crypto from 'node:crypto';
import type http from 'node:http';
import express, { type Request, type Response, type NextFunction } from 'express';
import type { PortalId } from '../config/origins.js';
import type { CapabilityNonceStore, MutationAction } from '../security/capabilityNonce.js';

export interface PortalSession {
  sid: string;
  username: string;
  csrfToken: string;
  createdAt: number;
}

export interface PortalServerHandle {
  portal: PortalId;
  port: number;
  origin: string;
  close: () => Promise<void>;
}

export function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) {
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

export function createPortalApp(portal: PortalId) {
  const app = express();
  app.use(express.urlencoded({ extended: false }));

  // Default strict CSP: server-rendered legacy HTML needs no client script.
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; script-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    );
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });

  const sessions = new Map<string, PortalSession>();
  const cookieName = `gatekeeper_portal_${portal.toLowerCase()}_sid`;

  function getSession(req: Request): PortalSession | undefined {
    const cookies = parseCookies(req.headers.cookie);
    const sid = cookies[cookieName];
    if (!sid) return undefined;
    return sessions.get(sid);
  }

  function createSession(res: Response, username: string): PortalSession {
    const sid = crypto.randomBytes(18).toString('base64url');
    const session: PortalSession = {
      sid,
      username,
      csrfToken: crypto.randomBytes(18).toString('base64url'),
      createdAt: Date.now(),
    };
    sessions.set(sid, session);
    res.setHeader(
      'Set-Cookie',
      `${cookieName}=${encodeURIComponent(sid)}; HttpOnly; SameSite=Lax; Path=/`
    );
    return session;
  }

  function clearSession(req: Request, res: Response): void {
    const cookies = parseCookies(req.headers.cookie);
    const sid = cookies[cookieName];
    if (sid) sessions.delete(sid);
    res.setHeader('Set-Cookie', `${cookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`);
  }

  function requireAuth(req: Request, res: Response, next: NextFunction): void {
    const session = getSession(req);
    if (!session) {
      res.redirect(302, '/login?reason=unauthenticated');
      return;
    }
    (req as Request & { portalSession: PortalSession }).portalSession = session;
    next();
  }

  function verifyMutation(
    capabilityStore: CapabilityNonceStore,
    action: MutationAction,
    req: Request,
    res: Response,
    accountId: string
  ): boolean {
    const session = (req as Request & { portalSession: PortalSession }).portalSession;
    const csrf = typeof req.body?._csrf === 'string' ? req.body._csrf : '';
    if (!csrf || csrf !== session.csrfToken) {
      res.status(403).send('Forbidden: invalid CSRF token');
      return false;
    }

    const capNonce = typeof req.body?._cap_nonce === 'string' ? req.body._cap_nonce : '';
    const approvalToken =
      typeof req.body?._approval_token === 'string' && req.body._approval_token.length > 0
        ? req.body._approval_token
        : undefined;

    const result = capabilityStore.consume(capNonce, {
      portal,
      accountId,
      action,
      approvalToken,
    });

    if (!result.ok) {
      res.status(403).send(`Forbidden: capability nonce rejected (${result.reason})`);
      return false;
    }

    return true;
  }

  return {
    app,
    sessions,
    getSession,
    createSession,
    clearSession,
    requireAuth,
    verifyMutation,
  };
}

export function portalStyles(portal: PortalId): string {
  const palette =
    portal === 'A'
      ? { accent: '#4f46e5', accentSoft: '#eef2ff', headerBg: '#0f172a', badge: '#4338ca' }
      : portal === 'B'
        ? { accent: '#059669', accentSoft: '#ecfdf5', headerBg: '#062c24', badge: '#047857' }
        : { accent: '#0284c7', accentSoft: '#f0f9ff', headerBg: '#0c1e35', badge: '#0369a1' };

  return `<style>
  :root {
    --accent: ${palette.accent};
    --accent-soft: ${palette.accentSoft};
    --header-bg: ${palette.headerBg};
    --badge: ${palette.badge};
    --bg: #f1f5f9;
    --surface: #ffffff;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #64748b;
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, system-ui, sans-serif;
    --mono: "JetBrains Mono", "Cascadia Code", ui-monospace, Menlo, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  *:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  body { margin: 0; font-family: var(--sans); background: var(--bg); color: var(--text); -webkit-font-smoothing: antialiased; }
  .portal-bar {
    background: var(--header-bg); color: #f8fafc;
    padding: 14px 28px; display: flex; align-items: center; justify-content: space-between;
    border-bottom: 3px solid var(--accent);
  }
  .portal-brand { font-size: 15px; font-weight: 700; letter-spacing: 0.02em; display: flex; align-items: center; gap: 10px; }
  .portal-pill {
    font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 999px;
    background: var(--accent); color: #fff; letter-spacing: 0.04em;
  }
  .portal-meta { font-size: 12px; color: #cbd5e1; font-family: var(--mono); }
  .page-wrap { max-width: 1220px; margin: 28px auto; padding: 0 24px 40px; }
  .login-wrap { max-width: 440px; margin: 72px auto; padding: 0 20px; }
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 14px;
    box-shadow: 0 8px 24px rgba(15, 23, 42, 0.06); overflow: hidden; margin-bottom: 20px;
  }
  .card-pad { padding: 24px; }
  .page-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 18px; flex-wrap: wrap; }
  h1 { margin: 0 0 6px; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; color: var(--text); }
  h2 { margin: 0 0 12px; font-size: 15px; font-weight: 700; color: var(--text); }
  .sub { margin: 0; font-size: 13px; color: var(--muted); }
  .notice {
    padding: 10px 14px; border-radius: 8px; margin-bottom: 16px;
    background: #fef3c7; border: 1px solid #fcd34d; color: #92400e; font-size: 13px; font-weight: 600;
  }
  .form-stack { display: flex; flex-direction: column; gap: 14px; }
  label { display: flex; flex-direction: column; gap: 6px; font-size: 12px; font-weight: 600; color: #334155; }
  input[type="text"], input[type="password"], input:not([type]) {
    width: 100%; padding: 10px 12px; border: 1px solid #cbd5e1; border-radius: 8px;
    font-size: 14px; color: var(--text); background: #fff;
  }
  input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
  button[type="submit"], .btn-link {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    padding: 9px 16px; border-radius: 8px; font-size: 13px; font-weight: 600;
    text-decoration: none; cursor: pointer; border: 1px solid transparent;
    background: var(--accent); color: #fff;
  }
  button[type="submit"]:hover, .btn-link:hover { filter: brightness(0.94); }
  .btn-danger { background: #dc2626 !important; }
  .btn-amber { background: #d97706 !important; }
  .btn-outline {
    background: #fff; color: var(--accent); border: 1px solid #cbd5e1;
    padding: 6px 12px; border-radius: 7px; font-size: 12px; font-weight: 600; text-decoration: none;
  }
  .btn-outline:hover { background: var(--accent-soft); border-color: var(--accent); }
  .table-scroll { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th {
    background: #f8fafc; text-align: left; padding: 11px 14px;
    font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em;
    color: var(--muted); border-bottom: 1px solid var(--border);
  }
  td { padding: 12px 14px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  tbody tr:hover { background: #f8fafc; }
  .col-id, .col-last-login, .col-last-seen { font-family: var(--mono); font-size: 12px; color: #334155; }
  .col-status, .col-state { font-weight: 700; }
  [data-status] {
    display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 700;
    background: #f1f5f9; color: #334155; border: 1px solid #cbd5e1;
  }
  [data-status="active"], [data-status="enabled"] {
    background: #ecfdf5; color: #047857; border-color: #a7f3d0;
  }
  [data-status="disabled"], [data-status="suspended"], [data-status="inactive"], [data-status="terminated"] {
    background: #fef2f2; color: #b91c1c; border-color: #fecaca;
  }
  .status-banner {
    display: inline-flex; align-items: center; gap: 6px; margin-bottom: 10px;
    padding: 4px 10px; border-radius: 6px; font-size: 11px; font-weight: 700;
    background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca;
  }
  nav { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-top: 16px; }
  dl.kv-grid {
    display: grid; grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 14px; margin: 0; padding: 0;
  }
  @media (max-width: 780px) {
    dl.kv-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  @media (max-width: 520px) {
    dl.kv-grid { grid-template-columns: 1fr; }
  }
  .kv-item { background: #f8fafc; border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
  dt { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); margin-bottom: 4px; }
  dd { margin: 0; font-size: 14px; font-weight: 600; color: var(--text); word-break: break-word; }
  .actions-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; }
  .nested-menu ul { list-style: none; padding-left: 16px; margin: 8px 0; }
  .nested-menu > ul { padding-left: 0; }
  .nested-menu li { margin: 8px 0; font-weight: 600; color: #334155; }
</style>`;
}

export function listenPortal(
  app: express.Express,
  portal: PortalId,
  port: number
): Promise<PortalServerHandle> {
  return new Promise((resolve, reject) => {
    const server: http.Server = app.listen(port, 'localhost', () => {
      resolve({
        portal,
        port,
        origin: `http://localhost:${port}`,
        close: () =>
          new Promise<void>((resClose, rejClose) => {
            server.close((err) => (err ? rejClose(err) : resClose()));
          }),
      });
    });
    server.on('error', reject);
  });
}
