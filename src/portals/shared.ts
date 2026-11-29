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
    res.setHeader('Content-Security-Policy', "script-src 'none'; frame-ancestors 'none'");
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
