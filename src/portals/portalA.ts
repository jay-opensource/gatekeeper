import ejs from 'ejs';
import type { Request, Response } from 'express';
import type { CapabilityNonceStore } from '../security/capabilityNonce.js';
import { createInitialPortalAFixtures, type PortalAAccount } from './fixtures.js';
import { createPortalApp, listenPortal, portalStyles, type PortalServerHandle, type PortalSession } from './shared.js';

export interface PortalAOptions {
  port?: number;
  accounts?: PortalAAccount[];
  simulateSessionTimeoutOnce?: boolean;
  pageDelayMs?: number;
}

export async function startPortalA(
  capabilityStore: CapabilityNonceStore,
  options: PortalAOptions = {}
): Promise<{ handle: PortalServerHandle; accounts: PortalAAccount[] }> {
  const port = options.port ?? Number(process.env.PORTAL_A_PORT || 4101);
  const accounts = options.accounts ?? createInitialPortalAFixtures();
  const simulateTimeout = options.simulateSessionTimeoutOnce ?? true;
  const pageDelayMs = options.pageDelayMs ?? 80;
  let timeoutTriggered = false;

  const { app, createSession, clearSession, requireAuth, verifyMutation } = createPortalApp('A');

  app.get('/health', (_req: Request, res: Response) => {
    res.json({ ok: true, portal: 'A' });
  });

  app.get('/login', (req: Request, res: Response) => {
    const reason = typeof req.query.reason === 'string' ? req.query.reason : '';
    res.send(
      ejs.render(
        `<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Portal A — Legacy ERP Admin Login</title>${portalStyles('A')}</head>
<body>
  <div class="portal-bar">
    <div class="portal-brand"><span class="portal-pill">PORTAL A</span><span>Legacy ERP Admin</span></div>
    <div class="portal-meta">localhost:${port}</div>
  </div>
  <div class="login-wrap">
    <div class="card card-pad">
      <h1>Legacy ERP Admin</h1>
      <p class="sub" style="margin-bottom:18px;">Enterprise Identity &amp; Role Administration</p>
      <% if (reason) { %><p class="notice" data-testid="login-reason"><%= reason %></p><% } %>
      <form class="form-stack" method="POST" action="/login">
        <label>Username <input name="username" value="auditor_a" /></label>
        <label>Password <input type="password" name="password" value="demo-pass" /></label>
        <button type="submit">Sign In</button>
      </form>
    </div>
  </div>
</body>
</html>`,
        { reason }
      )
    );
  });

  app.post('/login', (req: Request, res: Response) => {
    const username = typeof req.body?.username === 'string' ? req.body.username : 'auditor_a';
    createSession(res, username);
    res.redirect(302, '/users?page=1');
  });

  app.get('/users', requireAuth, async (req: Request, res: Response) => {
    const page = Math.max(1, Number(req.query.page || 1));
    if (simulateTimeout && !timeoutTriggered && page === 2) {
      timeoutTriggered = true;
      clearSession(req, res);
      res.redirect(302, '/login?reason=session_timeout');
      return;
    }

    if (pageDelayMs > 0) {
      await new Promise((r) => setTimeout(r, pageDelayMs));
    }

    const pageSize = 5;
    const totalPages = Math.ceil(accounts.length / pageSize);
    const slice = accounts.slice((page - 1) * pageSize, page * pageSize);

    res.send(
      ejs.render(
        `<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Portal A — ERP Users (Page <%= page %>)</title>${portalStyles('A')}</head>
<body>
  <div class="portal-bar">
    <div class="portal-brand"><span class="portal-pill">PORTAL A</span><span>Legacy ERP — User Directory</span></div>
    <div class="portal-meta">Page <%= page %> of <%= totalPages %></div>
  </div>
  <div class="page-wrap">
    <div class="page-head">
      <div>
        <h1>Legacy ERP — User Directory</h1>
        <p class="sub">Page <%= page %> of <%= totalPages %></p>
      </div>
    </div>
    <div class="card">
      <div class="table-scroll">
        <table data-testid="erp-users-table">
          <thead>
            <tr><th>ID</th><th>Username</th><th>Email</th><th>Display Name</th><th>Status</th><th>Role</th><th>MFA</th><th>Last Login</th><th>Actions</th></tr>
          </thead>
          <tbody>
            <% for (const u of slice) { %>
            <tr data-account-id="<%= u.id %>">
              <td class="col-id"><%= u.id %></td>
              <td class="col-username"><%= u.username %></td>
              <td class="col-email"><%= u.email %></td>
              <td class="col-name"><%= u.displayName %></td>
              <td class="col-status"><span data-status="<%= u.status.toLowerCase() %>"><%= u.status %></span></td>
              <td class="col-role"><%= u.role %></td>
              <td class="col-mfa"><%= u.mfa %></td>
              <td class="col-last-login"><%= u.lastLogin %></td>
              <td><a class="btn-outline" href="/accounts/<%= u.id %>">Manage</a></td>
            </tr>
            <% } %>
          </tbody>
        </table>
      </div>
    </div>
    <nav>
      <div><% if (page > 1) { %><a class="btn-outline" href="/users?page=<%= page - 1 %>" data-testid="prev-page">Previous</a><% } %></div>
      <div><% if (page < totalPages) { %><a class="btn-link" href="/users?page=<%= page + 1 %>" data-testid="next-page">Next</a><% } %></div>
    </nav>
  </div>
</body>
</html>`,
        { page, totalPages, slice }
      )
    );
  });

  app.get('/accounts/:id', requireAuth, (req: Request, res: Response) => {
    const account = accounts.find((a) => a.id === req.params.id);
    if (!account) {
      res.status(404).send('Account not found');
      return;
    }
    const session = (req as Request & { portalSession: PortalSession }).portalSession;
    res.send(
      ejs.render(
        `<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Portal A — Account <%= account.id %></title>${portalStyles('A')}</head>
<body>
  <div class="portal-bar">
    <div class="portal-brand"><span class="portal-pill">PORTAL A</span><span>Legacy ERP Admin</span></div>
    <div class="portal-meta"><%= account.id %></div>
  </div>
  <div class="page-wrap">
    <div class="page-head">
      <div>
        <h1>Account: <%= account.displayName %> (<%= account.id %>)</h1>
        <p class="sub">ERP Identity &amp; Entitlement Controls</p>
      </div>
      <a class="btn-outline" href="/users?page=1">Back to directory</a>
    </div>
    <div class="card card-pad">
      <dl class="kv-grid" data-testid="account-details">
        <div class="kv-item"><dt>Username</dt><dd data-field="username"><%= account.username %></dd></div>
        <div class="kv-item"><dt>Email</dt><dd data-field="email"><%= account.email %></dd></div>
        <div class="kv-item"><dt>Status</dt><dd data-field="status" data-status="<%= account.status.toLowerCase() %>"><%= account.status %></dd></div>
        <div class="kv-item"><dt>Role</dt><dd data-field="role"><%= account.role %></dd></div>
        <div class="kv-item"><dt>MFA</dt><dd data-field="mfa"><%= account.mfa %></dd></div>
        <div class="kv-item"><dt>Last Login</dt><dd data-field="lastLogin"><%= account.lastLogin %></dd></div>
      </dl>
    </div>

    <div class="actions-grid">
      <div class="card card-pad">
        <h2>Standard Access Remediation</h2>
        <% if (account.status === 'Disabled') { %><div class="status-banner">Account already disabled</div><% } %>
        <form id="disable-form" class="form-stack" method="POST" action="/accounts/<%= account.id %>/disable">
          <input type="hidden" name="_csrf" value="<%= csrfToken %>" />
          <input type="hidden" name="_cap_nonce" value="" />
          <input type="hidden" name="_approval_token" value="" />
          <label>Disable Reason <input name="reason" value="" placeholder="Audit justification..." /></label>
          <button type="submit" class="btn-danger" data-testid="disable-submit">Disable Account</button>
        </form>
      </div>

      <div class="card card-pad">
        <h2>Privileged Admin Remediation</h2>
        <form id="revoke-form" class="form-stack" method="POST" action="/accounts/<%= account.id %>/revoke">
          <input type="hidden" name="_csrf" value="<%= csrfToken %>" />
          <input type="hidden" name="_cap_nonce" value="" />
          <input type="hidden" name="_approval_token" value="" />
          <label>Revocation Reason <input name="reason" value="" placeholder="Human approval &amp; justification..." /></label>
          <button type="submit" class="btn-amber" data-testid="revoke-submit">Revoke Admin Privileges</button>
        </form>
      </div>
    </div>
  </div>
</body>
</html>`,
        { account, csrfToken: session.csrfToken }
      )
    );
  });

  app.post('/accounts/:id/disable', requireAuth, (req: Request, res: Response) => {
    const account = accounts.find((a) => a.id === req.params.id);
    if (!account) {
      res.status(404).send('Account not found');
      return;
    }
    if (!verifyMutation(capabilityStore, 'disable_account', req, res, account.id)) return;
    account.status = 'Disabled';
    res.redirect(302, `/accounts/${account.id}`);
  });

  app.post('/accounts/:id/revoke', requireAuth, (req: Request, res: Response) => {
    const account = accounts.find((a) => a.id === req.params.id);
    if (!account) {
      res.status(404).send('Account not found');
      return;
    }
    if (!verifyMutation(capabilityStore, 'revoke_admin', req, res, account.id)) return;
    account.role = 'Standard ERP User';
    res.redirect(302, `/accounts/${account.id}`);
  });

  const handle = await listenPortal(app, 'A', port);
  return { handle, accounts };
}
