import ejs from 'ejs';
import type { Request, Response } from 'express';
import type { CapabilityNonceStore } from '../security/capabilityNonce.js';
import { createInitialPortalBFixtures, type PortalBAccount } from './fixtures.js';
import { createPortalApp, listenPortal, portalStyles, type PortalServerHandle, type PortalSession } from './shared.js';

export interface PortalBOptions {
  port?: number;
  accounts?: PortalBAccount[];
}

export async function startPortalB(
  capabilityStore: CapabilityNonceStore,
  options: PortalBOptions = {}
): Promise<{ handle: PortalServerHandle; accounts: PortalBAccount[] }> {
  const port = options.port ?? Number(process.env.PORTAL_B_PORT || 4102);
  const accounts = options.accounts ?? createInitialPortalBFixtures();
  const { app, createSession, requireAuth, verifyMutation } = createPortalApp('B');

  app.get('/health', (_req: Request, res: Response) => {
    res.json({ ok: true, portal: 'B' });
  });

  app.get('/login', (req: Request, res: Response) => {
    const reason = typeof req.query.reason === 'string' ? req.query.reason : '';
    res.send(
      ejs.render(
        `<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Portal B — Vendor Billing Console Login</title>${portalStyles('B')}</head>
<body>
  <div class="portal-bar">
    <div class="portal-brand"><span class="portal-pill">PORTAL B</span><span>Vendor Billing Console</span></div>
    <div class="portal-meta">localhost:${port}</div>
  </div>
  <div class="login-wrap">
    <div class="card card-pad">
      <h1>Vendor Billing Console</h1>
      <p class="sub" style="margin-bottom:18px;">Treasury &amp; Vendor Entitlement Management</p>
      <% if (reason) { %><p class="notice"><%= reason %></p><% } %>
      <form class="form-stack" method="POST" action="/login">
        <label>Operator <input name="username" value="billing_audit" /></label>
        <label>Password <input type="password" name="password" value="demo-pass" /></label>
        <button type="submit">Log In</button>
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
    const username = typeof req.body?.username === 'string' ? req.body.username : 'billing_audit';
    createSession(res, username);
    res.redirect(302, '/console');
  });

  // Nested navigation entry point
  app.get('/console', requireAuth, (_req: Request, res: Response) => {
    res.send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Portal B — Console Home</title>${portalStyles('B')}</head>
<body>
  <div class="portal-bar">
    <div class="portal-brand"><span class="portal-pill">PORTAL B</span><span>Vendor Billing Console</span></div>
    <div class="portal-meta">Console Home</div>
  </div>
  <div class="page-wrap">
    <div class="card card-pad">
      <h1>Vendor Billing Console</h1>
      <p class="sub" style="margin-bottom:16px;">Select an administrative workspace module</p>
      <nav class="nested-menu" data-testid="nested-nav">
        <ul>
          <li>Settings
            <ul>
              <li><a class="btn-link" href="/console/billing-users" data-testid="nav-billing-users">Access &amp; Billing Users</a></li>
            </ul>
          </li>
        </ul>
      </nav>
    </div>
  </div>
</body>
</html>`);
  });

  app.get('/console/billing-users', requireAuth, (_req: Request, res: Response) => {
    res.send(
      ejs.render(
        `<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Portal B — Billing Users</title>${portalStyles('B')}</head>
<body>
  <div class="portal-bar">
    <div class="portal-brand"><span class="portal-pill">PORTAL B</span><span>Vendor Billing Console</span></div>
    <div class="portal-meta">Billing Users</div>
  </div>
  <div class="page-wrap">
    <div class="page-head">
      <div>
        <h1>Billing Users</h1>
        <p class="sub">Vendor seat entitlements &amp; 2FA state</p>
      </div>
      <a class="btn-outline" href="/console">Console Home</a>
    </div>
    <div class="card">
      <div class="table-scroll">
        <table data-testid="billing-users-table">
          <thead>
            <tr><th>Account ID</th><th>User Handle</th><th>Contact Email</th><th>Name</th><th>Account State</th><th>Entitlement</th><th>2FA Token</th><th>Last Seen</th><th>Detail</th></tr>
          </thead>
          <tbody>
            <% for (const u of accounts) { %>
            <tr data-account-id="<%= u.id %>">
              <td class="col-id"><%= u.id %></td>
              <td class="col-handle"><%= u.handle %></td>
              <td class="col-email"><%= u.contactEmail %></td>
              <td class="col-name"><%= u.name %></td>
              <td class="col-state"><span data-status="<%= u.accountState.toLowerCase() %>"><%= u.accountState %></span></td>
              <td class="col-entitlement"><%= u.entitlement %></td>
              <td class="col-mfa"><%= u.twoFactorBadge %></td>
              <td class="col-last-seen"><%= u.lastSeen %></td>
              <td><a class="btn-outline" href="/console/accounts/<%= u.id %>">Inspect</a></td>
            </tr>
            <% } %>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</body>
</html>`,
        { accounts }
      )
    );
  });

  app.get('/console/accounts/:id', requireAuth, (req: Request, res: Response) => {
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
<head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Portal B — Account <%= account.id %></title>${portalStyles('B')}</head>
<body>
  <div class="portal-bar">
    <div class="portal-brand"><span class="portal-pill">PORTAL B</span><span>Vendor Billing Console</span></div>
    <div class="portal-meta"><%= account.id %></div>
  </div>
  <div class="page-wrap">
    <div class="page-head">
      <div>
        <h1>Billing Account: <%= account.name %> (<%= account.id %>)</h1>
        <p class="sub">Entitlement &amp; 2FA Inspection</p>
      </div>
      <a class="btn-outline" href="/console/billing-users">Back to Billing Users</a>
    </div>
    <div class="card card-pad">
      <dl class="kv-grid">
        <div class="kv-item"><dt>User Handle</dt><dd data-field="username"><%= account.handle %></dd></div>
        <div class="kv-item"><dt>Contact Email</dt><dd data-field="email"><%= account.contactEmail %></dd></div>
        <div class="kv-item"><dt>Account State</dt><dd data-field="status" data-status="<%= account.accountState.toLowerCase() %>"><%= account.accountState %></dd></div>
        <div class="kv-item"><dt>Entitlement</dt><dd data-field="role"><%= account.entitlement %></dd></div>
        <div class="kv-item"><dt>2FA Token</dt><dd data-field="mfa"><%= account.twoFactorBadge %></dd></div>
        <div class="kv-item"><dt>Last Seen</dt><dd data-field="lastLogin"><%= account.lastSeen %></dd></div>
      </dl>
    </div>
    <div class="card card-pad">
      <h2>Billing Access Control</h2>
      <% if (account.accountState === 'Disabled') { %><div class="status-banner">Billing access already suspended</div><% } %>
      <form id="disable-form" class="form-stack" method="POST" action="/console/accounts/<%= account.id %>/disable">
        <input type="hidden" name="_csrf" value="<%= csrfToken %>" />
        <input type="hidden" name="_cap_nonce" value="" />
        <input type="hidden" name="_approval_token" value="" />
        <label>Reason <input name="reason" value="" placeholder="Audit justification..." /></label>
        <div><button type="submit" class="btn-danger" data-testid="disable-submit">Suspend Billing Access</button></div>
      </form>
    </div>
  </div>
</body>
</html>`,
        { account, csrfToken: session.csrfToken }
      )
    );
  });

  app.post('/console/accounts/:id/disable', requireAuth, (req: Request, res: Response) => {
    const account = accounts.find((a) => a.id === req.params.id);
    if (!account) {
      res.status(404).send('Account not found');
      return;
    }
    if (!verifyMutation(capabilityStore, 'disable_account', req, res, account.id)) return;
    account.accountState = 'Disabled';
    res.redirect(302, `/console/accounts/${account.id}`);
  });

  const handle = await listenPortal(app, 'B', port);
  return { handle, accounts };
}
