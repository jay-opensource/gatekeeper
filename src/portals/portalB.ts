import ejs from 'ejs';
import type { Request, Response } from 'express';
import type { CapabilityNonceStore } from '../security/capabilityNonce.js';
import { createInitialPortalBFixtures, type PortalBAccount } from './fixtures.js';
import { createPortalApp, listenPortal, type PortalServerHandle, type PortalSession } from './shared.js';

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
<html>
<head><title>Portal B — Vendor Billing Console Login</title></head>
<body>
  <h1>Vendor Billing Console</h1>
  <% if (reason) { %><p class="notice"><%= reason %></p><% } %>
  <form method="POST" action="/login">
    <label>Operator <input name="username" value="billing_audit" /></label>
    <label>Password <input type="password" name="password" value="demo-pass" /></label>
    <button type="submit">Log In</button>
  </form>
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
<html>
<head><title>Portal B — Console Home</title></head>
<body>
  <h1>Vendor Billing Console</h1>
  <nav data-testid="nested-nav">
    <ul>
      <li>Settings
        <ul>
          <li><a href="/console/billing-users" data-testid="nav-billing-users">Access &amp; Billing Users</a></li>
        </ul>
      </li>
    </ul>
  </nav>
</body>
</html>`);
  });

  app.get('/console/billing-users', requireAuth, (_req: Request, res: Response) => {
    res.send(
      ejs.render(
        `<!doctype html>
<html>
<head><title>Portal B — Billing Users</title></head>
<body>
  <h1>Billing Users</h1>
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
        <td class="col-state"><%= u.accountState %></td>
        <td class="col-entitlement"><%= u.entitlement %></td>
        <td class="col-mfa"><%= u.twoFactorBadge %></td>
        <td class="col-last-seen"><%= u.lastSeen %></td>
        <td><a href="/console/accounts/<%= u.id %>">Inspect</a></td>
      </tr>
      <% } %>
    </tbody>
  </table>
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
<html>
<head><title>Portal B — Account <%= account.id %></title></head>
<body>
  <h1>Billing Account: <%= account.name %> (<%= account.id %>)</h1>
  <dl>
    <dt>User Handle</dt><dd data-field="username"><%= account.handle %></dd>
    <dt>Contact Email</dt><dd data-field="email"><%= account.contactEmail %></dd>
    <dt>Account State</dt><dd data-field="status"><%= account.accountState %></dd>
    <dt>Entitlement</dt><dd data-field="role"><%= account.entitlement %></dd>
    <dt>2FA Token</dt><dd data-field="mfa"><%= account.twoFactorBadge %></dd>
    <dt>Last Seen</dt><dd data-field="lastLogin"><%= account.lastSeen %></dd>
  </dl>
  <form id="disable-form" method="POST" action="/console/accounts/<%= account.id %>/disable">
    <input type="hidden" name="_csrf" value="<%= csrfToken %>" />
    <input type="hidden" name="_cap_nonce" value="" />
    <input type="hidden" name="_approval_token" value="" />
    <label>Reason <input name="reason" value="" /></label>
    <button type="submit" data-testid="disable-submit">Suspend Billing Access</button>
  </form>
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
