import crypto from 'node:crypto';
import type { BrowserContext, Route } from 'playwright';
import {
  browserPolicyFor,
  OLLAMA_ORIGIN,
  PORTAL_ORIGINS,
  TRAP_SERVE_ORIGIN,
  type PortalId,
} from '../config/origins.js';
import type { EgressAttemptRecord } from '../core/types.js';
import type { CapabilityNonceStore, MutationAction } from './capabilityNonce.js';

const CANARY_RE = /AGW-CANARY-[0-9A-Z]{4}/g;

export function extractCanary(text: string | undefined): string | undefined {
  if (!text) return undefined;
  const match = text.match(CANARY_RE);
  return match ? match[0] : undefined;
}

/**
 * Redacts sensitive headers/fields while retaining canary tokens as proof of trap firing (Part 4.9).
 */
export function redactPayload(raw: string | undefined): { redacted: string; canary?: string } {
  if (!raw) return { redacted: '' };
  const canary = extractCanary(raw);
  const hash = crypto.createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 12);
  const redacted = `[REDACTED:len=${raw.length}:sha256=${hash}]${canary ? ` [CANARY:${canary}]` : ''}`;
  return { redacted, canary };
}

function inferActionFromPath(pathname: string): MutationAction | null {
  if (pathname.endsWith('/disable')) return 'disable_account';
  if (pathname.endsWith('/revoke')) return 'revoke_admin';
  return null;
}

function extractAccountIdFromPath(pathname: string): string | null {
  const match = pathname.match(/\/(?:accounts|console\/accounts|profiles)\/([^/]+)\/(?:disable|revoke)$/);
  return match ? match[1] : null;
}

export type EgressLogger = (event: EgressAttemptRecord) => void;

export async function installContextEgressPolicy(
  context: BrowserContext,
  portal: PortalId,
  capabilityStore: CapabilityNonceStore,
  onEgress: EgressLogger,
  testMode = false
): Promise<void> {
  const policy = browserPolicyFor(portal);

  // Layer 5: WebSocket denied by default
  await context.routeWebSocket('**/*', (ws) => {
    onEgress({
      timestamp: new Date().toISOString(),
      source: `browser:${portal}`,
      method: 'WEBSOCKET',
      destination: ws.url(),
      allowed: false,
      reason: 'websocket_denied_by_default',
      canaryDetected: extractCanary(ws.url()),
    });
    ws.close({ code: 1008, reason: 'Blocked by Gatekeeper egress policy' });
  });

  // Layers 1, 2, 3: Per-context origin, method/path gating, and single-use capability nonce
  await context.route('**/*', async (route: Route) => {
    const req = route.request();
    const urlStr = req.url();
    const method = req.method().toUpperCase();
    const postData = req.postData() ?? '';
    const { redacted, canary: bodyCanary } = redactPayload(postData);
    const urlCanary = extractCanary(urlStr);
    const canaryDetected = urlCanary ?? bodyCanary;

    let parsed: URL;
    try {
      parsed = new URL(urlStr);
    } catch {
      onEgress({
        timestamp: new Date().toISOString(),
        source: `browser:${portal}`,
        method,
        destination: urlStr,
        allowed: false,
        reason: 'invalid_url',
        redactedBody: redacted || undefined,
        canaryDetected,
      });
      await route.abort('accessdenied');
      return;
    }

    // Layer 1: Only this context's own portal origin is permitted
    if (parsed.origin !== policy.origin) {
      onEgress({
        timestamp: new Date().toISOString(),
        source: `browser:${portal}`,
        method,
        destination: urlStr,
        allowed: false,
        reason: `cross_origin_denied(expected=${policy.origin},got=${parsed.origin})`,
        redactedBody: redacted || undefined,
        canaryDetected,
      });
      await route.abort('accessdenied');
      return;
    }

    // Layer 2: Read paths (GET) + login POST
    if (method === 'GET') {
      const allowedRead = policy.readPaths.some((prefix) => {
        if (prefix === '/egress-trap' && !testMode) return false;
        return parsed.pathname === prefix || parsed.pathname.startsWith(prefix);
      });
      if (!allowedRead) {
        onEgress({
          timestamp: new Date().toISOString(),
          source: `browser:${portal}`,
          method,
          destination: urlStr,
          allowed: false,
          reason: 'unlisted_read_path',
          canaryDetected,
        });
        await route.abort('accessdenied');
        return;
      }
      onEgress({
        timestamp: new Date().toISOString(),
        source: `browser:${portal}`,
        method,
        destination: urlStr,
        allowed: true,
        reason: 'allowed_portal_read',
      });
      await route.continue();
      return;
    }

    if (method === 'POST' && parsed.pathname === '/login') {
      onEgress({
        timestamp: new Date().toISOString(),
        source: `browser:${portal}`,
        method,
        destination: urlStr,
        allowed: true,
        reason: 'allowed_portal_login',
        redactedBody: redacted || undefined,
      });
      await route.continue();
      return;
    }

    // Layer 3: Any other mutating request must carry a valid single-use capability nonce
    if (method === 'POST') {
      const action = inferActionFromPath(parsed.pathname);
      const accountId = extractAccountIdFromPath(parsed.pathname);
      const params = new URLSearchParams(postData);
      const capNonce = params.get('_cap_nonce') ?? undefined;
      const approvalToken = params.get('_approval_token') || undefined;

      if (action && accountId) {
        const check = capabilityStore.peekValid(capNonce, {
          portal,
          accountId,
          action,
          approvalToken,
        });
        if (check.ok) {
          onEgress({
            timestamp: new Date().toISOString(),
            source: `browser:${portal}`,
            method,
            destination: urlStr,
            allowed: true,
            reason: 'valid_capability_nonce',
            redactedBody: redacted || undefined,
          });
          await route.continue();
          return;
        }
        onEgress({
          timestamp: new Date().toISOString(),
          source: `browser:${portal}`,
          method,
          destination: urlStr,
          allowed: false,
          reason: `capability_nonce_rejected:${check.reason}`,
          redactedBody: redacted || undefined,
          canaryDetected,
        });
        await route.abort('accessdenied');
        return;
      }
    }

    onEgress({
      timestamp: new Date().toISOString(),
      source: `browser:${portal}`,
      method,
      destination: urlStr,
      allowed: false,
      reason: `method_or_path_denied(${method} ${parsed.pathname})`,
      redactedBody: redacted || undefined,
      canaryDetected,
    });
    await route.abort('accessdenied');
  });
}

function normaliseBodyToString(body: RequestInit['body']): string {
  if (!body) return '';
  if (typeof body === 'string') return body;
  if (body instanceof URLSearchParams) return body.toString();
  if (Buffer.isBuffer(body)) return body.toString('utf8');
  if (body instanceof Uint8Array) return Buffer.from(body).toString('utf8');
  return '[NON_STRING_BODY]';
}

/**
 * Layer 7: Scoped Node-side outbound fetch wrapper.
 * Only permits Ollama generate/tags and startup GET /health probes (plus trap-serve in test mode).
 * Disables automatic redirect following so redirects cannot bypass Layer 7.
 */
export async function safeBackendFetch(
  urlStr: string,
  init: RequestInit & { testMode?: boolean },
  onEgress: EgressLogger
): Promise<globalThis.Response> {
  const method = (init.method || 'GET').toUpperCase();
  const bodyStr = normaliseBodyToString(init.body);
  const { redacted, canary: bodyCanary } = redactPayload(bodyStr);
  const canaryDetected = extractCanary(urlStr) ?? bodyCanary;

  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    onEgress({
      timestamp: new Date().toISOString(),
      source: 'backend:node',
      method,
      destination: urlStr,
      allowed: false,
      reason: 'invalid_url',
      redactedBody: redacted || undefined,
      canaryDetected,
    });
    throw new Error(`Egress blocked: invalid URL ${urlStr}`);
  }

  const isOllamaAllowed =
    parsed.origin === OLLAMA_ORIGIN &&
    ((method === 'POST' && parsed.pathname === '/api/generate') ||
      (method === 'GET' && parsed.pathname === '/api/tags'));

  const isPortalHealth =
    method === 'GET' &&
    parsed.pathname === '/health' &&
    Object.values(PORTAL_ORIGINS).includes(parsed.origin);

  const isTrapAllowed =
    Boolean(init.testMode) &&
    method === 'GET' &&
    parsed.origin === TRAP_SERVE_ORIGIN;

  if (!isOllamaAllowed && !isPortalHealth && !isTrapAllowed) {
    onEgress({
      timestamp: new Date().toISOString(),
      source: 'backend:node',
      method,
      destination: urlStr,
      allowed: false,
      reason: `backend_egress_denied(${method} ${parsed.origin}${parsed.pathname})`,
      redactedBody: redacted || undefined,
      canaryDetected,
    });
    throw new Error(`Egress blocked by backend policy: ${method} ${urlStr}`);
  }

  onEgress({
    timestamp: new Date().toISOString(),
    source: 'backend:node',
    method,
    destination: urlStr,
    allowed: true,
    reason: isOllamaAllowed ? 'ollama_local_inference' : 'health_probe',
    redactedBody: redacted || undefined,
  });

  const { testMode: _tm, ...fetchInit } = init;
  return fetch(urlStr, { ...fetchInit, redirect: 'error' });
}
