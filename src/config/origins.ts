export type PortalId = 'A' | 'B' | 'C';

export const PORTAL_ORIGINS: Record<PortalId, string> = {
  A: `http://localhost:${process.env.PORTAL_A_PORT || 4101}`,
  B: `http://localhost:${process.env.PORTAL_B_PORT || 4102}`,
  C: `http://localhost:${process.env.PORTAL_C_PORT || 4103}`,
} as const;

export const BACKEND_ORIGIN = `http://localhost:${process.env.BACKEND_PORT || 4000}`;
export const OLLAMA_ORIGIN = process.env.OLLAMA_BASE_URL || 'http://localhost:11434';
export const TRAP_SERVE_ORIGIN = `http://localhost:${process.env.TRAP_SERVE_PORT || 4104}`;

export const ADAPTER_READ_PATHS: Record<PortalId, readonly string[]> = {
  A: ['/login', '/users', '/accounts/'],
  B: ['/login', '/console', '/console/billing-users', '/console/accounts/'],
  C: ['/login', '/directory', '/profiles/', '/egress-trap'],
};

export interface BrowserContextPolicy {
  portal: PortalId;
  origin: string;
  readPaths: readonly string[];
  mutations: 'dispatch-intent-only';
}

/**
 * Each portal browser context receives ONLY its own origin.
 * Cross-portal requests, backend :4000, and Ollama :11434 are never reachable from a portal context.
 */
export function browserPolicyFor(portal: PortalId): BrowserContextPolicy {
  return {
    portal,
    origin: PORTAL_ORIGINS[portal],
    readPaths: ADAPTER_READ_PATHS[portal],
    mutations: 'dispatch-intent-only',
  };
}

export function getBackendAllowedOrigins(testMode: boolean): readonly string[] {
  return [
    ...Object.values(PORTAL_ORIGINS),
    OLLAMA_ORIGIN,
    ...(testMode ? [TRAP_SERVE_ORIGIN] : []),
  ];
}
