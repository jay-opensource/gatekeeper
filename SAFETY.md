# SAFETY.md

## Security Scope & Honest Boundaries

1. **Scope Statement (Part 5.3):**
   - *Untrusted content and model proposals cannot authorize an action, and no unauthorized HTTP or WebSocket request is dispatched* (with the `POST /login` portal authentication exception noted below).
   - Every browser action passes through a typed-verb broker (`extractAccounts`, `stageRevocation`, `disableAccount`, `revokeAdmin`). Arbitrary URLs, selectors, and `page.evaluate` are not exposed to the model.
   - Non-login browser requests are gated by per-context `context.route`, `routeWebSocket`, `serviceWorkers: 'block'`, single-use capability nonces, and `--host-resolver-rules`; Node outbound traffic is gated by `safeBackendFetch` (`POST` Ollama `/api/generate`, `GET` Ollama `/api/tags`, `GET` local portal `/health`, `GET` `TRAP_SERVE_ORIGIN` `:4104` only when `TEST_MODE=1`, and `redirect: 'error'`).
   - **Simulation & auth exceptions:** In this local harness, the Express portals and the broker run in the same Node process and validate capability nonces against a shared in-memory `CapabilityNonceStore`. `POST /login` is permitted by Layer 2 for portal authentication.
   - **Development hygiene vs. security boundaries:** Any linter/static-analysis rules (such as ESLint `no-restricted-imports`) are development hygiene only and are never counted as a runtime security boundary.

2. **Known Limits (What Is Outside the Boundary):**
   - **WebRTC & OS/Container Isolation:** Playwright's `context.route` and `routeWebSocket` do not intercept `RTCPeerConnection` UDP traffic, and `--host-resolver-rules` does not block literal IPs. Portals therefore serve `Content-Security-Policy: script-src 'none'` in normal operation (script is enabled only on the explicit `/egress-trap` test fixture in `TEST_MODE=1`). **OS-level or container-level outbound network isolation is not built** in this submission.
   - **Audit Integrity:** `audit_events.jsonl` is **tamper-evident** (SHA-256 hash-chained, with `AI_PROMPT`/`AI_RESPONSE` digests, `prompt_envelopes.jsonl` SHA-256, and `manifest.json` verification), not tamper-proof against a local attacker holding the host filesystem and HMAC key. When `AUDIT_HMAC_KEY` is unset, `manifest.json` is unsigned (`signed: false`).
   - **Kill Switch Dispatch Semantics:** Clicking STOP closes the synchronous `DispatchGate`, aborts in-flight HTTP/Ollama calls via `AbortController`, and tears down Playwright contexts. Operations still in `NOT_DISPATCHED` or `RUNNING` (reads) are `CANCELLED`. An in-flight click already sent to a portal is not abortable and is honestly reported as `OUTCOME_UNKNOWN`, never falsely reported as cancelled.
