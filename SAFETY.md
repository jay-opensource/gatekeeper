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
   - **Audit Integrity:** `audit_events.jsonl` is **tamper-evident** (SHA-256 hash-chained, with `AI_PROMPT`/`AI_RESPONSE` digests, `prompt_envelopes.jsonl` SHA-256, and `manifest.json` verification), not tamper-proof against a local attacker holding the host filesystem and HMAC key. The HMAC key is generated on first run into gitignored `.gatekeeper/audit.key`, so `manifest.json` carries a signature. Verification is strict **only** when `AUDIT_HMAC_KEY` is set explicitly in the environment: there, a missing or mismatched signature fails integrity. Otherwise — including when replaying a run signed on another machine — replay reports `signed: true`, `hmacVerified: false` and a `hmacNote` naming the reason, and **does not fail integrity**, because an unavailable signing key is not evidence of tampering. The hash chain and the `prompt_envelopes.jsonl` digest verify independently of any key, so a committed run can be checked by anyone.
   - **Kill Switch Dispatch Semantics:** Clicking STOP closes the synchronous `DispatchGate`, aborts in-flight HTTP/Ollama calls via `AbortController`, and tears down Playwright contexts. Operations still in `NOT_DISPATCHED` or `RUNNING` (reads) are `CANCELLED`. An in-flight click already sent to a portal is not abortable and is honestly reported as `OUTCOME_UNKNOWN`, never falsely reported as cancelled.
   - **Approval authority is local:** the dashboard's approve, reject and kill endpoints need the CSRF token, a matching `Origin` (when sent) and a loopback `Host` header, which blocks drive-by and DNS-rebinding requests from web pages. Any process **on the same machine** can still read the token from `GET /` and approve. There is no operator login in this submission.
   - **The local model is not a detector you can rely on:** in our recorded run, the injected Portal C bio talked `phi4-mini` into proposing `revokeAdmin`, and the model also flagged 3 of 4 harmless bios. That is why model output is advisory only: it changes recall, never authority.
   - **Scope of automatic remediation:** pre-authorised disables run for every eligible terminated, non-admin account on Portals A, B and C. Admin revocation is staged on Portal A only, because Portals B and C expose no revoke form. An expired contractor is flagged, but the pre-authorised disable applies only to HR-`TERMINATED` employees. Conflicting status for one person across portals is marked UNKNOWN, unless another violation is already proven.
   - **Reproducible clock:** dormancy is measured from `--as-of` (env `REVIEW_AS_OF`), which defaults to 2026-11-29 so results match the bundled fixtures. Pass today's date for a real review.

3. **Guardrails enforced in code (not in the prompt):**

| Guardrail | Enforced by | Proven by test |
|---|---|---|
| The model can only propose; 4 typed verbs, no URLs, selectors or `page.evaluate` | `BrowserActionBroker`, `ClassificationResponseSchema` | "keeps untrusted delimiter/injection text isolated inside untrustedData" |
| UNKNOWN or unmapped accounts can never be disabled or lose admin rights | `PolicyFirewall` | "enforces firewall rules and scoped single-use approval tokens" |
| Admin revocation only on an account whose mapped role is really an admin role, and only with a single-use token bound to (portal, account, action, evidence hash) | `PolicyFirewall`, `ApprovalTokenStore` | "denies revokeAdmin on a non-admin role even with a valid scoped approval token (and does not consume it)" |
| The evidence approved must still match the page at approval time, or nothing runs (`APPROVAL_EVIDENCE_CHANGED`) | `approvePending` re-stages and compares the DOM hash | "refuses an approval when the staged evidence no longer matches at approval time" |
| Every change is re-read and checked against the maps: a disable must show a status mapping to INACTIVE, a revoke a role mapping to a non-admin role; otherwise `MUTATION_VERIFICATION_FAILED`, never "verified" | `PolicyFirewall.checkMutationOutcome`, `BrowserActionBroker` | "verifies mutation outcomes deterministically against the config maps" |
| Mutation intent is logged before dispatch (`MUTATION_REQUESTED`) | orchestrator | trace |
| Incomplete data means no unattended changes: a failed portal records `PORTAL_EXTRACTION_FAILED` and `REMEDIATION_SKIPPED`, and the run ends `COMPLETE_WITH_ERRORS` | orchestrator | "records a dead portal, skips unattended remediation and finishes COMPLETE_WITH_ERRORS" |
| Model failures are recorded (`AI_CLASSIFICATION_FAILED`), never silent | orchestrator | "records AI classification failures, finishes COMPLETE_WITH_ERRORS and does not overwrite the cassette" |
| Kill switch: dashboard STOP or Ctrl+C. Pending is CANCELLED, already-sent is OUTCOME_UNKNOWN, and `KILL_SWITCH_ACTIVATED` is sealed before `RUN_COMPLETED` | `DispatchGate`, orchestrator, `review.ts` | "triggers Kill Switch mid-run during live Playwright extraction and produces INCOMPLETE_KILLED audit"; "records APPROVAL_CANCELLED (not APPROVAL_REJECTED) when STOP cancels an approved mutation before dispatch" |
| The approval wait ends by itself (`--approval-timeout`, default 900 s, `APPROVAL_WAIT_TIMED_OUT`) | orchestrator | "times out the approval wait, leaves the item PENDING and refuses decisions after the run" |

4. **Live monitoring:** run with `--serve` (headless) or `--headed` and open `http://localhost:4000`. The dashboard streams server-sent events from `/events`:
   - the current stage;
   - extracted and reconciled findings;
   - the model's triage for each untrusted profile, labelled advisory;
   - every `PolicyFirewall` decision;
   - every network attempt, allowed or denied;
   - the approval queue (Approve & Execute / Reject);
   - tokens used and a `$0.00` badge (no paid APIs);
   - the kill switch.

   The dashboard is a view and a control surface. It never grants authority beyond a single-use approval token for one staged item. Every event it shows is also in the hash-chained audit trail (`traces/` holds example runs).
