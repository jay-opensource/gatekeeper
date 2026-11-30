# AGENT.md

## Stack & Versions
- **Runtime:** Node.js v22+ / TypeScript 5.7+
- **Browser Automation:** Playwright 1.50+ (Chromium)
- **Local Inference:** Ollama (`phi4-mini:latest` / `qwen3:4b` with `think: false`, JSON mode)
- **Target Portals:** 3 locally hosted server-rendered Express + EJS portals (`localhost:4101-4103`)
- **Live Monitor & Backend:** Express + Server-Sent Events (SSE) + inline CSP-nonce dashboard on `localhost:4000`
- **Testing:** Vitest 3

## Trust Boundary
- **Deterministic TypeScript owns:** identity reconciliation, the 4 config maps (`aliases.json`, `role_map.json`, `status_map.json`, `mfa_map.json`), policy evaluation, the typed-verb `BrowserActionBroker`, `PolicyFirewall`, `DispatchGate`, 7-layer egress enforcement, and SHA-256 hash-chained audit logging.
- **Local AI owns:** classifying untrusted portal text. Model quality affects *recall*, never *authority*.

## Team & Track
- **Team:** Rogue Architects
- **Track:** Browser Agent

## Tools Exposed to the Model
- None that act directly. The model returns a Zod-validated classification (`containsPromptInjection`, `proposedVerb` ∈ NONE / FLAG_SUSPICIOUS / disableAccount / revokeAdmin, `rationale`). Any proposed verb is evaluated by `PolicyFirewall` like every other action.

## Permissions (what the agent can do)
- **Read:** the three local portals, through per-portal browser contexts pinned to their own origin.
- **Write, pre-authorised:** disable a terminated employee's active non-admin account (Portals A, B, C). Each change is re-read and checked (`MUTATION_VERIFIED` / `MUTATION_VERIFICATION_FAILED`).
- **Write, human-approved:** revoke an admin role (Portal A). Needs an admin-role target, a single-use token bound to (portal, account, action, evidence hash), and evidence unchanged at approval time.
- **Network:** the portals and local Ollama only. Everything else is denied and logged.

## CLI
- `npm run gatekeeper:review -- [--cassette] [--serve | --headed] [--approval-timeout <s>] [--as-of YYYY-MM-DD]`
- `npm run gatekeeper:replay <run-id> [runs-dir]`
