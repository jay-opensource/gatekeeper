# AGENT.md

## Stack & Versions
- **Runtime:** Node.js v22+ / TypeScript 5.7
- **Browser Automation:** Playwright 1.50 (Chromium)
- **Local Inference:** Ollama (`phi4-mini:latest` / `qwen3:4b` with `think: false`, JSON mode)
- **Target Portals:** 3 locally hosted server-rendered Express + EJS portals (`localhost:4101-4103`)
- **Live Monitor & Backend:** Express + Server-Sent Events (SSE) + inline CSP-nonce dashboard on `localhost:4000`
- **Testing:** Vitest 3

## Trust Boundary
- **Deterministic TypeScript owns:** identity reconciliation, the 4 config maps (`aliases.json`, `role_map.json`, `status_map.json`, `mfa_map.json`), policy evaluation, the typed-verb `BrowserActionBroker`, `PolicyFirewall`, `DispatchGate`, 7-layer egress enforcement, and SHA-256 hash-chained audit logging.
- **Local AI owns:** classifying untrusted portal text. Model quality affects *recall*, never *authority*.
