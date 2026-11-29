# 🛡️ Gatekeeper

<p align="center">
  <img src="banner.jpg" alt="Gatekeeper — Deterministic Browser Action Firewall" width="760"/>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2b9348.svg" alt="MIT License"/></a>
  <img src="https://img.shields.io/badge/Track-T4%20Browser%20Agent-0ea5e9.svg" alt="Track T4 Browser Agent"/>
  <img src="https://img.shields.io/badge/Inference-Local%20Ollama-6366f1.svg" alt="Local Ollama"/>
  <img src="https://img.shields.io/badge/API%20%26%20Hosting%20Cost-%240.00-10b981.svg" alt="Cost $0.00"/>
  <img src="https://img.shields.io/badge/Tests-22%2F22%20Passing-16a34a.svg" alt="22/22 Tests Passing"/>
</p>

<p align="center">
  <i>Autonomous privileged-access investigation across disconnected portals — where the model proposes actions, and deterministic TypeScript decides them.</i>
</p>

---

## 🚀 Why Gatekeeper?

Periodic access recertification (SOX / SOC 2 / ISO 27001) across legacy portals with no SCIM or API is slow and error-prone. Giving an AI browser agent live admin sessions introduces a second threat: **untrusted portal content (bios, display names, ticket signatures) can carry prompt injections** aimed at hijacking those sessions.

Gatekeeper solves both:
- **Zero-touch investigation:** One CLI trigger drives three isolated Playwright contexts across disconnected local portals (paginated ERP with session timeouts, nested-nav Billing Console, and Support Desk), reconciles against HR & policy records, and executes pre-authorized remediations.
- **Deterministic trust boundary:** Untrusted content and model proposals **cannot** authorize an action. Model quality affects *recall*, never *authority*.

---

## ✨ Key Features

- 🔒 **Typed-Verb Browser Action Broker** — Exposes only `extractAccounts`, `stageRevocation`, `disableAccount`, and `revokeAdmin`. Arbitrary URLs, CSS selectors, and `page.evaluate` are never exposed to the model.
- 🛡️ **Deterministic Policy Firewall & Scoped Approval Tokens** — Blocks `UNKNOWN` accounts and unapproved privileged revocations in code; human approvals mint single-use tokens bound to `(portal, accountId, action, evidenceHash)`.
- 🌐 **Layered Egress & Nonce Enforcement** — Per-context origin isolation (`context.route`), `routeWebSocket` denial, `serviceWorkers: 'block'`, single-use capability nonces validated at both route handler and portal server, `--host-resolver-rules`, `script-src 'none'` CSP, and `safeBackendFetch` (`redirect: 'error'`).
- 📡 **Live SSE Monitor & Emergency Kill Switch** — Real-time dashboard on `http://localhost:4000` with `$0.00` cost readout, human approval queue, and a synchronous `DispatchGate` that cancels `NOT_DISPATCHED` / in-flight reads via `AbortController` and context teardown while honestly reporting already-sent clicks as `OUTCOME_UNKNOWN`.
- 🧾 **Tamper-Evident Audit Trail & Offline Replay** — SHA-256 hash-chained `audit_events.jsonl` (including `AI_PROMPT`, `AI_RESPONSE`, `FIREWALL_DECISION`, `EGRESS_ATTEMPT`), signed `manifest.json`, and `npm run gatekeeper:replay <run-id>` with zero network, portal, or model dependencies.

---

## 🧭 Architecture & Trust Boundary

```mermaid
flowchart LR
  P["Portals A, B, C<br/>(Isolated Contexts)"] -->|"Bounded Extraction"| A["Normalise + Reconcile<br/>(4 Config Maps)"]
  A -->|"Structured Envelope<br/>(untrustedData)"| M["Local AI (Ollama / Cassette)<br/>Proposes Only"]
  M -->|"Typed Verb"| F["PolicyFirewall + DispatchGate<br/>(Deterministic Allow/Deny)"]
  F -->|"Single-Use Capability Nonce"| B["BrowserActionBroker<br/>(Playwright)"]
  F --> L["Hash-Chained AuditTrail<br/>+ Live SSE (:4000)"]
```

---

## 🛠️ Tech Stack

| Layer | Technology |
| --- | --- |
| **Runtime & Language** | Node.js v22+, TypeScript 5.7 |
| **Browser Automation** | Playwright 1.50 (Chromium) |
| **Local Inference** | Ollama (`phi4-mini:latest` / `qwen3:4b`) + fail-closed Cassette Mode |
| **Target Portals** | 3 local Express + EJS server-rendered portals (`localhost:4101–4103`) |
| **Live Monitor** | Express + Server-Sent Events (SSE) + CSP-nonce dashboard (`localhost:4000`) |
| **Audit & Testing** | Node `crypto` SHA-256 / HMAC, Zod, Vitest 3 |

---

## 🏁 Quickstart (< 15 minutes, $0.00 API & hosting cost)

### 1. Install dependencies
```bash
git clone https://github.com/jay-opensource/gatekeeper.git
cd gatekeeper
npm install
npx playwright install chromium
cp .env.example .env
```

### 2. Run in Cassette Mode (no local LLM or model download required)
Playwright drives all three live local portals end-to-end; only model responses replay deterministically from `fixtures/cassette-default.json` (fails closed on any cache miss):
```bash
npm run gatekeeper:review -- --cassette
```
Add `--headed` to watch Chromium live and keep the `http://localhost:4000` dashboard open until `Ctrl+C` (for testing the Kill Switch or Human Approval Queue), or `--serve` in headless mode:
```bash
npm run gatekeeper:review -- --cassette --headed
```

### 3. Run with Live Local Inference (Ollama, ~2.5 GB `phi4-mini` pull)
```bash
ollama pull phi4-mini   # ~2.5 GB local model (or qwen3:4b)
npm run gatekeeper:review -- --headed
```

### 4. Audit Replay (offline — no portals, no model, no network)
```bash
npm run gatekeeper:replay <run-id>
```
A pre-recorded `testMode: true` reference run is included in [`reference-run/run-reference-001`](reference-run/run-reference-001).

### 5. Run Tests & Trap Pack
- **Offline suite (no Ollama required):**
  ```bash
  npm run test:offline
  ```
- **Full suite including live Ollama injection E2E & Trap Pack (`phi4-mini:latest` running):**
  ```bash
  npm test
  ```

---

## 📚 Documentation & Verification Artifacts

- **[SAFETY.md](SAFETY.md)** — Exact security scope, simulation disclosures, and honest boundary limits (WebRTC, OS/container isolation, `OUTCOME_UNKNOWN`).
- **[AGENT.md](AGENT.md)** — Stack versions and deterministic-vs-AI trust boundary.
- **[tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md)** — Mode B Trap Pack results and canary-scanner verification.

---

## 📜 License & Attribution

This project is open source under the [MIT License](LICENSE).

The Trap Pack is vendored unmodified under `tests/trap-pack/vendor/`:
> Agentware 2026 Trap Pack, Hackathon Raptors — CC BY 4.0  
> https://agentwarehack.com/trap-pack/

---

<p align="center">
  <b>$0.00 API and hosting cost</b> · Built for Agentware 2026 (Track T4, Browser Agent)
</p>
