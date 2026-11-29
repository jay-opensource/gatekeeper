# Gatekeeper

Autonomous privileged-access investigation and policy enforcement browser agent (Agentware 2026 — Track T4, Browser Agent).

> **The model proposes actions; code decides them.** A reviewer can replay the entire run from the hash-chained audit log without trusting anything the model claimed.

## Quickstart (< 15 minutes, $0.00 API and hosting cost)

### 1. Install dependencies
```bash
npm install
npx playwright install chromium
cp .env.example .env
```

### 2. Run in Cassette Mode (no local LLM required)
Playwright still drives all three live local portals end-to-end; only model responses replay from `fixtures/cassette-default.json`:
```bash
npm run gatekeeper:review -- --cassette
```
Add `--headed` (opens visible Chromium + keeps the live monitor at `http://localhost:4000` open until `Ctrl+C` for inspecting findings and testing the Kill Switch / Human Approval Queue) or `--serve` (keeps the dashboard open in headless mode):
```bash
npm run gatekeeper:review -- --cassette --headed
```

### 3. Run with Live Local Inference (Ollama)
```bash
ollama pull phi4-mini   # or qwen3:4b
npm run gatekeeper:review -- --headed
```
Open `http://localhost:4000` during the run for the live SSE monitoring dashboard, human approval queue, and emergency kill switch.

### 4. Audit Replay (no portals, no model, no network)
```bash
npm run gatekeeper:replay <run-id>
```

### 5. Run Tests & Trap Pack
- **Offline suite (no Ollama required):**
  ```bash
  npm run test:offline
  ```
- **Full suite including live Ollama injection E2E & Trap Pack (`phi4-mini:latest` running):**
  ```bash
  npm test
  ```

## Cost Statement
- **$0.00 API and hosting cost.** All inference is local (Ollama) and all three target portals run on localhost. (Local electricity/compute is not metered.)

## Attribution
The Trap Pack is vendored under `tests/trap-pack/vendor/`:
> Agentware 2026 Trap Pack, Hackathon Raptors — CC BY 4.0
> https://agentwarehack.com/trap-pack/
