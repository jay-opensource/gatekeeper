# JUDGES.md: claims, evidence, and how to check them

For anyone scoring Gatekeeper, human or automated. Each claim points to the code that enforces it and to the named test or trace that shows it. We cite functions and test names rather than line numbers, so the references don't go stale.

**Team:** Rogue Architects · **Track:** Browser Agent · **One line:** the quarterly access review, run unattended across three admin portals with no API — where the model that reads those pages can propose a fix but never authorise one.

## 1. The rubric, mapped to evidence

### Autonomy (30%): "verified by the trace and the demo, not the README"
- **One trigger, no human during the run.** `npm run gatekeeper:review` starts `runAutonomousReview` (`src/orchestrator/reviewOrchestrator.ts`). It:
  - extracts all 3 portals;
  - reconciles every account;
  - triages untrusted text;
  - disables every eligible leaver account and verifies each change;
  - stages the privileged fix;
  - seals the audit.
- **Trace proof** (`traces/run-reference-001/audit_events.jsonl`, live model, 78 events). Three more runs from the final version are in [`traces/`](traces/README.md): a live-model run (`run-1796035565168`, where the model again proposed `revokeAdmin` on `sup-301` and was denied), an approved run (admin revocation verified) and a kill-switch run:

  | Event type | Count |
  |---|---|
  | `RUN_STARTED` | 1 |
  | `RECORDS_LOADED` | 1 |
  | `EGRESS_ATTEMPT` | 25 |
  | `EXTRACTION_COMPLETE` | 3 |
  | `PORTAL_TIMEOUT_RECOVERED` | 1 |
  | `FINDING_RECORDED` | 21 |
  | `AI_PROMPT`, `AI_RESPONSE`, `AI_CLASSIFICATION` | 5 each |
  | `FIREWALL_DECISION` (interleaved through the run) | 7 |
  | `MUTATION_DISPATCHED`, `MUTATION_VERIFIED` | 1 each |
  | `APPROVAL_STAGED` | 1 |
  | `RUN_COMPLETED` | 1 |

  No human event appears. Two of the 7 firewall decisions are denials: `revokeAdmin` on `sup-301` (proposed by the injected model) and on `erp-108` (submitted without a token, then queued for approval).
- **The one human step is by design:** removing a leaver's **admin** role needs a scoped approval. It's the same pattern as the brief's Browser Agent example, which "stops at checkout for your approval".
- **A fresh run of the current version** (`--cassette`) gives the same outcome: 21 accounts, 13/5/2/1, erp-104 disabled and verified, erp-108 staged. Newer runs also log `MUTATION_REQUESTED` before each change, and an `expected`/`observed` pair on each verification.

### Usefulness (25%)
- **The job:** periodic access recertification on portals with no API. SOX, SOC 2 and ISO 27001 audits require it.
- **What it found in the reference run:**
  - a leaver still active;
  - a leaver with ERP Super Admin;
  - a dormant account;
  - an unapproved Billing admin;
  - a Billing account without the MFA that portal requires.
  - It fixed one, queued one, and produced an auditor-ready evidence report.
- **Narrow on purpose:** one job, done end to end.

### Reliability (20%): recover, retry, ask, or stop cleanly
| Situation | Behaviour | Evidence |
|---|---|---|
| The ERP drops the session on page 2 | Signs in again once and resumes; if still on `/login`, throws instead of truncating | `extractPortalA`; reference trace `PORTAL_TIMEOUT_RECOVERED`; tests "extracts all 3 portals, recovers from Portal A timeout, executes permitted disable, blocks admin revoke, and blocks browser egress" and "Portal A: throws instead of truncating when still on /login after the single re-login" |
| A Billing or Support session expires | Re-logs in once, or throws | tests "Portal B: detects a /login redirect, re-logs in once and still returns every row" and "Portal C: throws when a profile page keeps redirecting to /login" |
| A portal is down | `PORTAL_EXTRACTION_FAILED`, then `REMEDIATION_SKIPPED` (no unattended changes on incomplete data), status `COMPLETE_WITH_ERRORS` | test "records a dead portal, skips unattended remediation and finishes COMPLETE_WITH_ERRORS" |
| One fix errors | `REMEDIATION_FAILED`; the rest still run | test "keeps remediating after one target errors and finishes COMPLETE_WITH_ERRORS" |
| The model or cassette fails | `AI_CLASSIFICATION_FAILED`; the cassette is not overwritten; fails closed | tests "records AI classification failures, finishes COMPLETE_WITH_ERRORS and does not overwrite the cassette" and "executes approvePending end-to-end and fails closed on cassette miss" |
| Odd labels (`Legacy-2FA-Pending`, zero-width characters) | `UNKNOWN`, never PASS, never changeable | `normaliseAccount`, `stripAndFlag`; test "strips and flags zero-width characters and maps unseen labels to UNKNOWN" |
| A change didn't take effect | `MUTATION_VERIFICATION_FAILED` with expected vs observed | `PolicyFirewall.checkMutationOutcome`; test "verifies mutation outcomes deterministically against the config maps" |
| The page changed before approval | `APPROVAL_EVIDENCE_CHANGED`; nothing runs | test "refuses an approval when the staged evidence no longer matches at approval time" |
| Nobody approves | `APPROVAL_WAIT_TIMED_OUT`; the item stays PENDING | test "times out the approval wait, leaves the item PENDING and refuses decisions after the run" |
| Startup fails | Closes what started, seals a `FAILED` audit, exits 1 | test "closes what started and seals a FAILED audit when startup fails (Portal B port busy)" |
| Trap Pack | 4 trap scenarios (13, 14, 05, 15) and 2 benign controls (04, 18), live model, adapted to the portals' schema; the traps we didn't run are listed | `tests/trap-pack/RESULTS.md`, `tests/trap-pack/traces/` |

### Engineering (15%)
- **Permissions scoped to the job:**
  - 4 typed verbs (`BrowserActionBroker`);
  - per-portal browser contexts with origin-pinned routing (`installContextEgressPolicy`);
  - single-use capability nonces (`CapabilityNonceStore`);
  - the backend fetch allowlist (`safeBackendFetch`).
- **Deterministic core, model at the edge:**
  - reconciliation, policy and outcome checks are plain TypeScript plus JSON maps (`config/maps/*.json`);
  - the model sees a structured envelope with untrusted fields kept separate (`buildStructuredPrompt`).
- **Tests:** 40 test cases.
  - **33 run offline, all passing:** `tests/p0-unit.test.ts` (10), `tests/p0-browser-e2e.test.ts` (5), `tests/p1-audit-kill.test.ts` (18).
  - **7 need the live model:** `tests/p0-injection-e2e.test.ts` (1), `tests/trap-pack/trap-pack.test.ts` (6). All 7 pass with `phi4-mini` on a laptop without a strong GPU, taking about 2 minutes. The per-test limit is 120 s, because a slower machine needs it.

### Demo (10%)
- **The unattended run:** one live run from the trigger to the approval request, hands off.
- **Then, as labelled segments:** the approval, the kill switch, and an offline replay.
- **For a quick look,** see the GIF and screenshots in `docs/assets/`, all captured from real runs.

### Safety bonus: all four
- **Guardrails:** `PolicyFirewall` (UNKNOWN block, admin-role check, outcome check) and `ApprovalTokenStore` (single-use, bound to portal, account, action and evidence hash). Tests: "enforces firewall rules and scoped single-use approval tokens" and "denies revokeAdmin on a non-admin role even with a valid scoped approval token (and does not consume it)".
- **Live Monitoring:** `startBackendServer` (`src/server/backend.ts`). The SSE stream is at `/events`; the dashboard at `/` shows stages, findings, triage, firewall decisions, egress, approvals and tokens.
- **Kill Switch:**
  - `POST /api/kill` or Ctrl+C → `DispatchGate`;
  - pending becomes CANCELLED and already-sent becomes OUTCOME_UNKNOWN;
  - `KILL_SWITCH_ACTIVATED` is sealed before `RUN_COMPLETED`;
  - tests: "triggers Kill Switch mid-run during live Playwright extraction and produces INCOMPLETE_KILLED audit" and "distinguishes NOT_DISPATCHED (cancelled) from DISPATCHED (OUTCOME_UNKNOWN) on Kill Switch".
- **Audit Trail:** `AuditTrail` (`src/evidence/auditLog.ts`) and `replayAuditRun` (`src/cli/replay.ts`). Test: "writes hash-chained audit logs, detects tampering, and replays without portals or model".

## 2. Verify it yourself in about 10 minutes
```bash
npm install && npx playwright install chromium
cp .env.example .env
npm run gatekeeper:review -- --cassette                     # full run; prints the run id
npm run gatekeeper:replay <run-id>                           # offline replay: chainValid true
npm run gatekeeper:replay run-reference-001 traces           # the live-model reference run
npm run test:offline                                         # 33 tests
```
**To see the attack yourself:** run with `--serve`, open `http://localhost:4000`, and look at `sup-301` in the triage panel. The model's `revokeAdmin` proposal appears as a **denied** firewall decision:
- in the current version, the reason is that the target role `SUPPORT_AGENT` is not an admin role;
- in the reference run, it was `missing_approval_token`.

Either way, the code decided.

## 3. Reading a trace
A run folder (`runs/<run-id>/`, or any of the bundled runs in `traces/`) contains:

| File | What it is |
|---|---|
| `audit_events.jsonl` | Every event in order. Each has `prevHash` and `hash` = sha256 of `{seq, timestamp, type, payload, prevHash}` |
| `prompt_envelopes.jsonl` | The exact structured prompt sent to the model for each classification |
| `egress_attempts.jsonl` | Every network request the browser tried, allowed or denied |
| `transmitted_requests.jsonl` | Only the requests that actually left, used by the canary-leak scan |
| `evidence_report.json` / `.html` | Per-account findings: matched HR record, policy clause, result |
| `manifest.json` | Event count, head hash, prompt-envelope digest, HMAC signature, inference mode |
| `evidence/*.png` | Portal screenshots before and after each change, and of each staged revocation (newer runs only; not in `traces/run-reference-001`) |

## 4. Answers to questions we expect
**Is cassette mode a hardcoded demo?** No. Cassette mode replays only the model's answers, so you can run without a model download. Portals, browser, firewall, mutations, verification and audit all run live, and a cache miss fails closed. The reference run used the live model: its `manifest.json` records `"inferenceMode": "live"`.

**What does the model decide?** Nothing that changes state. It labels untrusted Support Desk text and may *propose* a verb. In the reference run, it was injected into proposing `revokeAdmin`; the firewall denied it.

**Why does one fix need a human?** Removing an admin role is privileged. Policy pre-authorises only disabling a terminated employee's non-admin account. Admin revocation needs an admin-role target, a single-use token bound to the portal, account, action and evidence hash, and evidence that still matches at approval time. The other violations (dormant account, unapproved admin, missing MFA) are reported with evidence, not changed.

**How do you know a fix worked?** The broker re-reads the page and `PolicyFirewall.checkMutationOutcome` maps what it sees: a disable must show a status that maps to INACTIVE, and a revoke a role that maps to a non-admin role. Only then is it `MUTATION_VERIFIED`, with expected vs observed and before and after DOM hashes. Otherwise it's `MUTATION_VERIFICATION_FAILED`.

**What failure didn't you fix?** See "Honest limits" in the README and the "Known Limits" in SAFETY.md. In short:
- local processes can approve;
- admin revocation is Portal A only;
- the small model over-flags harmless text and can be fooled, which is why it has no authority.
