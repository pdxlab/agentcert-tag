# agentcert-tag — Agent Instructions

This file instructs AI coding agents (Claude Code, AgentFoundry SMART-CODE, Cursor, Copilot) working in this repository.

## Stack & Entry Points
- **Core verifier:** Python 3.9+ · `core/agentcert_tag/` · entry: `Verifier.verify()`
- **Kong plugin:** Lua · `kong/agentcert-tag/`
- **Envoy sidecar:** Python stdlib HTTP server · `sidecar/`
- **MCP Trust Proxy:** Python container · `proxy/`
- **SDKs:** `packages/` (Python + TypeScript verify-gate clients)
- **Tests:** `pytest tests/`

## Primary Role
TAG (Trust Attestation Gateway) verifier — open source, shadow mode by default, auto-revoke on TrustScore drop. This is the consumption/verification half of the AgentCert loop; cert issuance lives in `agentcert-issue-action`.

## Coding Agent Rules
1. Read existing code patterns before writing new code — search `core/agentcert_tag/` first
2. The Python core is the single source of truth for verification logic — do not re-implement it in Lua or TypeScript
3. Scope changes to what was asked — no unrequested refactors or cleanup
4. Never commit secrets, `.env` files, trust-anchor private keys, raw transcripts, API keys, or customer PII/PHI
5. Run the test suite before marking work done: `pytest tests/ -v`
6. Keep commits atomic and descriptive — reference TRUS ticket numbers (e.g., `fix(verify): handle OCSP timeout gracefully (TRUS-1806)`)
7. Wire contract changes (VerificationResult schema) must be reflected in `verify.py`, `spec/verification-core.md`, and `kong/agentcert-tag/schema.lua` — all three or none
8. When in doubt about architecture: check `docs/architecture.md`, then `CLAUDE.md`, then ask

## Sensitive Boundaries
- PHI/ePHI must never appear in logs, commits, PR descriptions, or test fixtures — use synthetic agent IDs (e.g., `ans://test-org/test-agent/staging`)
- Cross-tenant agent ID spoofing is a critical security issue — always validate `ans://` SAN/CN derivation, never accept caller-supplied agent_id without cert binding
- Treat TrustScore values from the backend as advisory in shadow mode; never use LLM output as the authorization decision
- Revocation logic is security-critical — treat any change to `trust.py` or the revocation cache as adversarially reviewed code

## Mode Safety
- `TAG_MODE=shadow` is the default and must remain so — it logs but never blocks
- `TAG_MODE=enforce` applies the verifier result; the sidecar ext_authz score floor is the optional `TAG_MIN_SCORE` — preserve existing mode, fail-mode and score policy.
- Never promote a PR that changes the default mode from `shadow` to `enforce`

## AgentFoundry SMART-CODE Integration
- Context loaded from: `CLAUDE.md`, `AGENTS.md`, `HANDOFF.md`, `MEMORY.md`
- `TRUSTMODEL_API_KEY` configures authenticated backend lookups; it does not automatically initialize SDK telemetry.
- Ticket prefix: `TRUS`
- Argus runs automatically on PR open/reopen/ready-for-review. After a push, request a re-review with `@argus` or the workflow's manual PR input; pushes alone do not trigger it.
