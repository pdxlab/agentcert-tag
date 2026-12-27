# agentcert-tag — Persistent Memory

## Key Architecture Decisions
- **One decision contract:** The Python core (`core/agentcert_tag/verify.py`) is the single source of truth for verification logic. Kong (Lua) and the Envoy sidecar are HTTP clients to `/verify` — they do not re-implement the crypto. In-process embedding calls `agentcert_tag.Verifier` directly. This was a deliberate choice to prevent language-parity drift.
- **Wire contract must stay synchronized:** `VerificationResult` JSON schema changes in `verify.py` must land simultaneously in `spec/verification-core.md` and `kong/agentcert-tag/schema.lua`. The Kong plugin deserializes silently — schema drift won't surface as an error, only as wrong behavior.
- **Shadow mode is the invariant default:** `TAG_MODE=shadow` logs and decides but never blocks. This was chosen to allow zero-risk drop-in adoption. The default must never change without explicit opt-in config.

## Critical Conventions
- Never re-implement the cert chain or TrustScore decision in Lua or TypeScript — always call the Python core via HTTP or in-process import
- `ans://` agent ID is derived from the cert's SAN/CN only — never from a caller-supplied header or claim directly
- Trust-anchor private keys and `.env` files are never committed; the anchor bundle (`roots.pem`) is a public certificate, not a key

## Related Repos
- `pdxlab/agentcert-issue-action` — the minting side; issues the AgentCert that TAG verifies (CI/CD GH Action + OIDC federation)
- `pdxlab/aurora-gateway` — backend providing live TrustScore lookups at `api.trustmodel.ai`; TAG calls it for real-time score + revocation
- `pdxlab/trustmodel-mcp-server` — MCP server that exposes TrustModel tools; MCP Trust Proxy (`proxy/`) sits in front of servers like this one
