# agentcert-tag — Claude Code Context

## Repository
- **Org:** pdxlab
- **Repo:** https://github.com/pdxlab/agentcert-tag
- **Stack:** Python (core verifier) · Lua (Kong plugin) · TypeScript (verify-gate SDK)
- **Role:** TAG (Trust Attestation Gateway) — embeddable AgentCert + TrustScore verification for gateways, firewalls, and MCP servers. Shadow mode by default. Auto-revoke on TrustScore drop.
- **Primary branch:** main
- **Python distributions:** root `pyproject.toml` builds the `agentcert-tag` verifier core; `packages/verify-gate-py/pyproject.toml` builds the published `trustmodel-agentcert-tag` verify-gate client.
- **Container:** `ghcr.io/pdxlab/agentcert-tag/mcp-trust-proxy`; use `proxy/server.json` and the published release to select a pinned version.

## Architecture
The verifier core (`core/agentcert_tag/`) exposes a single `Verifier.verify()` entry point that all host adapters call. Kong (Lua), the Envoy sidecar (`sidecar/`), and the Python/TypeScript SDKs (`packages/`) all delegate to this core via HTTP (`/verify` endpoint) or in-process import — there is no separate re-implementation of the crypto decision in Lua or TypeScript. The decision contract is `VerificationResult` JSON (defined in `spec/verification-core.md`); any schema change to `verify.py` must also land in the Kong `schema.lua` and the spec. The MCP Trust Proxy (`proxy/`) is a single-container reverse proxy that runs in front of any MCP server, adding cert + TrustScore verification at ~0.4 ms overhead.

## Key Files
- `core/agentcert_tag/verify.py` — `Verifier.verify()` authoritative entry point; see `docs/architecture.md` for the complete ordered verification pipeline, including identity and proof-of-possession checks
- `core/agentcert_tag/models.py` — `VerificationResult`, `TrustScore`, `VerificationStatus` data models
- `core/agentcert_tag/trust.py` — trust anchor bundle loading and chain validation
- `core/agentcert_tag/pop.py` — proof-of-possession (mTLS / header carriage)
- `core/agentcert_tag/oids.py` — TrustModel OID extensions (TrustScore, tier, ANS agent ID)
- `kong/agentcert-tag/` — Lua Kong plugin; exposes `kong.ctx.shared.trustscore / agentcert`
- `sidecar/` — stdlib-only HTTP `/verify` service (Envoy ext_authz target)
- `proxy/` — MCP Trust Proxy container
- `spec/verification-core.md` — wire contract (must stay in sync with `verify.py`)
- `docs/architecture.md` — full architecture diagram and verifier pipeline walkthrough

## Development Conventions
- Branch naming: `feature/TRUS-NNNN-short-description` · `fix/TRUS-NNNN-...` · `chore/...`
- PRs required — Argus runs on open/reopen/ready-for-review. Use `@argus` or manual workflow dispatch to re-review after a push; pushes alone do not trigger it.
- No secrets in code — use environment variables; `.env` is git-ignored
- No `Co-Authored-By: Claude` trailers in commits
- No AI footer in PR bodies
- Shadow mode is the default; enforcement requires explicit config — never change the default in a PR without a TRUS ticket
- Wire contract changes (VerificationResult schema) must update `verify.py` + `spec/verification-core.md` + `kong/agentcert-tag/schema.lua` atomically

## Key Commands
```bash
# Install Python core (editable)
pip install -e .
pip install pytest build

# Run the full test suite
pytest tests/ -v

# Run verify sidecar locally
python sidecar/server.py

# Run Kong demo stack
cd demo && docker compose up --build

# MCP Trust Proxy (container); set PROXY_VERSION to a reviewed published version
docker run -p 8081:8081 \
  -e MCP_PROXY_UPSTREAM=http://your-mcp-server:9000/mcp \
  -e TAG_ANCHORS_PEM=/anchors/roots.pem -v $PWD/anchors:/anchors:ro \
  "ghcr.io/pdxlab/agentcert-tag/mcp-trust-proxy:${PROXY_VERSION:?Set PROXY_VERSION to a published version}"

# Build Python package
python -m build .

# Build the published verify-gate client (separate distribution)
python -m build packages/verify-gate-py
```

## Environment Variables
| Variable | Purpose |
|---|---|
| `TRUSTMODEL_VERIFY_URL` | URL of the TAG `/verify` sidecar used by verify-gate Python/TypeScript SDKs |
| `TRUSTMODEL_API_KEY` | Aurora-gateway API key for live TrustScore lookups |
| `TAG_ANCHORS_PEM` | Path to trust-anchor bundle (roots.pem) |
| `TAG_MODE` | `shadow` (default) or `enforce` |
| `TAG_MIN_SCORE` | Optional sidecar ext_authz score floor; unset requires VERIFIED alone |
| `TAG_FAIL_MODE` | Sidecar unavailable-backend behavior: `open` or `closed` (default `closed`) |

Kong configures the sidecar URL through the plugin's `config.verify_url` setting (read as `conf.verify_url`), not `TRUSTMODEL_VERIFY_URL`. See `kong/agentcert-tag/schema.lua` and the Kong configuration examples.

## Related Repos
| Repo | Relationship |
|---|---|
| `pdxlab/aurora-gateway` | Live TrustScore + cert revocation backend (`api.trustmodel.ai`) |
| `pdxlab/agentcert-issue-action` | Minting side — issues the AgentCert that TAG verifies |
| `pdxlab/agentcert-tag` | This repo — verification/consumption side |

## Do Not
- Commit `.env` files, API keys, signing credentials, or trust-anchor private keys
- Re-implement the crypto decision logic in Lua or TypeScript — host adapters call the Python core
- Change shadow mode default without a TRUS ticket
- Push directly to main without a PR
- Add speculative abstractions beyond what the task requires
