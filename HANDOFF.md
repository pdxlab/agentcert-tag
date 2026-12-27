# agentcert-tag — Handoff & Status

**Last updated:** 2026-12-26
**Branch:** main @ 50e42e58fe87f5ff644c11ae03d89ab1d553fda8

## Current Status
Architecture documentation is complete and reviewed (PR #15 merged). The docs now accurately describe:
- The one-decision-contract pattern (Python core is authoritative; Kong/Envoy/SDKs call it)
- The wire contract coupling between `verify.py`, `spec/verification-core.md`, and `kong/agentcert-tag/schema.lua`
- Kong plugin `fail_mode` key/default and `result.ok()` invariant
- Status enum values and fail-open scope

The TAG verifier core, Kong plugin, Envoy ext_authz sidecar, and MCP Trust Proxy are all functional. MCP Trust Proxy is published at `ghcr.io/pdxlab/agentcert-tag/mcp-trust-proxy:0.1.1`.

## Open Work
- 1 open PR — check: `gh pr list --repo pdxlab/agentcert-tag`
- Kong plugin LuaRocks.org / Kong Hub listing in progress (TRUS-1823)
- MCP registry listing (`proxy/server.json`) in progress
- See GitHub Issues: `gh issue list --repo pdxlab/agentcert-tag --state open`

## Deployment
This is an open-source library/plugin repo — there is no single deployment target:
- **MCP Trust Proxy:** published as OCI image to GHCR; users run it themselves
- **Kong plugin:** installed via `luarocks make` from source; LuaRocks.org listing pending (TRUS-1823)
- **Python package:** published to PyPI as `trustmodel-agentcert-tag`
- **Sidecar:** deployed as a container alongside the caller's gateway (see `sidecar/`)

To publish a new PyPI release: `python -m build core/ && twine upload dist/*` (use `pdxlab` PyPI credentials — never from a personal fork).

## Known Wire Contract Rule
Any change to the `VerificationResult` JSON schema in `core/agentcert_tag/verify.py` **must** be reflected in:
1. `spec/verification-core.md` — machine-readable contract
2. `kong/agentcert-tag/schema.lua` — Kong plugin deserialization config

Failing to update all three causes a silent semantic drift the Kong plugin won't surface as an error.

## Next Steps
1. Ship LuaRocks listing for the Kong plugin (TRUS-1823)
2. Complete MCP registry listing for the proxy (`proxy/server.json`)
3. Increase TrustScore adoption — point agents at MCP Trust Proxy as the first shadow-mode verification step
4. Add OCSP responder integration (revocation cache today is CRL/file-based)
5. Cisco Firepower module (`integrations/`) — scaffolded, not shipped

## Environment Variables Required
```
TRUSTMODEL_VERIFY_URL       # URL of the TAG /verify sidecar
TRUSTMODEL_API_KEY          # Aurora-gateway API key for live TrustScore lookups
TAG_ANCHORS_PEM             # Path to trust-anchor bundle (roots.pem)
TAG_MODE                    # "shadow" (default) | "enforce"
TAG_SCORE_THRESHOLD         # Minimum TrustScore integer (default: 0 shadow, 600 enforce)
```
