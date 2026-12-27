# agentcert-tag — Handoff & Status

**Last updated:** 2026-12-26
**Branch context:** inherited main at PR creation; use `git log -1 --oneline origin/main` after fetching for the current baseline.

## Current Status
Architecture documentation is complete and reviewed (PR #15 merged). The docs now accurately describe:
- The one-decision-contract pattern (Python core is authoritative; Kong/Envoy/SDKs call it)
- The wire contract coupling between `verify.py`, `spec/verification-core.md`, and `kong/agentcert-tag/schema.lua`
- Kong plugin `fail_mode` key/default and `result.ok()` invariant
- Status enum values and fail-open scope

The TAG verifier core, Kong plugin, Envoy ext_authz sidecar, and MCP Trust Proxy are all functional. MCP Trust Proxy image coordinates and version metadata are in `proxy/server.json`; check the published release before selecting a pinned image.

## Open Work
- Check current PRs: `gh pr list --repo pdxlab/agentcert-tag`
- Kong plugin LuaRocks.org / Kong Hub listing in progress (TRUS-1823)
- MCP registry listing (`proxy/server.json`) in progress
- See GitHub Issues: `gh issue list --repo pdxlab/agentcert-tag --state open`

## Deployment
This is an open-source library/plugin repo — there is no single deployment target:
- **MCP Trust Proxy:** published as OCI image to GHCR; users run it themselves
- **Kong plugin:** installed via `luarocks make` from source; LuaRocks.org listing pending (TRUS-1823)
- **Python verify-gate client:** `packages/verify-gate-py/` publishes to PyPI as `trustmodel-agentcert-tag`; the root project builds the separate `agentcert-tag` verifier core.
- **Sidecar:** deployed as a container alongside the caller's gateway (see `sidecar/`)

For a local package check, install `build` and run `python -m build packages/verify-gate-py`; artifacts are under `packages/verify-gate-py/dist/`. `python -m build .` builds the separate core distribution into root `dist/`.

Publishing is handled by `.github/workflows/publish-pypi.yml` on a published GitHub Release or an authorized manual dispatch. The workflow builds `packages/verify-gate-py`, publishes its own `dist/` through `pypa/gh-action-pypi-publish`, and uses OIDC Trusted Publishing in the `pypi` environment (`id-token: write`). Do not substitute a manual `twine upload` or stored PyPI credentials.

After checks pass, obtain approval from a human member of the engineering code-owner team other than the author before merging. Automated reviews do not replace that sign-off.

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
TAG_MIN_SCORE               # Optional sidecar ext_authz minimum; unset means VERIFIED alone
TAG_FAIL_MODE               # Sidecar open | closed (default closed)
```
