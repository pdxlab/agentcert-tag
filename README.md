# TAG — Trusted Agent Gateway

**Check which AI agents get in, and check the work they pass to each other.**
Open source, self-hosted, and in shadow mode until you say otherwise.

![An agent fakes a fix and is caught](demo/caught.gif)

## Try it in a minute

No account, no API key, no Docker. You need [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/pdxlab/agentcert-tag && cd agentcert-tag
uv run demo/caught.py
```

Two agents fake a fix. The demo runs the real proxy and shows what the next agent
sees with and without it. The judge is a keyword stand-in so that it works offline;
`--url` and `--model` use a real one.

Without uv: `pip install cryptography && python demo/caught.py` (Python 3.10+).

## What's in the box

| You want to | Use | Needs certificates? |
|---|---|---|
| Stop agents copying each other's shortcuts | [Channel Monitor](proxy/README.md#channel-monitor), in the MCP proxy | No |
| Catch an MCP server that changes its tools after approval | [MCP Trust Proxy](proxy/) | No |
| Block secrets and personal data in tool calls | [MCP Trust Proxy](proxy/) guardrails | No |
| Let in only agents with a valid identity and score | [Verify sidecar](sidecar/), [Kong plugin](kong/agentcert-tag/), or the proxy | Yes |
| Do that inside your own MCP server | [Python](packages/verify-gate-py/) and [TypeScript](packages/verify-gate-ts/) gates | Yes |

Gateway recipes: [Envoy Gateway](integrations/envoy-gateway/),
[Kuadrant](integrations/kuadrant/), [agentgateway](integrations/agentgateway/),
[Higress](integrations/higress/), [Tyk](integrations/tyk/).

## Put it in front of an MCP server

```bash
docker run -p 8081:8081 \
  -e MCP_PROXY_UPSTREAM=http://your-mcp-server:9000/mcp \
  ghcr.io/pdxlab/agentcert-tag/mcp-trust-proxy:0.2.0
# point your MCP client at http://localhost:8081 instead of the server
```

It logs what it would do and blocks nothing. Setup, enforcement and every option:
[`proxy/README.md`](proxy/README.md).

## Let in only agents you trust

An agent presents an **AgentCert**, an X.509 certificate that carries its identity and
**TrustScore** (0–100; 75 is the trustworthy cut-off). TAG checks, in order:

1. **Certificate:** inside its dates, and signed by a trust anchor you pinned.
2. **Possession:** the caller holds the certificate's private key. A certificate is
   public, so a copy proves nothing. The agent signs each request
   ([HTTP Message Signatures or DPoP](docs/request-proofs.md)), and a signature works once.
3. **Revocation:** not on the CA's signed list, [fetched every 10 seconds](docs/revocation.md).
4. **TrustScore:** the current score, or the one in the certificate if the backend is down.
   You can require [signed evidence](docs/score-evidence.md) of who computed it and how.

See it with a demo certificate authority:

```bash
pip install cryptography && python demo/run_closed_loop.py
```

TAG returns a signed result and your gateway's own rules act on it. The exact contract
is in [`spec/verification-core.md`](spec/verification-core.md).

The same checks through a real Kong, with blocking on. Needs only Docker:

```bash
./demo/e2e.sh
```

It builds everything from source and plays good and bad agents against a throwaway local
CA: replayed requests, changed bodies, copied certificates, a revoked one, a low score.
CI runs the same script on every pull request.

## What it reads

- **The verifier never reads content.** It sees the certificate, the proof and the score.
- **The proxy reads content only when you ask it to.** Guardrails scan tool arguments.
  Channel Monitor sends shared work to a model you choose, which can run inside your
  own network. Both are off until you configure them, and content is never logged.

## How it fits with TrustModel

Everything here is MIT licensed and runs without a TrustModel account.
[TrustModel](https://trustmodel.ai) evaluates agents, issues and revokes their
AgentCerts, and keeps the live TrustScore. You need it for the identity features,
not for the proxy's other checks. To score an agent's output in your own tests, see
[`trustmodel-evals`](https://github.com/karlmehta/trustmodel-evals).

## Upgrading from 0.1

- **Scores are 0–100.** Change `TAG_MIN_SCORE` and `min_score`: the old 750 is 75.
  Old-scale settings are refused at startup. A certificate with a score above 100
  counts as having no score.
- **`mtls` in the carriage header is ignored** unless `TAG_TRUST_CARRIAGE_HEADER=true`.
  Set it only when your gateway terminates mTLS and overwrites that header.
- **Kong:** callers must also send a proof, see [request proofs](docs/request-proofs.md).
  Kong checks it itself, on every request, and asks the sidecar only about the
  certificate. `cache_ttl` is now how long that answer is reused, 5 seconds by default.
  Lower it if your config still sets 300: a revoked agent keeps working that long.
- **Identities** may be `ans:name`, the form TrustModel issues, or `ans://name`.

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) · Report vulnerabilities privately:
[SECURITY.md](SECURITY.md) · [Benchmarks](https://github.com/pdxlab/mcp-trust-proxy-benchmarking)
