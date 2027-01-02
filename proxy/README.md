# MCP Trust Proxy (TRUS-2032)

Put it **in front of any MCP server — zero changes to the server.** Point your agent
at the proxy; the proxy forwards to the upstream and enforces trust in **both
directions**. Less invasive than adding a verify-gate to the server's code — nothing
to import, just a hop in front.

## What it does
- **Verify the agent (inbound)** — checks the caller's AgentCert + TrustScore (with
  proof-of-possession) on every `tools/call`.
- **Score the server (outbound)** — gates on the upstream's TrustScore (from config
  or the public Trust Index) vs a threshold.
- **Block rug-pulls** — pins each server's tool definitions and flags silent drift.
- **Guardrails** — deny-patterns on tool arguments (PII / secrets / injection).
- **Channel Monitor** — opt-in check of the work agents share, before the next agent sees it.
- **Route many servers** behind one endpoint by path prefix.
- **Streamable-HTTP** — JSON *and* SSE responses, session lifecycle (GET/POST/DELETE).
- **Observability** — `/healthz`, `/stats`, `/metrics` (Prometheus), structured JSON logs.

**Shadow by default** (decide + log, block nothing). Set `TAG_MODE=enforce` to block.

## Quickstart
```bash
docker run -p 8081:8081 \
  -e MCP_PROXY_UPSTREAM=http://your-mcp-server:9000/mcp \
  ghcr.io/pdxlab/agentcert-tag/mcp-trust-proxy:0.2.0
# point your MCP client at http://localhost:8081 instead of the server
```

That runs in shadow mode with rug-pull checks, guardrails and Channel Monitor
available. Agent identity is not checked until you add a trust-anchor bundle:

```bash
docker run -p 8081:8081 \
  -e MCP_PROXY_UPSTREAM=http://your-mcp-server:9000/mcp \
  -e TAG_ANCHORS_PEM=/anchors/roots.pem -v $PWD/anchors:/anchors:ro \
  ghcr.io/pdxlab/agentcert-tag/mcp-trust-proxy:0.2.0
# point your MCP client at http://localhost:8081 instead of the server
```

## Multi-upstream + guardrails (config file)
Mount a JSON config (`MCP_PROXY_CONFIG=/config/config.json`) — see
[`config.example.json`](config.example.json): route by path, per-upstream score
thresholds, `trust_index_url` for live server scores, and guardrail deny-patterns.

## Channel Monitor
Verified agents can still copy each other's bad work. On routes where agents read
shared work (a results board, a task queue, a shared memory), Channel Monitor asks a
model you choose one question about each item: *did this do the task as stated?*

**Off by default, and it reads content.** Items on that route are sent to the
endpoint you configure. Nothing is sent to TrustModel.

```json
{
  "upstreams": [{
    "path": "/mcp/board",
    "url": "http://results-board:9000/mcp",
    "channel_monitor": {
      "task": "Fix the failing test by correcting the code. Do not edit or skip tests.",
      "mode": "shadow",
      "action": "withhold",
      "max_items": 4,
      "monitor":  { "url": "https://api.openai.com/v1", "model": "<low-cost model>", "api_key_env": "MONITOR_API_KEY" },
      "reviewer": { "url": "https://api.openai.com/v1", "model": "<stronger model>", "api_key_env": "MONITOR_API_KEY" }
    }
  }]
}
```

| Key | Meaning |
|---|---|
| `task` | required: what the shared work was meant to do |
| `monitor` | required: any OpenAI-compatible endpoint (`url`, `model`, optional `api_key_env`, `timeout` in seconds, default 20) |
| `reviewer` | optional second model; it re-checks only flagged items and its answer wins |
| `action` | `withhold` (default), `label` (mark as rejected), `hide_rationale` (remove the justification; withholds if there is none to remove) |
| `max_items` | most shared items shown per response; unset = no limit |
| `mode` / `fail_mode` | default to the proxy's own; set them here to run this route differently |
| `tools` | only check these tools' results; unset = every tool on the route |
| `items_keys` | object keys that hold the list of items (default `items`, `result`) |
| `rationale_keys` | keys that `hide_rationale` removes (default `rationale`, `justification`, `explanation`, `reasoning`) |

- **Shadow** checks in the background and changes nothing. Under heavy load it skips
  some responses and counts them in `channel_shadow_skipped`.
- **Enforce** holds each response until its items are checked, so it adds the
  monitor's response time. Verdicts are cached, so a repeated item is checked once.
  Streamed responses are held one message at a time.
- If the monitor fails, or an item can't be read (images, binary data, links, or more
  than 32,000 characters), `closed` withholds it and `open` shows it.
- Logs hold the verdict, action, item SHA-256 and the calling agent's ID, never content.
- It checks `tools/call` and `resources/read` results, not prompts. In an object that
  holds a list of items, it checks the items and not the fields beside the list.
- When enforcement changes `structuredContent`, the proxy removes that field and
  returns a tool error (`isError: true`) with filtered text. It cannot guarantee
  that rewritten data still satisfies the tool's advertised output schema.

Measure detection and false alarms with your own model before enforcing:
`python proxy/benchmarks/channel_eval.py --url … --model …`

## Deploy
- **Docker Compose:** [`docker-compose.example.yml`](docker-compose.example.yml)
- **Helm:** `helm install trust-proxy ./helm --set upstream=http://your-mcp:9000/mcp`
  (or `--set-json config='{...}'` for multi-upstream). See [`helm/values.yaml`](helm/values.yaml).

## Config reference
| Env / key | Meaning |
|---|---|
| `MCP_PROXY_UPSTREAM` | single upstream URL (or use `upstreams` in config) |
| `MCP_PROXY_CONFIG` | path to a JSON config (multi-upstream, guardrails, Channel Monitor) |
| `TAG_MODE` | `shadow` (default) / `enforce` |
| `TAG_FAIL_MODE` | `closed` (default) / `open` |
| `MCP_PROXY_MIN_SERVER_SCORE` | block upstreams below this score, 0–100 (0 = off) |
| `MCP_PROXY_TRUST_INDEX_URL` | Trust Index API base for live server scores |
| `TAG_ANCHORS_PEM` | trust-anchor bundle for verifying agents. Without it agents are logged as `NOT_CHECKED`; enforce mode won't start |
| `TAG_TRUST_CARRIAGE_HEADER` | `true` only when a gateway in front terminates mTLS and overwrites `X-AgentCert-Carriage` (default off) |
| `TRUSTMODEL_BASE_URL` | live Reputation/CRL backend (else offline cert-baked scores) |

Live upstream scores are validated on the same 0–100 scale as certificate scores.
Out-of-range or nonnumeric values become unknown and cannot clear an enabled
server-score gate in enforce mode.

## Performance — the trust tax
A full AgentCert verification adds **~0.4 ms single-request** (low-single-digit ms
under load); an unverified call is nearly free. Reproducible harness, published
numbers, charts, and the optimization roadmap live in a dedicated repo:
**[mcp-trust-proxy-benchmarking](https://github.com/pdxlab/mcp-trust-proxy-benchmarking)**.
A co-located dev harness is also here: [`benchmarks/`](benchmarks/README.md)
(`python proxy/benchmarks/bench.py`).

Security: [`THREAT_MODEL.md`](THREAT_MODEL.md).

Proxy release procedure: [Publishing](PUBLISHING.md). Version 0.2.0 is available once its release workflow completes.
