# MCP Trust Proxy — threat model (TRUS-2042)

The proxy is a data-path trust boundary. Threats and mitigations:

| Threat | Mitigation |
|---|---|
| **Public-cert replay** — attacker presents a victim's public AgentCert | Header carriage requires a **proof-of-possession** (leaf-signed stapled assertion); mTLS carriage is believed only with `TAG_TRUST_CARRIAGE_HEADER=true`, for a gateway that terminates mTLS and overwrites the header. |
| **Revoked/expired cert still accepted** | Bounded-staleness revocation cache; expiry enforced before chain build; SLA must be ≤ issuance revocation propagation. |
| **Backend unreachable → fail open** | `fail_mode=closed` turns an unreachable reputation/CRL backend into ERROR (blocked in enforce). |
| **Rug-pull** — upstream silently changes tool defs after approval | Tool-def pinning + drift detection on `tools/list`. |
| **Data exfiltration / injection via tool args** | Guardrail deny-patterns on tool arguments (shadow → enforce). |
| **Bad work spreading between verified agents** | Opt-in Channel Monitor withholds, labels or limits shared work (shadow → enforce). A model makes the call, so expect some misses and false alarms. |
| **Shared item that tries to talk the monitor into approving it** | The item is sent as quoted data, separate from the instructions, and only a strict true/false reply counts. This lowers the risk; it does not remove it. |
| **Content sent to the monitor model** | Off by default, set per route, to an endpoint the operator chooses. Content is never logged. |
| **Upstream spoof / MITM** | Deploy proxy↔upstream over mTLS or a private network; pin the anchor bundle. |
| **Latency DoS** — slow upstream stalls the proxy | Per-request timeouts (30s buffered / 120s stream); threaded server. |
| **Untrusted upstream server** | Server-trust gate (TrustScore threshold from config or Trust Index). |

Residual / operator responsibilities: TLS between proxy and upstream; anchor-bundle
provenance; enforce-mode rollout after a shadow-mode soak. Pre-GA review pending.
