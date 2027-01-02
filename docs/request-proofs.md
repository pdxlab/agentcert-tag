# Proofs tied to one request

A certificate is public, so an agent must also show that it holds the certificate's
private key. TAG accepts three proofs. If the caller sends more than one, the first in
this table is checked, and the others are not a second chance.

| Proof | Covers | Used once | Send |
|---|---|---|---|
| `http-signature` ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) | method, URL with query, body, any header you add | yes | `Signature-Input`, `Signature`, `Content-Digest` |
| `dpop` ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) | method, URL without query | yes | `DPoP` |
| `stapled` | identity and time | **no**: it can be replayed until it expires | `X-AgentCert-Proof` |

All are accepted by default so that existing agents keep working. Turn `stapled` off as
soon as yours send one of the others: `accepted_proofs` in Kong, `TAG_ACCEPTED_PROOFS`
in the sidecar and the MCP proxy.

## Sign from Python

```python
from agentcert_tag import AgentSigner
signer = AgentSigner(cert_pem, private_key)            # scheme="dpop" for DPoP
requests.post(url, json=data, auth=signer)             # or httpx.post(..., auth=signer)
```

For another client: `signer.headers("POST", url, body)`. Make new headers for a retry.
`AgentSigner(..., renew=f)` calls `f()` for a new certificate and key when a third of the
lifetime is left.

## The rules, for other languages

Keys are P-256 (ES256) or Ed25519. Signatures are `r||s` for P-256.
[`tests/vectors`](../tests/vectors/) has cases with the expected answers.

**DPoP.** RFC 9449 ties a proof to an OAuth access token. Here the AgentCert takes the
token's place, which is our own use of the format:

- `jwk` is the certificate's public key.
- `ath` is the base64url SHA-256 of the exact `X-AgentCert-Token` value.
- `htm`, `htu`, `iat` and `jti` as in the RFC. `iat` may be 120 s old or 60 s ahead.

**HTTP Message Signatures.** One signature with `tag="agentcert"`:

- Covers `"@method"`, `"@target-uri"`, `"x-agentcert-token"`, and `"content-digest"`
  (RFC 9530, `sha-256`) when there is a body. More headers are fine. Component
  parameters and other `@` components are not supported.
- Carries `created`, `expires` (at most 300 s later), `nonce`, and `keyid`, the RFC 7638
  thumbprint of the certificate's key.
- Signatures with other tags, such as Web Bot Auth, are ignored.

## What you have to set up

- **The public origin.** A proof names its URL. Set `public_origin` (Kong) or
  `TAG_PUBLIC_ORIGIN` (MCP proxy) to the one callers use. Without it the gateway compares
  the proof with the `Host` the caller sent, so a proof captured at one service could be
  sent to another that accepts any host.
- **Memory for one-time use in Kong:** `KONG_NGINX_HTTP_LUA_SHARED_DICT="agentcert_used 10m"`.
  Without it these proofs are refused.
- **Several gateways:** one-time use holds per Kong node or sidecar process. To share it,
  point them at one Redis: `replay_redis_host` in Kong, `TAG_REPLAY_REDIS_URL` elsewhere.
- **Clocks** within a minute of each other.

When the one-time memory is full or Redis is down, the verdict is `ERROR`, never a pass.

## Limits

- DPoP does not cover the query or the body. Use `http-signature` when they matter.
- Nobody covers the response.
- A stolen private key is not stopped by any of this. Revoke the certificate, and keep
  lifetimes short (`TAG_MAX_CERT_LIFETIME_S` refuses long ones).
- To check a body, Kong reads all of it first. Streamed uploads lose their streaming.
- Tested over HTTP/1.1. HTTP/2 requests with no `Content-Length` may be refused when they
  use `http-signature`.
- The sidecar's `ext_authz` endpoint (Envoy and others) takes only `stapled` or mTLS so
  far: it does not see the original URL in one standard form.
