# How fast a revoked agent is stopped

The sidecar and the MCP proxy fetch a signed revocation list (an X.509 CRL) in the
background and look certificates up in memory. No request waits for it.

| Delay | Default | Setting |
|---|---|---|
| Next fetch of the list | up to 10 s | `TAG_CRL_REFRESH_S` |
| Kong reuses the sidecar's answer | up to 5 s | `cache_ttl` in the plugin |

So with Kong a revoked agent is stopped within about 15 seconds, and sooner with lower
settings. `/healthz` on the sidecar shows `revocation_list_age_s`.

The list must be signed by the CA that issued the certificate. Unsigned, partial, future
and older lists are ignored.

**When the list can't be fetched,** the last one counts until it is 5 minutes old. Then
the sidecar asks about the single certificate, and if that fails too, `fail_mode` decides
(`closed` by default). Someone who can cut the gateway off from the CA can therefore
delay a revocation by up to 5 minutes.

**When the backend has no list,** the sidecar asks about each certificate and caches the
answer for up to 5 minutes, as before.

Short-lived certificates bound the damage without any of this: see `renew` and
`TAG_MAX_CERT_LIFETIME_S` in [request proofs](request-proofs.md).
