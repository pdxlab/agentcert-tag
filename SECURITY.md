# Security policy

TAG decides which agents get through a gateway, so a bug here can be an
authentication bypass. Please report one privately.

**Email security@trustmodel.ai.** Don't open a public issue or pull request first.

Tell us which component and version, what an attacker can do, and how to reproduce it.

## In scope

- Getting `VERIFIED` without a valid certificate and its private key
- Getting past revocation, expiry or a minimum score
- Flagged work reaching the next agent when Channel Monitor is enforcing. A wrong
  verdict from the model you chose is a quality problem, so an ordinary issue is fine.
- Content, keys or proofs appearing in logs

Fixes are made on the latest release. Known limits are in
[`proxy/THREAT_MODEL.md`](proxy/THREAT_MODEL.md).
