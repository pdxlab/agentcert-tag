-- Kong plugin config schema for TAG (TrustModel AgentCert verification).
-- Config lives in Kong's native format (kong.yml) — no proprietary DSL (FR/impl-guide §2).
local typedefs = require "kong.db.schema.typedefs"

return {
  name = "agentcert-tag",
  fields = {
    { consumer = typedefs.no_consumer },
    { protocols = typedefs.protocols_http },
    { config = {
        type = "record",
        fields = {
          -- Where TAG's verify core is reached (sidecar or hosted sandbox).
          { verify_url = { type = "string", required = true,
              default = "http://agentcert-tag-sidecar:8080/verify" } },
          { api_key = { type = "string", required = false, referenceable = true } },

          -- Install default is SHADOW: decide + log, enforce nothing (impl-guide §3,§6).
          { mode = { type = "string", default = "shadow",
              one_of = { "shadow", "enforce" } } },

          -- Credential carriage (FR-1): header token and/or mTLS client cert.
          { credential_header = { type = "string", default = "X-AgentCert-Token" } },
          { use_mtls_client_cert = { type = "boolean", default = false } },

          -- Which proofs of possession to accept with a header-carried certificate.
          -- "stapled" can be replayed until it expires: leave it out once your agents
          -- send one of the other two.
          { accepted_proofs = { type = "array", required = true, len_min = 1,
              elements = { type = "string", one_of = { "http-signature", "dpop", "stapled" } },
              default = { "http-signature", "dpop", "stapled" } } },
          -- The origin callers use, e.g. https://api.example.com. Signed requests name
          -- their URL. Without this, Kong compares it with the Host the caller sent.
          { public_origin = { type = "string", match = "^https?://[^/?#]+$" } },
          -- One-time use holds per Kong node. Point nodes at one Redis to share it.
          { replay_redis_host = typedefs.host },
          { replay_redis_port = typedefs.port({ default = 6379 }) },
          { replay_redis_password = { type = "string", referenceable = true, encrypted = true } },
          { replay_redis_ssl = { type = "boolean", required = true, default = false } },

          -- How long Kong reuses the sidecar's answer about a certificate (chain,
          -- revocation, score), in seconds. Revocation can lag by this much. Proofs
          -- are checked on every request and never cached.
          { cache_ttl = { type = "number", default = 5, gt = 0 } },

          -- Backend-unreachable policy (NFR-2). Default closed for regulated env.
          { fail_mode = { type = "string", default = "closed",
              one_of = { "open", "closed" } } },

          -- In ENFORCE mode, the customer's own policy: which verdicts to block.
          -- TAG never blocks in shadow mode and never invents a policy (FR-14) —
          -- this list is the customer's explicit choice.
          { block_on = { type = "array", elements = { type = "string" },
              default = {} } },
          -- ENFORCE only: also block a TrustScore below this, or no score at all.
          { min_score = { type = "number", between = { 0, 100 } } },
          { block_status = { type = "number", default = 403 } },
        },
      },
    },
  },
}
