rockspec_format = "3.0"
package = "kong-plugin-agentcert-tag"
version = "0.2.0-1"
source = {
  url = "git+https://github.com/pdxlab/agentcert-tag.git",
  tag = "kong-v0.2.0",
}
description = {
  summary = "TAG — verify TrustModel AgentCert + TrustScore in Kong",
  detailed = [[
    A drop-in Kong plugin that turns Kong into a verifier of an agent's AgentCert
    (X.509) + TrustScore. Shadow mode by default (decides + logs, blocks nothing);
    exposes kong.ctx.shared.trustscore / kong.ctx.shared.agentcert for Kong's own
    policy rules. Does NOT replace Kong's policy engine.
  ]],
  homepage = "https://trustmodel.ai/verify",
  issues_url = "https://github.com/pdxlab/agentcert-tag/issues",
  maintainer = "TrustModel <support@trustmodel.ai>",
  license = "MIT",
  labels = { "kong-plugin", "kong", "agentcert", "trustscore", "mtls", "verification", "security" },
}
dependencies = {
  "lua >= 5.1",
}
build = {
  type = "builtin",
  modules = {
    ["kong.plugins.agentcert-tag.handler"] = "kong/agentcert-tag/handler.lua",
    ["kong.plugins.agentcert-tag.proof"] = "kong/agentcert-tag/proof.lua",
    ["kong.plugins.agentcert-tag.schema"] = "kong/agentcert-tag/schema.lua",
  },
}
