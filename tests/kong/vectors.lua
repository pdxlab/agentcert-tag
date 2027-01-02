-- Runs the request-proof vectors through the plugin's own code with real OpenSSL.
--   resty -I <dir holding kong/plugins/agentcert-tag> tests/kong/vectors.lua vectors.json
local cjson = require "cjson.safe"
local proof = require "kong.plugins.agentcert-tag.proof"

local accepted = { ["http-signature"] = true, dpop = true, stapled = true }
local ran, passed, wrong = 0, 0, 0
for _, group in ipairs(cjson.decode(io.open(arg[1]):read("*a"))) do
  for _, case in ipairs(group.cases) do
    local kind, _, _, why = proof.check({
      method = case.method, url = case.url, now = case.now, headers = case.headers,
      body_sha256 = proof.sha256(case.body), body_empty = case.body == "",
    }, group.key, accepted)
    ran = ran + 1
    if not why then passed = passed + 1 end
    if (why == nil) ~= case.expect.ok or kind ~= case.expect.kind or (why and why:find("^malformed proof:")) then
      wrong = wrong + 1
      print(("MISMATCH %s: Kong %s %s, Python %s %s"):format(case.name, kind, why or "ok", case.expect.kind, case.expect.why))
    end
  end
end
print(("%d cases, %d accepted, %d mismatches"):format(ran, passed, wrong))
os.exit(wrong == 0 and ran > 0 and 0 or 1)
