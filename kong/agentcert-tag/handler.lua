-- TAG — Trusted Agent Gateway (Kong plugin handler).
--
-- Turns Kong into a verifier of TrustModel AgentCert + TrustScore. It does NOT
-- replace Kong's policy engine (FR-14): it verifies the credential, exposes the
-- result at `kong.ctx.shared.trustscore` / `kong.ctx.shared.agentcert` for
-- Kong's native policy rules, sets upstream headers, and logs the decision.
--
-- Default mode is SHADOW: it decides and logs but blocks nothing — the single
-- biggest adoption lever (impl-guide §3). ENFORCE only blocks the verdicts the
-- customer explicitly listed in config.block_on.

local http = require "resty.http"
local cjson = require "cjson.safe"
local proof = require "kong.plugins.agentcert-tag.proof"

local AgentCertTAG = {
  PRIORITY = 1000,   -- run after auth, before upstream
  VERSION  = "0.2.0",
}

local function extract_credential(conf)
  if conf.use_mtls_client_cert then
    local cert = kong.client.tls and kong.client.tls.get_full_client_certificate_chain
      and kong.client.tls.get_full_client_certificate_chain()
    if cert then
      return cert, "mtls"
    end
  end
  local token = kong.request.get_header(conf.credential_header)
  if token then
    return token, "header"
  end
  return nil, nil
end

-- Ask the sidecar about the certificate: chain, dates, revocation and score. The
-- answer is the same for every request, so it is cached for cache_ttl. Whether THIS
-- caller holds the key is checked on every request, below, without leaving Kong.
local function check_certificate(conf, credential)
  local httpc = http.new()
  httpc:set_timeout(250)  -- NFR-1 cache-miss budget
  local headers = { ["Content-Type"] = "application/json" }
  if conf.api_key then
    headers["Authorization"] = "Bearer " .. conf.api_key
  end
  local url = conf.verify_url:gsub("/verify/?$", "/v1/certificate")
  local res, err = httpc:request_uri(url, {
    method = "POST",
    headers = headers,
    body = cjson.encode({ credential = credential }),
  })
  if not res or res.status ~= 200 then
    return nil, err or ("verify http " .. tostring(res and res.status))
  end
  local result = cjson.decode(res.body)
  if type(result) ~= "table" or result.verification_status == "ERROR" then
    return nil, "sidecar: " .. tostring(result and result.detail or "unreadable answer")  -- never cached
  end
  return result
end

-- SHA-256 of the body, read from disk when nginx spooled it there.
local function hash_body()
  local ok = pcall(ngx.req.read_body)
  if not ok then return nil, false end
  local data = ngx.req.get_body_data()
  if data then return proof.sha256(data), data == "" end
  local path = ngx.req.get_body_file()
  if not path then return proof.sha256(""), true end
  local file = io.open(path, "rb")
  if not file then return nil, false end
  local hash = proof.hasher()
  while true do
    local chunk = file:read(65536)
    if not chunk then break end
    hash:update(chunk)
  end
  file:close()
  return hash:final(), false
end

local function current_request(conf, credential)
  local headers = ngx.req.get_headers(1000)
  local url = ngx.var.request_uri:gsub("^%a+://[^/?#]*", "")
  local origin = conf.public_origin
  if not origin then
    origin = kong.request.get_forwarded_scheme() .. "://" .. kong.request.get_forwarded_host()
      .. ":" .. kong.request.get_forwarded_port()
  end
  local req = {
    method = kong.request.get_method(), url = origin:gsub("/$", "") .. url, now = ngx.time(),
    headers = setmetatable({ ["x-agentcert-token"] = headers[conf.credential_header] or credential },
      { __index = headers }),
  }
  if headers["signature-input"] then
    req.body_sha256, req.body_empty = hash_body()
  end
  return req
end

-- True the first time a proof is seen. nil and a reason when that cannot be known.
local function first_use(conf, key, ttl)
  local used = ngx.shared.agentcert_used
  if not used then
    return nil, "no memory for one-time proofs: set KONG_NGINX_HTTP_LUA_SHARED_DICT='agentcert_used 10m'"
  end
  ttl = math.ceil(ttl)
  local ok, err = used:safe_add(key, true, ttl)     -- safe: full means refuse, never forget
  if not ok then
    if err == "exists" then return false end
    return nil, "one-time proof memory: " .. tostring(err)
  end
  if not conf.replay_redis_host then return true end

  local red = require("resty.redis"):new()
  red:set_timeouts(250, 250, 250)
  ok, err = red:connect(conf.replay_redis_host, conf.replay_redis_port,
    { ssl = conf.replay_redis_ssl, ssl_verify = conf.replay_redis_ssl, server_name = conf.replay_redis_host })
  if ok and conf.replay_redis_password and red:get_reused_times() == 0 then
    ok, err = red:auth(conf.replay_redis_password)
  end
  local res
  if ok then res, err = red:set("agentcert:used:" .. key, 1, "EX", ttl, "NX") end
  if not res then return nil, "redis: " .. tostring(err) end
  red:set_keepalive(60000, 32)
  return res ~= ngx.null
end

local UNKNOWN = { tier = "Unknown" }

local function verdict(status, detail, cert, kind)
  return { verification_status = status, detail = detail, trust_score = UNKNOWN, proof = kind,
           cert_valid = cert and cert.cert_valid or false, agent_id = cert and cert.agent_id or nil }
end

local function decide(conf, credential, carriage)
  if not credential then
    -- FR-3: never crash the pipeline on a missing credential.
    return verdict("UNVERIFIED", "no credential presented")
  end
  local cert, err = kong.cache:get("agentcert:" .. proof.hex(proof.sha256(conf.verify_url .. "|" .. credential)),
    { ttl = conf.cache_ttl }, check_certificate, conf, credential)
  if err or not cert then
    -- Backend unreachable: apply fail policy (NFR-2).
    if conf.fail_mode == "closed" then
      return verdict("ERROR", "verify backend unreachable (fail-closed): " .. tostring(err))
    end
    return verdict("UNVERIFIED", "verify backend unreachable (fail-open): " .. tostring(err))
  end
  if type(cert.agent_id) ~= "string" then cert = setmetatable({ agent_id = false }, { __index = cert }) end
  if cert.verification_status ~= "VERIFIED" then
    return verdict(cert.verification_status, cert.detail, cert)
  end
  if ngx.time() > cert.not_after then
    return verdict("EXPIRED", "outside validity window", cert)
  end

  local kind = "mtls"                     -- the TLS handshake proved possession
  if carriage ~= "mtls" then
    local accepted = {}
    for _, name in ipairs(conf.accepted_proofs) do accepted[name] = true end
    local once, ttl, why
    kind, once, ttl, why = proof.check(current_request(conf, credential), cert, accepted)
    if why then return verdict("UNVERIFIED", why, cert, kind) end
    if once then
      local first, problem = first_use(conf, once, ttl)
      if first == nil then
        kong.log.err("[agentcert-tag] ", problem)
        return verdict("ERROR", problem, cert, kind)
      end
      if not first then return verdict("UNVERIFIED", "proof was already used", cert, kind) end
    end
  end

  local ts = cert.trust_score or UNKNOWN
  return { verification_status = "VERIFIED", detail = "ok", cert_valid = true, agent_id = cert.agent_id,
           cert_expiry = cert.cert_expiry, attestation = cert.attestation, proof = kind,
           -- a JSON null decodes to userdata, not nil
           trust_score = { value = type(ts.value) == "number" and ts.value or nil, tier = ts.tier,
                           source = ts.source, evidence = ts.evidence } }
end

local function set_or_clear(name, value)
  -- Clearing matters: a caller can send these headers itself.
  if value then
    kong.service.request.set_header(name, tostring(value))
  else
    kong.service.request.clear_header(name)
  end
end

function AgentCertTAG:access(conf)
  local credential, carriage = extract_credential(conf)
  local result = decide(conf, credential, carriage)
  local ts = result.trust_score
  local agent_id = result.agent_id or nil
  local verified = result.verification_status == "VERIFIED"

  -- FR-13: expose the result to Kong's native policy engine + downstream.
  kong.ctx.shared.agentcert = result
  kong.ctx.shared.trustscore = ts.value
  kong.service.request.set_header("X-AgentCert-Status", result.verification_status)
  kong.service.request.set_header("X-AgentCert-Tier", ts.tier or "Unknown")
  set_or_clear("X-AgentCert-Score", ts.value)
  set_or_clear("X-AgentCert-Agent-Id", verified and agent_id)
  set_or_clear("X-AgentCert-Proof-Type", verified and result.proof)

  -- The "aha moment" log line (impl-guide §6.5) — metadata only, no payload (FR-16).
  kong.log.notice(string.format(
    "[agentcert-tag] mode=%s agent=%s status=%s score=%s tier=%s proof=%s detail=%s",
    conf.mode, tostring(agent_id), result.verification_status,
    tostring(ts.value), tostring(ts.tier), tostring(result.proof), tostring(result.detail)))

  -- SHADOW mode never blocks. ENFORCE blocks only customer-listed verdicts.
  if conf.mode == "enforce" and conf.block_on then
    for _, status in ipairs(conf.block_on) do
      if result.verification_status == status then
        return kong.response.exit(conf.block_status, {
          message = "AgentCert verification: " .. status,
          agent_id = agent_id,
          trust_score = ts.value,
        })
      end
    end
  end
  if conf.mode == "enforce" and conf.min_score and (ts.value or -1) < conf.min_score then
    return kong.response.exit(conf.block_status, {
      message = "AgentCert TrustScore is below the minimum of " .. conf.min_score,
      agent_id = agent_id,
      trust_score = ts.value,
    })
  end
end

return AgentCertTAG
