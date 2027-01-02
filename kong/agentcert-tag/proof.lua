-- Checks that a caller holds its certificate's key, inside Kong.
--
-- The rules are those of core/agentcert_tag/{dpop,httpsig,verify}.py, and
-- tests/vectors holds both to the same answers. X.509 stays in the sidecar.

local cjson = require "cjson.safe"
local pkey = require "resty.openssl.pkey"
local digest = require "resty.openssl.digest"

local _M = {}

local TOKEN = "x-agentcert-token"
local TAG = "agentcert"
local SKEW, DPOP_AGE, SIG_LIFETIME, STAPLED_AGE = 60, 120, 300, 300
local DPOP_ALGS = { EC = { ES256 = true }, OKP = { EdDSA = true, Ed25519 = true } }
local SIG_ALGS = { EC = "ecdsa-p256-sha256", OKP = "ed25519" }

-- Refusals are raised as tables so that one pcall at the edge handles them all.
local function refuse(why) error({ why = why }, 0) end

local function sha256(s)
  return assert(assert(digest.new("sha256")):final(s))
end
_M.sha256 = sha256

function _M.hasher() return assert(digest.new("sha256")) end

local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
_M.hex = hex

local function b64u(s)
  return (ngx.encode_base64(s):gsub("+", "-"):gsub("/", "_"):gsub("=", ""))
end

local function b64_decode(s)
  if not s:find("^[A-Za-z0-9+/]*=?=?$") or #s % 4 ~= 0 then return nil end
  return ngx.decode_base64(s)
end

local function b64u_decode(s)
  if type(s) ~= "string" or not s:find("^[A-Za-z0-9_-]*$") or #s % 4 == 1 then refuse("bad base64url") end
  s = s:gsub("-", "+"):gsub("_", "/")
  return ngx.decode_base64(s .. ("="):rep(-#s % 4)) or refuse("bad base64url")
end

-- URLs ----------------------------------------------------------------------

local function normalize_path(path)
  path = path:gsub("%%(%x%x)", function(h)
    local c = string.char(tonumber(h, 16))
    return c:find("^[A-Za-z0-9._~-]$") and c or "%" .. h:upper()
  end)
  local out, parts = {}, {}
  for part in (path:sub(2) .. "/"):gmatch("([^/]*)/") do parts[#parts + 1] = part end
  for i, part in ipairs(parts) do
    if part == "." or part == ".." then
      if part == ".." then out[#out] = nil end
      if i == #parts then out[#out + 1] = "" end
    else
      out[#out + 1] = part
    end
  end
  return "/" .. table.concat(out, "/")
end

local function split_url(url)
  if type(url) ~= "string" or #url > 8192 or url:find("[%s\\\128-\255]") then refuse("unusable URL") end
  local scheme, authority, rest = url:match("^(%a+)://([^/?#@]+)(.*)$")
  scheme = scheme and scheme:lower()
  if (scheme ~= "http" and scheme ~= "https") or rest:find("#", 1, true) then refuse("unusable URL") end
  local host, port = authority:match("^([%w._-]+):?(%d*)$")
  if not host then host, port = authority:match("^(%[[%x:.]+%]):?(%d*)$") end
  if not host or #port > 5 or (port == "" and authority:sub(-1) == ":") then refuse("unusable URL") end
  port = tonumber(port)
  local origin = scheme .. "://" .. host:lower()
  if port and port ~= (scheme == "http" and 80 or 443) then origin = origin .. ":" .. string.format("%d", port) end
  local path, query = rest:match("^([^?]*)(.*)$")
  return origin, normalize_path(path == "" and "/" or path), query
end
_M.split_url = split_url

-- Signatures ----------------------------------------------------------------

local function load_key(pem)
  return pkey.new(pem) or refuse("unusable certificate key")
end

-- r||s for P-256, or Ed25519: what JOSE and RFC 9421 use.
local function raw_verify(key, signature, message)
  if #signature ~= 64 then return false end
  local k = load_key(key.key_pem)
  if key.key_type == "EC" then
    return k:verify(signature, message, "sha256", nil, { ecdsa_use_raw = true }) == true
  end
  return k:verify(signature, message) == true
end

local function used_once(key, nonce)
  if type(nonce) ~= "string" then refuse("the proof needs a unique ID of 8 to 256 characters") end
  local _, n = nonce:gsub("[^\128-\191]", "")      -- characters, not bytes
  if n < 8 or n > 256 then refuse("the proof needs a unique ID of 8 to 256 characters") end
  return hex(sha256(key.key_thumbprint .. "|" .. nonce))
end

local function one(value)
  if type(value) == "table" then return #value == 1 and value[1] or nil end
  return value
end

local function joined(value)
  if value == nil then return nil end
  local out = {}
  for i, v in ipairs(type(value) == "table" and value or { value }) do
    out[i] = (tostring(v):gsub("^[ \t]+", ""):gsub("[ \t]+$", ""))
  end
  return table.concat(out, ", ")
end

-- DPoP, RFC 9449 ------------------------------------------------------------

local function thumbprint(jwk)
  if type(jwk) ~= "table" then refuse("unsupported JWK") end
  local names = jwk.kty == "EC" and { "crv", "kty", "x", "y" } or jwk.kty == "OKP" and { "crv", "kty", "x" }
  if not names then refuse("unsupported JWK") end
  local out = {}
  for i, n in ipairs(names) do
    if type(jwk[n]) ~= "string" or not jwk[n]:find("^[A-Za-z0-9_-]+$") then refuse("unsupported JWK") end
    out[i] = '"' .. n .. '":"' .. jwk[n] .. '"'
  end
  return b64u(sha256("{" .. table.concat(out, ",") .. "}"))
end

local function object(part)
  local raw = b64u_decode(part)
  local value = raw:find("^%s*{") and cjson.decode(raw)
  if type(value) ~= "table" then refuse("DPoP proof is not a readable JWT") end
  return value
end

local function check_dpop(req, key)
  local sent = one(req.headers.dpop)
  if not sent or #sent > 8192 then refuse("expected exactly one DPoP proof") end
  local h, c, s = sent:match("^%s*([^.%s]*)%.([^.%s]*)%.([^.%s]*)%s*$")
  if not h then refuse("DPoP proof is not a readable JWT") end
  local header, claims, signature = object(h), object(c), b64u_decode(s)

  if header.typ ~= "dpop+jwt" or not DPOP_ALGS[key.key_type][header.alg or ""] or header.crit ~= nil then
    refuse("DPoP proof has the wrong type or algorithm")
  end
  if thumbprint(header.jwk) ~= key.key_thumbprint or header.jwk.d ~= nil then
    refuse("DPoP key is not the certificate's key")
  end
  if not raw_verify(key, signature, h .. "." .. c) then refuse("DPoP signature is invalid") end

  if claims.htm ~= req.method then refuse("DPoP proof is for another method") end
  local origin, path = split_url(claims.htu)
  local seen_origin, seen_path = split_url(req.url)
  if origin ~= seen_origin or path ~= seen_path then refuse("DPoP proof is for another URL") end
  local token = one(req.headers[TOKEN])
  if not token or claims.ath ~= b64u(sha256(token)) then refuse("DPoP proof is for another certificate") end
  local iat = claims.iat
  if type(iat) ~= "number" or not (req.now - iat >= -SKEW and req.now - iat <= DPOP_AGE) then
    refuse("DPoP proof is outside its time window")
  end
  return used_once(key, claims.jti), iat + DPOP_AGE - req.now + 1
end

-- HTTP Message Signatures, RFC 9421 -----------------------------------------

local Reader = {}
Reader.__index = Reader

local function malformed() refuse("signature headers are malformed") end

local function reader(text)
  if not text or text == "" or #text > 8192 then refuse("signature headers are missing or too long") end
  return setmetatable({ text = text, at = 1 }, Reader)
end

function Reader:match(pattern)
  local from, to, a = self.text:find("^" .. pattern, self.at)
  if not from then return nil end
  self.at = to + 1
  return a or self.text:sub(from, to)
end

function Reader:name() return self:match("[a-z*][a-z0-9_.*-]*") or malformed() end

-- Returns value, kind
function Reader:bare()
  local v = self:match('"([^"\\%c\127-\255]*)"')
  if v then return v, "string" end
  v = self:match("(%-?%d+)")
  if v then
    if #(v:gsub("-", "")) > 15 or self.text:find("^%.", self.at) then malformed() end
    return tonumber(v), "integer"
  end
  v = self:match(":([A-Za-z0-9+/=]*):")
  if v then return b64_decode(v) or malformed(), "binary" end
  v = self:match("(%?[01])")
  if v then return v == "?1", "boolean" end
  malformed()
end

function Reader:params()
  local list, values = {}, {}
  while self:match(";") do
    self:match(" *")
    local name = self:name()
    if values[name] ~= nil then refuse("signature headers repeat a parameter") end
    local value, kind = true, "boolean"
    if self:match("=") then value, kind = self:bare() end
    values[name] = { value = value, kind = kind }
    list[#list + 1] = name
  end
  return list, values
end

function Reader:inner_list()
  if not self:match("%(") then malformed() end
  local items = {}
  while true do
    self:match(" *")
    if self:match("%)") then
      local names, values = self:params()
      return { items = items, names = names, values = values }
    end
    if #items > 0 and self.text:sub(self.at - 1, self.at - 1) ~= " " then malformed() end
    local value, kind = self:bare()
    local params = self:params()
    items[#items + 1] = { value = value, kind = kind, plain = #params == 0 }
  end
end

function Reader:binary()
  local value, kind = self:bare()
  if kind ~= "binary" or #self:params() > 0 then malformed() end
  return value
end

function Reader:dictionary(read)
  local out = {}
  while true do
    local name = self:name()
    if out[name] ~= nil or not self:match("=") then malformed() end
    out[name] = read(self)
    self:match("[ \t]*")
    if self.at > #self.text then return out end
    if not self:match(",") then malformed() end
    self:match("[ \t]*")
  end
end

local function has_signature(req)
  local sent = joined(req.headers["signature-input"])
  return sent ~= nil and sent:gsub(" ", ""):find(';tag="' .. TAG .. '"', 1, true) ~= nil
end

local function check_signature(req, key)
  local ours, label
  for name, entry in pairs(reader(joined(req.headers["signature-input"])):dictionary(Reader.inner_list)) do
    if entry.values.tag and entry.values.tag.value == TAG then
      if ours then refuse("expected exactly one agentcert signature") end
      ours, label = entry, name
    end
  end
  if not ours then refuse("expected exactly one agentcert signature") end
  local signature = reader(joined(req.headers.signature)):dictionary(Reader.binary)[label]
  if not signature then refuse("signature is missing") end

  local covered = {}
  if #ours.items > 32 then refuse("a component is repeated") end
  for _, item in ipairs(ours.items) do
    if not item.plain or item.kind ~= "string" or item.value ~= item.value:lower() then
      refuse("unsupported component")
    end
    if covered[item.value] then refuse("a component is repeated") end
    covered[item.value] = true
  end
  for _, name in ipairs({ "@method", "@target-uri", TOKEN }) do
    if not covered[name] then refuse("signature must cover " .. name) end
  end
  if not req.body_empty and not covered["content-digest"] then
    refuse("signature must cover content-digest")
  end
  if not one(req.headers[TOKEN]) then refuse("expected exactly one certificate") end

  local v = {}
  for name, param in pairs(ours.values) do
    if param.kind ~= "string" and param.kind ~= "integer" then refuse("unsupported signature parameter") end
    v[name] = param.value
  end
  if v.keyid ~= key.key_thumbprint then refuse("signature key is not the certificate's key") end
  if v.alg ~= nil and v.alg ~= SIG_ALGS[key.key_type] then refuse("signature has the wrong algorithm") end
  if type(v.created) ~= "number" or type(v.expires) ~= "number" then
    refuse("signature needs created and expires")
  end
  local life = v.expires - v.created
  if life <= 0 or life > SIG_LIFETIME or v.created - req.now > SKEW or req.now > v.expires then
    refuse("signature is outside its time window")
  end

  if covered["content-digest"] then
    local sent = reader(joined(req.headers["content-digest"])):dictionary(Reader.binary)
    if sent["sha-256"] ~= req.body_sha256 then refuse("the body does not match its signed digest") end
  end

  local origin, path, query = split_url(req.url)
  local lines, names, tail = {}, {}, {}
  for i, item in ipairs(ours.items) do
    local name, value = item.value, nil
    if name == "@method" then value = req.method
    elseif name == "@target-uri" then value = origin .. path .. query
    elseif name:sub(1, 1) == "@" then refuse("unsupported component")
    else value = joined(req.headers[name]) or refuse("a signed header is missing") end
    lines[i], names[i] = '"' .. name .. '": ' .. value, '"' .. name .. '"'
  end
  for i, name in ipairs(ours.names) do
    local value = v[name]
    tail[i] = ";" .. name .. "=" .. (type(value) == "number" and string.format("%d", value) or '"' .. value .. '"')
  end
  lines[#lines + 1] = '"@signature-params": (' .. table.concat(names, " ") .. ")" .. table.concat(tail)
  if not raw_verify(key, signature, table.concat(lines, "\n")) then refuse("signature is invalid") end
  return used_once(key, v.nonce), v.expires - req.now + 1
end

-- The older stapled proof: identity and time only ---------------------------

local function check_stapled(req, key)
  local sent = one(req.headers["x-agentcert-proof"])
  local outer = sent and cjson.decode(b64u_decode((sent:gsub("=+$", ""))))
  if type(outer) ~= "table" or type(outer.payload) ~= "string" or type(outer.sig) ~= "string" then
    refuse("missing proof")
  end
  local payload = b64u_decode((outer.payload:gsub("=+$", "")))
  local claims, signature = cjson.decode(payload), b64_decode(outer.sig)
  if type(claims) ~= "table" or not signature then refuse("malformed proof") end
  if type(claims.exp) ~= "number" or not (req.now <= claims.exp) then refuse("proof expired") end
  if type(claims.iat) ~= "number" or not (req.now - claims.iat >= -SKEW and req.now - claims.iat <= STAPLED_AGE) then
    refuse("proof outside freshness window")
  end
  if claims.sub ~= key.agent_id then refuse("proof subject does not match cert identity") end
  local k = load_key(key.key_pem)
  local ok
  if key.key_type == "OKP" then ok = k:verify(signature, payload) else ok = k:verify(signature, payload, "sha256") end
  if ok ~= true then refuse("proof signature invalid") end
end

-- req: method, url, now, headers (lower-case name -> value or list), body_sha256, body_empty
-- key: the sidecar's answer for this certificate
-- accepted: set of proof names
-- Returns kind, one-time key or nil, seconds to remember it; or kind, nil, nil, why
function _M.check(req, key, accepted)
  local kind = "stapled"
  if has_signature(req) then kind = "http-signature" elseif req.headers.dpop then kind = "dpop" end
  if not accepted[kind] then return kind, nil, nil, "no accepted proof" end
  if type(key.agent_id) ~= "string" then return kind, nil, nil, "certificate carries no ans: identity" end
  if kind ~= "stapled" and not key.key_thumbprint then
    return kind, nil, nil, "request proofs need a P-256 or Ed25519 certificate key"
  end
  local check = kind == "http-signature" and check_signature or kind == "dpop" and check_dpop or check_stapled
  local ok, once, ttl = pcall(check, req, key)
  if ok then return kind, once, ttl end
  return kind, nil, nil, type(once) == "table" and once.why or "malformed proof: " .. tostring(once)
end

return _M
