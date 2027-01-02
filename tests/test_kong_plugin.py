"""Run the actual Kong plugin in Lua, with stand-ins for Kong, the sidecar and OpenSSL."""
import hashlib
import json
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "core"), str(ROOT / "tests" / "vectors")]
from agentcert_tag import dpop, httpsig  # noqa: E402
from make import AGENT, Maker, describe  # noqa: E402

lupa = pytest.importorskip("lupa")
ORIGIN = "https://api.example.com"


def _lua_value(lua, value):
    if isinstance(value, dict):
        return lua.table_from({k: _lua_value(lua, v) for k, v in value.items()})
    if isinstance(value, list):
        return lua.table_from([_lua_value(lua, v) for v in value])
    return lua.globals().null if value is None else value


class Kong:
    def __init__(self, certificate, **conf):
        self.certificate, self.calls, self.cache_ttls = certificate, [], []
        self.lua = lua = lupa.LuaRuntime(unpack_returned_tuples=True, encoding="latin-1")
        g = lua.globals()
        lua.execute("""
            null = setmetatable({}, {__tostring = function() return 'userdata: NULL' end})
            state = {headers = {}, upstream = {}, log = {}, used = {}, cache = {}, method = 'POST', uri = '/v1/pay', body = '', now = 0}
            unpack = unpack or table.unpack
        """)
        g.py_decode = lambda s: self._decode(s)
        g.py_sha256 = lambda s: hashlib.sha256(s.encode("latin-1")).digest().decode("latin-1")
        g.py_b64 = lambda s: __import__("base64").b64encode(s.encode("latin-1")).decode()
        g.py_unb64 = self._unb64
        g.py_verify = self._verify
        g.py_sidecar = self._sidecar
        lua.execute("""
            ngx = {md5 = false, null = null, encode_base64 = py_b64, decode_base64 = py_unb64,
                   time = function() return state.now end,
                   var = setmetatable({}, {__index = function(_, k) return k == 'request_uri' and state.uri or nil end}),
                   req = {get_headers = function() return state.headers end, read_body = function() end,
                          get_body_data = function() return state.body end, get_body_file = function() end},
                   shared = {agentcert_used = {safe_add = function(_, key, _, ttl)
                       if state.full then return nil, 'no memory' end
                       if (state.used[key] or 0) > state.now then return nil, 'exists' end
                       state.used[key] = state.now + ttl
                       return true
                   end}}}
            package.preload['cjson.safe'] = function() return {decode = py_decode, encode = function(t) return t.credential end} end
            package.preload['resty.openssl.digest'] = function() return {new = function()
                local data = ''
                return {update = function(_, s) data = data .. s end, final = function(_, s) return py_sha256(data .. (s or '')) end}
            end} end
            package.preload['resty.openssl.pkey'] = function() return {new = function(pem) return {
                verify = function(_, sig, msg, md, pad, opts) return py_verify(pem, sig, msg, md, opts and opts.ecdsa_use_raw) end}
            end} end
            package.preload['resty.http'] = function() return {new = function() return {
                set_timeout = function() end, request_uri = function(_, url, req) return py_sidecar(url, req.body) end}
            end} end
            kong = {
                request = {get_header = function(name) local v = state.headers[name:lower()]; return type(v) == 'table' and v[1] or v end,
                           get_method = function() return state.method end,
                           get_forwarded_scheme = function() return 'https' end,
                           get_forwarded_host = function() return state.headers.host or 'api.example.com' end,
                           get_forwarded_port = function() return 443 end},
                client = {tls = {get_full_client_certificate_chain = function() return state.mtls end}},
                cache = {get = function(_, key, opts, callback, ...)
                    local hit = state.cache[key]
                    if hit and hit.till > state.now then return hit.value end
                    local value, err = callback(...)
                    if err then return nil, err end
                    state.cache[key] = {value = value, till = state.now + opts.ttl}
                    return value
                end},
                ctx = {shared = {}},
                service = {request = {set_header = function(k, v) state.upstream[k] = v end,
                                      clear_header = function(k) state.upstream[k] = nil end}},
                log = {notice = function(s) state.log[#state.log + 1] = s end, err = function() end},
                response = {exit = function(status, body) state.blocked = status; state.message = body.message end},
            }
        """)
        source = (ROOT / "kong/agentcert-tag/proof.lua").read_text("latin-1")
        g.proof_source = source
        lua.execute("package.preload['kong.plugins.agentcert-tag.proof'] = (loadstring or load)(proof_source)")
        self.plugin = lua.execute((ROOT / "kong/agentcert-tag/handler.lua").read_text("latin-1"))
        self.state = g.state
        self.state.now = int(time.time())
        self.conf = {"credential_header": "X-AgentCert-Token", "verify_url": "http://sidecar/verify", "mode": "enforce",
                     "fail_mode": "closed", "cache_ttl": 5, "block_status": 403, "block_on": ["UNVERIFIED", "ERROR", "EXPIRED", "REVOKED"],
                     "accepted_proofs": ["http-signature", "dpop", "stapled"], "public_origin": ORIGIN, **conf}

    def _decode(self, text):
        try:
            return _lua_value(self.lua, json.loads(text))
        except ValueError:
            return None

    @staticmethod
    def _unb64(text):
        try:
            return __import__("base64").b64decode(text, validate=True).decode("latin-1")
        except ValueError:
            return None

    @staticmethod
    def _verify(pem, sig, msg, md, raw):
        key = serialization.load_pem_public_key(pem.encode())
        sig, msg = sig.encode("latin-1"), msg.encode("latin-1")
        if raw or md is None:
            return dpop.raw_verify(key, sig, msg)
        try:
            args = (ec.ECDSA(hashes.SHA256()),) if isinstance(key, ec.EllipticCurvePublicKey) else (padding.PKCS1v15(), hashes.SHA256())
            key.verify(sig, msg, *args)
            return True
        except Exception:
            return False

    def _sidecar(self, url, credential):
        self.calls.append((url, credential))
        if self.certificate is None:
            return None, "connection refused"
        return self.lua.table_from({"status": 200, "body": json.dumps(self.certificate)})

    def send(self, headers, *, method="POST", uri="/v1/pay", body=b""):
        s = self.state
        s.headers = self.lua.table_from({k.lower(): _lua_value(self.lua, v) for k, v in headers.items()})
        s.method, s.uri, s.body, s.blocked, s.message = method, uri, body.decode("latin-1"), None, None
        s.upstream = self.lua.table_from({k: v for k, v in headers.items() if k.startswith("X-AgentCert-")})
        self.plugin.access(self.plugin, _lua_value(self.lua, {k: v for k, v in self.conf.items() if v is not None}))
        return s.blocked or 200, dict(s.upstream), self.lua.globals().kong.ctx.shared.agentcert


@pytest.fixture(scope="module")
def agent():
    return Maker(ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1()))


def _certificate(agent, **change):
    return {"verification_status": "VERIFIED", "cert_valid": True, "detail": "ok", "not_after": int(time.time()) + 3600,
            "trust_score": {"value": 87, "tier": "Trusted", "source": "live"}, **describe(agent.key), **change}


def _dpop(agent, now=None, url=ORIGIN + "/v1/pay", method="POST"):
    return {"X-AgentCert-Token": agent.token,
            "DPoP": dpop.build(agent.key, method, url, agent.token, now=int(now or time.time()))}


def test_proof_is_checked_in_kong_and_the_sidecar_is_asked_once(agent):
    kong = Kong(_certificate(agent))
    for _ in range(5):
        status, upstream, _ = kong.send(_dpop(agent))
        assert status == 200
    assert len(kong.calls) == 1 and kong.calls[0][0] == "http://sidecar/v1/certificate"
    assert upstream["X-AgentCert-Status"] == "VERIFIED" and upstream["X-AgentCert-Score"] == "87"
    assert upstream["X-AgentCert-Agent-Id"] == AGENT and upstream["X-AgentCert-Proof-Type"] == "dpop"


def test_routes_with_different_sidecars_do_not_share_answers(agent):
    kong = Kong(_certificate(agent))
    assert kong.send(_dpop(agent))[0] == 200
    kong.conf["verify_url"] = "http://stricter/verify"
    kong.certificate = {"verification_status": "UNVERIFIED", "detail": "other CA"}
    assert kong.send(_dpop(agent))[0] == 403


def test_a_proof_works_once(agent):
    kong, headers = Kong(_certificate(agent)), _dpop(agent)
    assert kong.send(headers)[0] == 200
    status, _, result = kong.send(headers)
    assert status == 403 and result.detail == "proof was already used"


def test_a_proof_does_not_work_elsewhere(agent):
    kong = Kong(_certificate(agent))
    assert kong.send(_dpop(agent), uri="/v1/refund")[0] == 403
    assert kong.send(_dpop(agent), method="DELETE")[0] == 403


def test_signed_body_and_query(agent):
    kong = Kong(_certificate(agent), accepted_proofs=["http-signature"])

    def signed():
        return {"X-AgentCert-Token": agent.token,
                **httpsig.build(agent.key, "POST", ORIGIN + "/v1/pay?to=alice", agent.token, b"10", now=int(time.time()))}
    assert kong.send(signed(), uri="/v1/pay?to=alice", body=b"10")[0] == 200
    assert kong.send(signed(), uri="/v1/pay?to=alice", body=b"99")[0] == 403
    assert kong.send(signed(), uri="/v1/pay?to=mallory", body=b"10")[0] == 403
    assert kong.send(_dpop(agent))[0] == 403         # not an accepted proof here


def test_configured_origin_beats_the_host_header(agent):
    headers = {**_dpop(agent, url="https://other.example.com/v1/pay"), "Host": "other.example.com"}
    assert Kong(_certificate(agent)).send(headers)[0] == 403
    assert Kong(_certificate(agent), public_origin=None).send(headers)[0] == 200


def test_cached_certificate_cannot_outlive_its_dates_or_the_ttl(agent):
    kong = Kong(_certificate(agent, not_after=int(time.time()) + 2))
    assert kong.send(_dpop(agent))[0] == 200
    kong.state.now += 3
    status, _, result = kong.send(_dpop(agent, now=kong.state.now))
    assert status == 403 and result.verification_status == "EXPIRED"
    kong.certificate = {"verification_status": "REVOKED", "detail": "cert is revoked", "agent_id": AGENT}
    kong.state.now += 3
    assert kong.send(_dpop(agent, now=kong.state.now))[2].verification_status == "REVOKED"


def test_sidecar_trouble_is_an_error_and_is_not_cached(agent):
    for answer in (None, {"verification_status": "ERROR", "detail": "backend"}):
        kong = Kong(answer)
        status, _, result = kong.send(_dpop(agent))
        assert status == 403 and result.verification_status == "ERROR"
        kong.certificate = _certificate(agent)
        assert kong.send(_dpop(agent))[0] == 200


def test_full_or_missing_memory_refuses_instead_of_allowing_replay(agent):
    kong = Kong(_certificate(agent))
    kong.state.full = True
    status, _, result = kong.send(_dpop(agent))
    assert status == 403 and result.verification_status == "ERROR"
    kong = Kong(_certificate(agent))
    kong.lua.execute("ngx.shared = {}")
    assert kong.send(_dpop(agent))[2].verification_status == "ERROR"


@pytest.mark.parametrize("score, status", [(87, 200), (75, 200), (74, 403), (0, 403), (None, 403)])
def test_min_score(agent, score, status):
    kong = Kong(_certificate(agent, trust_score={"value": score, "tier": "?"}), min_score=75)
    assert kong.send(_dpop(agent))[0] == status
    kong.conf["mode"] = "shadow"
    assert kong.send(_dpop(agent))[0] == 200


def test_callers_own_headers_never_reach_the_upstream(agent):
    forged = {"X-AgentCert-Score": "100", "X-AgentCert-Agent-Id": "ans:me", "X-AgentCert-Proof-Type": "mtls"}
    _, upstream, _ = Kong(_certificate(agent), mode="shadow").send(forged)
    assert upstream == {"X-AgentCert-Status": "UNVERIFIED", "X-AgentCert-Tier": "Unknown"}


def test_stapled_proof_still_works_unless_switched_off(agent):
    import base64
    from agentcert_tag import build_assertion
    staple = base64.urlsafe_b64encode(json.dumps(build_assertion(agent.key, AGENT)).encode()).decode()
    headers = {"X-AgentCert-Token": agent.token, "X-AgentCert-Proof": staple}
    assert Kong(_certificate(agent)).send(headers)[0] == 200
    assert Kong(_certificate(agent), accepted_proofs=["dpop"]).send(headers)[0] == 403
    assert Kong(_certificate(agent)).send({"X-AgentCert-Token": agent.token})[0] == 403


def test_rsa_certificates_keep_working_with_the_stapled_proof(agent):
    import base64
    from agentcert_tag import build_assertion
    key = rsa.generate_private_key(65537, 2048)
    pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    cert = _certificate(agent, key_pem=pem.decode())
    del cert["key_type"], cert["key_thumbprint"]
    staple = base64.urlsafe_b64encode(json.dumps(build_assertion(key, AGENT)).encode()).decode()
    assert Kong(cert).send({"X-AgentCert-Token": "rsa", "X-AgentCert-Proof": staple})[0] == 200
    assert Kong(cert).send(_dpop(agent))[0] == 403


def test_mtls_needs_no_proof(agent):
    kong = Kong(_certificate(agent), use_mtls_client_cert=True)
    kong.state.mtls = "client-cert"
    status, upstream, _ = kong.send({})
    assert status == 200 and upstream["X-AgentCert-Proof-Type"] == "mtls"


def test_shared_vectors_in_the_plugin_code():
    for group in json.loads((ROOT / "tests/vectors/request_proofs.json").read_text()):
        kong = Kong(None)
        check = kong.lua.eval("function(req, key) return require('kong.plugins.agentcert-tag.proof').check("
                              "req, key, {['http-signature'] = true, dpop = true, stapled = true}) end")
        for case in group["cases"]:
            body = case["body"].encode("latin-1")
            req = _lua_value(kong.lua, {**{k: case[k] for k in ("method", "url", "now", "headers")},
                                        "body_sha256": hashlib.sha256(body).digest().decode("latin-1"), "body_empty": not body})
            answer = check(req, _lua_value(kong.lua, group["key"]))
            kind, why = (answer[0], answer[3] if len(answer) > 3 else None) if isinstance(answer, tuple) else (answer, None)
            assert (why is None, kind) == (case["expect"]["ok"], case["expect"]["kind"]), (case["name"], why)
