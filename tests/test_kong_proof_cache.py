"""Run the actual Kong handler in Lua with stand-in Kong and sidecar APIs."""
from pathlib import Path

from lupa import LuaRuntime


def _plugin():
    lua = LuaRuntime(unpack_returned_tuples=True)
    lua.execute('''
        state = {now = 0, exp = 120, calls = 0, cache_calls = 0, cache = {},
                 headers = {['X-AgentCert-Token'] = 'public-cert',
                            ['X-AgentCert-Proof'] = 'signed-proof'}}
        ngx = {md5 = function(s) return s end}
        package.preload['cjson.safe'] = function()
            return {encode = function(t) return t end, decode = function(t) return t end}
        end
        package.preload['resty.http'] = function()
            return {new = function() return {
                set_timeout = function() end,
                request_uri = function(self, url, req)
                    state.calls = state.calls + 1
                    if state.down then return nil, 'offline' end
                    local valid = req.body.carriage == 'mtls' or
                        (req.body.proof == 'signed-proof' and state.now < state.exp)
                    return {status = 200, body = {
                        verification_status = valid and 'VERIFIED' or 'UNVERIFIED',
                        trust_score = {value = 87, tier = 'Trusted'}}}
                end
            } end}
        end
        kong = {
            request = {get_header = function(name) return state.headers[name] end},
            client = {tls = {get_full_client_certificate_chain = function() return 'mtls-cert' end}},
            cache = {get = function(self, key, opts, callback, ...)
                state.cache_calls = state.cache_calls + 1
                if not state.cache[key] then state.cache[key] = callback(...) end
                return state.cache[key]
            end},
            ctx = {shared = {}},
            service = {request = {
                set_header = function(k, v) state.headers[k] = v end,
                clear_header = function(k) state.headers[k] = nil end}},
            log = {notice = function() end},
            response = {exit = function(status, body) state.blocked = status end}
        }
        conf = {credential_header = 'X-AgentCert-Token', verify_url = 'http://sidecar/verify',
                mode = 'enforce', fail_mode = 'closed', cache_ttl = 300, block_status = 403,
                block_on = {'UNVERIFIED', 'ERROR'}}
    ''')
    source = Path(__file__).resolve().parents[1] / 'kong/agentcert-tag/handler.lua'
    plugin = lua.execute(source.read_text())
    return lua, plugin, lua.globals().state, lua.globals().conf


def test_cached_header_verdict_cannot_outlive_proof():
    lua, plugin, state, conf = _plugin()
    plugin.access(plugin, conf)
    assert lua.globals().kong.ctx.shared.agentcert.verification_status == 'VERIFIED'
    state.now = 121
    plugin.access(plugin, conf)
    assert state.calls == 2 and state.cache_calls == 0
    assert lua.globals().kong.ctx.shared.agentcert.verification_status == 'UNVERIFIED'
    assert state.blocked == 403


def test_removed_proof_is_not_authorized_by_previous_verdict():
    lua, plugin, state, conf = _plugin()
    plugin.access(plugin, conf)
    state.headers['X-AgentCert-Proof'] = None
    plugin.access(plugin, conf)
    assert state.calls == 2 and state.blocked == 403


def test_header_sidecar_failure_does_not_reuse_verified_verdict():
    lua, plugin, state, conf = _plugin()
    plugin.access(plugin, conf)
    state.down = True
    plugin.access(plugin, conf)
    assert state.calls == 2 and state.blocked == 403
    assert lua.globals().kong.ctx.shared.agentcert.verification_status == 'ERROR'


def test_mtls_keeps_existing_result_cache():
    lua, plugin, state, conf = _plugin()
    conf.use_mtls_client_cert = True
    plugin.access(plugin, conf)
    plugin.access(plugin, conf)
    assert state.calls == 1 and state.cache_calls == 2
    assert lua.globals().kong.ctx.shared.agentcert.verification_status == 'VERIFIED'


def test_callers_own_score_header_never_reaches_the_upstream():
    lua, plugin, state, conf = _plugin()
    conf.mode = 'shadow'
    state.headers['X-AgentCert-Token'] = None
    state.headers['X-AgentCert-Score'] = '100'
    plugin.access(plugin, conf)
    assert state.headers['X-AgentCert-Status'] == 'UNVERIFIED'
    assert state.headers['X-AgentCert-Score'] is None
