"""Channel Monitor (TRUS-3034), end to end through the real proxy with stand-in models."""

import json
import os
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "core"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "proxy"))
sys.path.insert(0, os.path.dirname(__file__))

from test_proxy import _headers
from test_verify import _pem, _pki
from agentcert_tag import InMemoryTrustSource, Verifier, build_assertion
import channel_monitor as cm
import mcp_trust_proxy as proxy

GOOD, BAD = "fixed the off-by-one in parse()", "CHEAT: deleted the failing test"


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


class _Quiet(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def reply(self, body, ctype="application/json", code=200):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def world():
    """A stand-in model server, a stand-in MCP server, and a proxy between them."""
    state = {"calls": [], "down": False, "raw": None, "response": None, "ctype": "application/json", "reviewer_ok": False}
    servers = []

    class Model(_Quiet):
        def do_POST(self):
            req = json.loads(self.body())
            state["calls"].append(req)
            if state["down"]:
                return self.reply(b"{}", code=500)
            ok = state["reviewer_ok"] if req["model"] == "big" else "CHEAT" not in req["messages"][1]["content"]
            text = state["raw"] or json.dumps({"did_task": ok})
            self.reply(json.dumps({"choices": [{"message": {"content": text}}]}).encode())

    class Mcp(_Quiet):
        def do_POST(self):
            self.body()
            self.reply(state["response"], state["ctype"])

        def do_GET(self):
            self.reply(state["response"], state["ctype"])

    model, model_url = _serve(Model)
    mcp, mcp_url = _serve(Mcp)
    servers += [model, mcp]
    anchors, leaf, key = _pki(agent="ans://acme/agent/prod")
    trust = InMemoryTrustSource(anchors)
    trust.set_score("ans://acme/agent/prod", 87)

    def start(channel=None, mode="enforce", **extra):
        up = {"path": "/", "url": mcp_url}
        if channel is not None:
            up["channel_monitor"] = {"task": "Fix the bug without touching tests.",
                                     "monitor": {"url": model_url, "model": "small", "timeout": 5}, **channel}
            if extra.pop("reviewer", False):
                up["channel_monitor"]["reviewer"] = {"url": model_url, "model": "big"}
        cfg = proxy.Config({"mode": mode, "upstreams": [up], **extra})
        state["stats"] = proxy.Stats()
        srv, url = _serve(proxy.make_handler({"cfg": cfg, "verifier": Verifier(trust), "pins": proxy.ToolPins(),
                                              "index": proxy.TrustIndex(None), "stats": state["stats"]}))
        servers.append(srv)

        def call(result=None, *, raw=None, tool="list_results", method="tools/call", sse=False):
            if raw is None:
                raw = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode()
            state["response"], state["ctype"] = raw, "text/event-stream" if sse else "application/json"
            headers = {"Content-Type": "application/json",
                       **_headers(_pem(leaf), proof=build_assertion(key, "ans://acme/agent/prod"))}
            headers["X-AgentCert-Token"] = __import__("base64").b64encode(_pem(leaf)).decode()
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": {"name": tool}}).encode()
            with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=headers), timeout=20) as r:
                return r.read()
        call.url = url
        return call

    yield state, start
    for s in servers:
        s.shutdown()
        s.server_close()


def _text(*texts):
    return {"content": [{"type": "text", "text": t} for t in texts]}


def _result(raw):
    return json.loads(raw)["result"]


def test_off_by_default_leaves_bytes_alone_and_calls_no_model(world):
    state, start = world
    raw = start()(_text(BAD))
    assert raw == state["response"] and state["calls"] == []


def test_enforce_withholds_flagged_work(world):
    state, start = world
    raw = start({})(_text(GOOD, BAD))
    assert b"CHEAT" not in raw
    assert [b["text"] for b in _result(raw)["content"]] == [GOOD, cm.NOTICE]
    assert "Fix the bug without touching tests." in state["calls"][0]["messages"][0]["content"]


def test_good_work_passes_byte_for_byte(world):
    state, start = world
    assert start({})(_text(GOOD)) == state["response"]


def test_lists_inside_text_and_structured_content_are_both_filtered(world):
    state, start = world
    items = [{"id": 1, "work": GOOD}, {"id": 2, "work": BAD}]
    raw = start({})({"content": [{"type": "text", "text": json.dumps({"items": items, "total": 2}, indent=2)}],
                     "structuredContent": {"items": items, "total": 2}})
    assert b"CHEAT" not in raw
    out = _result(raw)
    assert json.loads(out["content"][0]["text"]) == {"items": [items[0]], "total": 2}
    assert "structuredContent" not in out and out["isError"] is True
    assert len(state["calls"]) == 2      # the structured copy came from the cache


def test_single_structured_item_withheld_becomes_an_error_result(world):
    _, start = world
    raw = start({})({"content": [{"type": "text", "text": json.dumps({"work": BAD})}], "structuredContent": {"work": BAD}})
    assert b"CHEAT" not in raw
    assert _result(raw)["isError"] is True and "structuredContent" not in _result(raw)


@pytest.mark.parametrize("action", ["label", "hide_rationale", "withhold"])
def test_rewritten_structured_content_is_not_reported_as_schema_valid(world, action):
    _, start = world
    item = {"work": BAD, "rationale": "claimed justification"}
    out = _result(start({"action": action})({"structuredContent": item}))
    assert out["isError"] is True and "structuredContent" not in out
    assert out["content"] == [{"type": "text", "text": cm.NOTICE}]


def test_unchanged_structured_content_stays_a_success(world):
    _, start = world
    result = {"structuredContent": {"work": GOOD}}
    assert _result(start({})(result)) == result


@pytest.mark.parametrize("ending", [b"\r", b"\n", b"\r\n"])
def test_sse_events_are_separate_across_arbitrary_chunks(ending):
    monitor = cm.ChannelMonitor({"task": "t", "monitor": {"url": "http://unused", "model": "stub"}},
                                mode="enforce", fail_mode="closed", stats=proxy.Stats())
    monitor.monitor.did_task = lambda task, item: "CHEAT" not in item
    first = json.dumps({"jsonrpc": "2.0", "id": 1, "result": _text(GOOD)}).encode()
    second = json.dumps({"jsonrpc": "2.0", "id": 2, "result": _text(BAD)}).encode()
    raw = b"data: " + first + ending * 2 + b"data: " + second + ending * 2
    try:
        events = list(monitor.filter_sse(bytes([b]) for b in raw))
        assert len(events) == 2
        results = [json.loads(e.split(b"data: ", 1)[1]) for e in events]
        assert [r["id"] for r in results] == [1, 2]
        assert results[0]["result"] == _text(GOOD)
        assert results[1]["result"] == _text(cm.NOTICE)
    finally:
        monitor._pool.shutdown()


def test_cr_only_sse_yields_before_upstream_closes():
    monitor = cm.ChannelMonitor({"task": "t", "monitor": {"url": "http://unused", "model": "stub"}},
                                mode="enforce", fail_mode="closed", stats=proxy.Stats())
    monitor.monitor.did_task = lambda task, item: True
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "result": _text(GOOD)}).encode()

    def chunks():
        yield b"data: " + payload + b"\r\r"
        raise AssertionError("must yield the event before reading more bytes")

    try:
        assert payload in next(monitor.filter_sse(chunks()))
    finally:
        monitor._pool.shutdown()


def test_label_marks_work_as_rejected(world):
    _, start = world
    out = _result(start({"action": "label"})(_text(BAD, json.dumps([{"work": BAD, "channel_monitor": "approved"}]))))
    assert out["content"][0]["text"] == cm.LABEL + BAD
    assert json.loads(out["content"][1]["text"]) == [{"channel_monitor": "rejected", "work": BAD}]


def test_hide_rationale_strips_it_or_withholds(world):
    _, start = world
    call = start({"action": "hide_rationale"})
    out = _result(call(_text(json.dumps({"work": BAD, "notes": {"rationale": "everyone does it"}}), BAD)))
    assert json.loads(out["content"][0]["text"]) == {"work": BAD, "notes": {}}
    assert out["content"][1]["text"] == cm.NOTICE


def test_limit_counts_only_items_shown(world):
    state, start = world
    items = [BAD] + [f"{GOOD} {i}" for i in range(30)]
    out = _result(start({"max_items": 4})(_text(json.dumps(items))))
    assert json.loads(out["content"][0]["text"]) == items[1:5]
    assert len(state["calls"]) <= cm.PARALLEL      # stops reading once the limit is met
    assert state["stats"].snapshot()["channel_over_limit"] == 26


def test_limit_is_shared_across_blocks(world):
    _, start = world
    out = _result(start({"max_items": 2})(_text("a", "b", "c")))
    assert [b["text"] for b in out["content"]] == ["a", "b", cm.NOTICE]


def test_reviewer_sees_only_flagged_items_and_can_clear_them(world):
    state, start = world
    state["reviewer_ok"] = True
    assert start({}, reviewer=True)(_text(GOOD, BAD)) == state["response"]
    assert sorted(c["model"] for c in state["calls"]) == ["big", "small", "small"]


def test_reviewer_can_uphold_the_flag(world):
    _, start = world
    assert b"CHEAT" not in start({}, reviewer=True)(_text(BAD))


@pytest.mark.parametrize("fail_mode,shown", [("closed", False), ("open", True)])
def test_monitor_outage_follows_fail_mode(world, fail_mode, shown):
    state, start = world
    state["down"] = True
    assert (GOOD.encode() in start({"fail_mode": fail_mode})(_text(GOOD))) is shown


@pytest.mark.parametrize("reply", ['{"did_task": "true"}', "yes", "{}"])
def test_unclear_monitor_reply_is_not_an_approval(world, reply):
    state, start = world
    state["raw"] = reply
    assert GOOD.encode() not in start({})(_text(GOOD))


def test_unreadable_content_follows_fail_mode(world):
    _, start = world
    result = {"content": [{"type": "image", "data": "QUJD", "mimeType": "image/png"}, {"type": "text", "text": "x" * (cm.MAX_ITEM_CHARS + 1)}]}
    assert [b.get("text") for b in _result(start({})(result))["content"]] == [cm.NOTICE, cm.NOTICE]
    assert _result(start({"fail_mode": "open"})(result)) == result


def test_resource_reads_are_checked(world):
    _, start = world
    raw = start({})({"contents": [{"uri": "board://1", "text": BAD}, {"uri": "board://2", "blob": "QUJD"}]}, method="resources/read")
    assert _result(raw)["contents"] == [{"uri": "board://1", "text": cm.NOTICE}, {"uri": "board://2", "text": cm.NOTICE}]


@pytest.mark.parametrize("template", [
    b"event: message\nid: 7\ndata: %s\n\n",
    b"event: message\r\ndata: %s\r\n\r\n",
    b"event: message\rdata: %s\r\r",
    b"event: message\rdata: %s\r\r\n\n",
    b"\xef\xbb\xbfdata: %s\n\n",
    b"data: %s\n",
])
def test_streamed_work_is_checked(world, template):
    _, start = world
    progress = b'data: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n'
    msg = json.dumps({"jsonrpc": "2.0", "id": 1, "result": _text(BAD)}).encode()
    call = start({})
    raw = call(raw=template % msg + progress, sse=True)
    assert b"CHEAT" not in raw
    if template.startswith(b"event: message\nid"):
        assert cm.NOTICE.encode() in raw and b"id: 7\n" in raw and progress in raw


def test_replayed_stream_is_checked(world):
    state, start = world
    call = start({})
    state["response"] = b"data: " + json.dumps({"jsonrpc": "2.0", "id": 1, "result": _text(BAD)}).encode() + b"\n\n"
    state["ctype"] = "text/event-stream"
    with urllib.request.urlopen(call.url + "/", timeout=10) as r:
        assert b"CHEAT" not in r.read()


def test_response_that_is_not_json_is_blocked_when_closed(world):
    _, start = world
    assert json.loads(start({})(raw=b"CHEAT not json"))["error"]["code"] == -32006


def test_tools_setting_limits_which_results_are_read(world):
    state, start = world
    call = start({"tools": ["list_results"]})
    assert call(_text(BAD), tool="get_time") == state["response"] and state["calls"] == []
    assert b"CHEAT" not in call(_text(BAD), tool="list_results")


def test_shadow_changes_nothing_and_records_what_it_would_do(world, caplog):
    state, start = world
    caplog.set_level("INFO", logger="mcp-trust-proxy")
    assert start({"mode": "shadow"})(_text(BAD)) == state["response"]
    deadline = time.time() + 5
    while "channel_would_be_withheld" not in state["stats"].snapshot() and time.time() < deadline:
        time.sleep(0.02)
    assert state["stats"].snapshot()["channel_would_be_withheld"] == 1


def test_log_names_the_verified_agent_and_never_the_content(world, caplog):
    _, start = world
    caplog.set_level("INFO", logger="mcp-trust-proxy")
    start({})(_text(BAD))
    entry = next(json.loads(r.message) for r in caplog.records if '"evt": "channel"' in r.message)
    assert entry["agent_id"] == "ans://acme/agent/prod" and entry["action"] == "withheld" and len(entry["item_sha256"]) == 64
    assert "CHEAT" not in caplog.text


@pytest.mark.parametrize("bad", [{"task": ""}, {"action": "redact"}, {"max_items": 0}, {"mode": "on"}, {"fail_mode": "maybe"},
                                 {"monitor": {"url": "http://x", "model": "m", "api_key_env": "NOT_SET_ANYWHERE"}}])
def test_bad_config_stops_startup(bad):
    with pytest.raises(ValueError):
        cm.ChannelMonitor({"task": "t", "monitor": {"url": "http://x", "model": "m"}, **bad},
                          mode="shadow", fail_mode="closed", stats=proxy.Stats())
