"""Proofs tied to one request, in the Python verifier, the sidecar and the client."""
import base64
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "core"), str(ROOT / "tests" / "vectors"), str(ROOT / "demo")]
import mock_trustmodel as ca  # noqa: E402
import make  # noqa: E402
from agentcert_tag import (AgentSigner, InMemoryTrustSource, MemoryReplayStore, RedisReplayStore,  # noqa: E402
                           RequestContext, Verifier, build_assertion)
from agentcert_tag.request import ReplayStoreError  # noqa: E402

PEM = serialization.Encoding.PEM
AGENT = "ans:example/agent/production"       # the form TrustModel issues
URL = "https://api.example.com/v1/pay?to=alice"


def _issue(agent=AGENT, days=90):
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = ca._sign("agent", key.public_key(), ca.ISSUING, ca._iss_key, False, days, agent_uri=agent, score=87)
    return key, leaf.public_bytes(PEM)


def _verifier(**kwargs):
    trust = InMemoryTrustSource([c.public_bytes(PEM).decode() for c in (ca.ROOT, ca.ISSUING)])
    trust.set_score(AGENT, 87)
    return Verifier(trust, **kwargs)


def _check(verifier, pem, headers, body=b"", url=URL, method="POST", proof=None):
    result = verifier.verify(pem, proof=proof, request=RequestContext.build(method, url, headers, body))
    return result.verification_status.value, result.proof, result.detail


def test_shared_vectors():
    for group in json.loads((ROOT / "tests/vectors/request_proofs.json").read_text()):
        cert = x509.load_pem_x509_certificate(group["cert_pem"].encode())
        for case in group["cases"]:
            answer = make.python_answer(case, cert)
            assert (answer["ok"], answer["kind"]) == (case["expect"]["ok"], case["expect"]["kind"]), case["name"]


@pytest.mark.parametrize("scheme", ["http-signature", "dpop"])
def test_client_to_verifier_once(scheme):
    key, pem = _issue()
    verifier, headers = _verifier(), AgentSigner(pem, key, scheme=scheme).headers("POST", URL, b"10")
    assert _check(verifier, pem, headers, b"10")[:2] == ("VERIFIED", scheme)
    assert _check(verifier, pem, headers, b"10")[2].endswith("proof was already used")


@pytest.mark.parametrize("agent, good", [
    (AGENT, True), ("ans://example/agent/production", True), ("ans:", False), ("ans://", False),
    ("ans: example", False), ("urn:example", False), ("xans:example", False)])
def test_identity_forms(agent, good):
    key, pem = _issue(agent)
    status, _, _ = _check(_verifier(), pem, AgentSigner(pem, key).headers("POST", URL))
    assert status == ("VERIFIED" if good else "UNVERIFIED")


def test_weaker_proof_is_not_a_way_round_a_broken_strong_one():
    key, pem = _issue()
    headers = {**AgentSigner(pem, key).headers("POST", URL), **AgentSigner(pem, key, scheme="dpop").headers("POST", URL)}
    headers["Signature"] = "sig1=:AAAA:"
    assert _check(_verifier(), pem, headers, proof=build_assertion(key, AGENT))[0] == "UNVERIFIED"


def test_stapled_can_be_switched_off():
    key, pem = _issue()
    verifier = _verifier(accepted_proofs=("dpop", "http-signature"))
    assert _check(verifier, pem, {"X-AgentCert-Token": "x"}, proof=build_assertion(key, AGENT))[0] == "UNVERIFIED"
    with pytest.raises(ValueError):
        _verifier(accepted_proofs=("dpopp",))


def test_body_the_gateway_did_not_pass_on_is_refused():
    key, pem = _issue()
    headers = AgentSigner(pem, key).headers("POST", URL, b"10")
    assert _check(_verifier(), pem, headers, body=None)[0] == "UNVERIFIED"


def test_certificate_lifetime_limit():
    key, pem = _issue(days=90)
    headers = AgentSigner(pem, key).headers("POST", URL)
    assert _check(_verifier(max_cert_lifetime_s=3600), pem, headers)[0] == "UNVERIFIED"


def _race(store, key, n=64):
    wins, gate = [], threading.Barrier(n)

    def go():
        gate.wait()
        if store.add(key, 60):
            wins.append(1)
    threads = [threading.Thread(target=go) for _ in range(n)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    return len(wins)


def test_one_time_store_under_a_race_when_full_and_after_expiry(monkeypatch):
    store = MemoryReplayStore(max_entries=2)
    assert _race(store, "a") == 1
    assert store.add("b", 60)
    with pytest.raises(ReplayStoreError):
        store.add("c", 60)
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 61)
    assert store.add("a", 60) and len(store._until) == 1


def test_full_store_is_an_error_not_a_pass():
    key, pem = _issue()
    verifier = _verifier(replay_store=MemoryReplayStore(max_entries=0))
    assert _check(verifier, pem, AgentSigner(pem, key).headers("POST", URL))[0] == "ERROR"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.skipif(not shutil.which("redis-server") or not importlib.util.find_spec("redis"), reason="needs Redis")
def test_redis_store_is_shared_between_gateways():
    port = _free_port()
    server = subprocess.Popen(["redis-server", "--port", str(port), "--save", ""], stdout=subprocess.DEVNULL)
    try:
        one, two = (RedisReplayStore(f"redis://127.0.0.1:{port}/0") for _ in range(2))
        for _ in range(50):
            try:
                assert one.add("warm-up", 60)
                break
            except ReplayStoreError:
                time.sleep(0.1)
        assert one.add("k", 60) and not two.add("k", 60)
        assert _race(two, "race") == 1
    finally:
        server.kill()
        server.wait()
    with pytest.raises(ReplayStoreError):
        one.add("down", 60)


def test_signer_renews_short_lived_certificates(monkeypatch):
    key, pem = _issue()
    fresh, calls = _issue(), []

    def renew():
        calls.append(1)
        if len(calls) == 1:
            raise OSError("issuer is down")
        return fresh[1], fresh[0]
    signer = AgentSigner(pem, key, renew=renew)
    old = signer.headers("GET", URL)["X-AgentCert-Token"]
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 61 * 86400)
    assert signer.headers("GET", URL)["X-AgentCert-Token"] == old and len(calls) == 1     # still valid: carry on
    monkeypatch.setattr(time, "time", lambda: now + 61 * 86400 + 31)
    assert base64.b64decode(signer.headers("GET", URL)["X-AgentCert-Token"]) == fresh[1]


def test_works_as_requests_auth():
    requests = pytest.importorskip("requests")
    key, pem = _issue()
    sent = requests.Request("POST", URL, json={"a": 1}, auth=AgentSigner(pem, key)).prepare()
    assert _check(_verifier(), pem, dict(sent.headers), sent.body, url=sent.url)[0] == "VERIFIED"


def test_works_as_httpx_auth():
    httpx = pytest.importorskip("httpx")
    key, pem = _issue()
    seen = {}

    def reply(request):
        seen.update(result=_check(_verifier(), pem, request.headers.multi_items(), request.content, url=str(request.url)))
        return httpx.Response(200)
    with httpx.Client(transport=httpx.MockTransport(reply), auth=AgentSigner(pem, key)) as client:
        client.post(URL, json={"a": 1})
    assert seen["result"][0] == "VERIFIED"


def test_sidecar_over_http(tmp_path):
    (tmp_path / "anchors.pem").write_text(ca.anchors_pem())
    (tmp_path / "seed.json").write_text(json.dumps({AGENT: 87}))
    port = _free_port()
    env = {**os.environ, "TAG_PORT": str(port), "TAG_ANCHORS_PEM": str(tmp_path / "anchors.pem"),
           "TAG_SANDBOX_SEED": str(tmp_path / "seed.json"), "TAG_ACCEPTED_PROOFS": "dpop, http-signature"}
    env.pop("TRUSTMODEL_BASE_URL", None)
    server = subprocess.Popen([sys.executable, str(ROOT / "sidecar/server.py")], env=env, stdout=subprocess.DEVNULL)

    def post(path, body):
        request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", json.dumps(body).encode())
        return json.loads(urllib.request.urlopen(request, timeout=5).read())
    try:
        key, pem = _issue()
        headers = AgentSigner(pem, key).headers("POST", URL, b"10")
        import hashlib
        seen = {"method": "POST", "url": URL, "headers": headers, "body_sha256": hashlib.sha256(b"10").hexdigest()}
        for _ in range(50):
            try:
                answer = post("/verify", {"credential": headers["X-AgentCert-Token"], "request": seen})
                break
            except OSError:
                time.sleep(0.1)
        assert (answer["verification_status"], answer["proof"]) == ("VERIFIED", "http-signature")
        assert post("/verify", {"credential": headers["X-AgentCert-Token"], "request": seen})["verification_status"] == "UNVERIFIED"
        assert post("/verify", {"credential": headers["X-AgentCert-Token"]})["verification_status"] == "UNVERIFIED"
        certificate = post("/v1/certificate", {"credential": headers["X-AgentCert-Token"]})
        assert certificate["verification_status"] == "VERIFIED" and certificate["proof"] is None
        assert certificate["key_type"] == "EC" and "PUBLIC KEY" in certificate["key_pem"]
        other = ec.generate_private_key(ec.SECP256R1())
        stranger = make.certificate(other).public_bytes(PEM).decode()
        assert "key_pem" not in post("/v1/certificate", {"credential": stranger})
    finally:
        server.kill()
        server.wait()


def test_mcp_proxy_takes_a_signed_call_once(monkeypatch):
    sys.path.insert(0, str(ROOT / "proxy"))
    import mcp_trust_proxy as proxy
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Upstream(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            body = b'{"jsonrpc":"2.0","id":1,"result":{"content":[]}}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    def serve(handler):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{server.server_port}"
    cfg = proxy.Config({"mode": "enforce", "upstreams": [{"path": "/mcp", "url": serve(Upstream) + "/mcp"}]})
    monkeypatch.setattr(proxy, "PUBLIC_ORIGIN", "https://tools.example.com")
    url = serve(proxy.make_handler({"cfg": cfg, "verifier": _verifier(accepted_proofs=("http-signature",)),
                                    "pins": proxy.ToolPins(), "index": proxy.TrustIndex(None), "stats": proxy.Stats()}))
    key, pem = _issue()
    body = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay"}}'
    headers = AgentSigner(pem, key).headers("POST", "https://tools.example.com/mcp", body)

    def call(data):
        return json.loads(urllib.request.urlopen(urllib.request.Request(url + "/mcp", data, headers)).read())
    assert "error" in call(body.replace(b"pay", b"wipe"))
    assert "result" in call(body)
    assert "error" in call(body)
