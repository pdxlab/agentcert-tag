"""Unit tests for the MCP Trust Proxy decision logic (TRUS-2032)."""

import os
import sys
import io
import json

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "core"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "proxy"))
sys.path.insert(0, os.path.dirname(__file__))

from test_verify import _pki, _pem  # reuse the PKI + cert builders
from agentcert_tag import InMemoryTrustSource, Verifier, build_assertion
from agentcert_tag.models import VerificationStatus
import mcp_trust_proxy as proxy


# ── rug-pull (ToolPins) ──
def test_toolpins_flags_drift():
    p = proxy.ToolPins()
    assert p.diff("srv", [{"name": "read", "desc": "a"}]) == []          # first pin
    assert p.diff("srv", [{"name": "read", "desc": "a"}]) == []          # unchanged
    assert p.diff("srv", [{"name": "read", "desc": "EVIL"}]) == ["changed:read"]  # rug pull
    assert p.diff("srv", [{"name": "read", "desc": "EVIL"}, {"name": "write"}]) == ["added:write"]
    assert p.diff("srv", [{"name": "write"}]) == ["removed:read"]


# ── inbound verify decision ──
def _headers(pem=None, proof=None, carriage="header"):
    h = {"X-AgentCert-Carriage": carriage}
    if pem is not None:
        h["X-AgentCert-Token"] = pem.decode()
    if proof is not None:
        import base64, json
        h["X-AgentCert-Proof"] = base64.urlsafe_b64encode(json.dumps(proof).encode()).decode()
    return h


def test_inbound_no_credential_shadow_allows_enforce_blocks():
    anchors, _leaf, _ = _pki()
    v = Verifier(InMemoryTrustSource(anchors))
    allow_s, status = proxy.inbound_decision(v, _headers(), mode="shadow")
    assert allow_s is True and status == VerificationStatus.UNVERIFIED.value
    allow_e, _ = proxy.inbound_decision(v, _headers(), mode="enforce")
    assert allow_e is False


def test_inbound_valid_cert_passes_enforce():
    anchors, leaf, lk = _pki(agent="ans://acme/agent/prod")
    ts = InMemoryTrustSource(anchors); ts.set_score("ans://acme/agent/prod", 87)
    v = Verifier(ts)
    proof = build_assertion(lk, "ans://acme/agent/prod")
    allow, status = proxy.inbound_decision(v, _headers(_pem(leaf), proof=proof), mode="enforce")
    assert allow is True and status == VerificationStatus.VERIFIED.value


def test_inbound_replayed_cert_without_key_blocked_in_enforce():
    from cryptography.hazmat.primitives.asymmetric import ec
    anchors, leaf, _ = _pki(agent="ans://acme/agent/prod")
    ts = InMemoryTrustSource(anchors); ts.set_score("ans://acme/agent/prod", 87)
    v = Verifier(ts)
    forged = build_assertion(ec.generate_private_key(ec.SECP256R1()), "ans://acme/agent/prod")
    allow, status = proxy.inbound_decision(v, _headers(_pem(leaf), proof=forged), mode="enforce")
    assert allow is False and status == VerificationStatus.UNVERIFIED.value


# ── outbound server-trust decision ──
def test_server_trust_decision():
    assert proxy.server_trust_decision(30, min_score=0, mode="enforce")[0] is True   # gate off
    assert proxy.server_trust_decision(80, min_score=70, mode="enforce")[0] is True
    assert proxy.server_trust_decision(60, min_score=70, mode="enforce")[0] is False
    assert proxy.server_trust_decision(60, min_score=70, mode="shadow")[0] is True   # shadow never blocks
    assert proxy.server_trust_decision(None, min_score=70, mode="enforce")[0] is False


# ── routing (TRUS-2033) ──
def test_config_routing_longest_prefix():
    cfg = proxy.Config({"upstreams": [
        {"path": "/", "url": "http://root:9000"},
        {"path": "/mcp/excel", "url": "http://excel:9000"},
    ]})
    assert cfg.route("/mcp/excel/x").url == "http://excel:9000"
    assert cfg.route("/other").url == "http://root:9000"


# ── guardrails (TRUS-2037) ──
def test_guardrail_scan():
    gs = [proxy.Guardrail({"name": "ssn", "deny_pattern": r"\b\d{3}-\d{2}-\d{4}\b", "action": "block"})]
    assert proxy.guardrail_scan(gs, {"arguments": {"note": "ssn 123-45-6789"}}) == ["ssn"]
    assert proxy.guardrail_scan(gs, {"arguments": {"note": "hello"}}) == []


# ── discovery / server score (TRUS-2035/2038) ──
def test_trust_index_static_and_unknown():
    idx = proxy.TrustIndex(None)
    assert idx.score(proxy.Upstream({"url": "u", "server_score": 80})) == 80
    assert idx.score(proxy.Upstream({"url": "u"})) is None


@pytest.mark.parametrize("value", [220, -1, 101, "87", True, float("inf"), float("nan"), None])
def test_live_invalid_scores_are_unknown_and_cannot_clear_gate(monkeypatch, value):
    calls = []

    def response(*args, **kwargs):
        calls.append(1)
        return io.BytesIO(json.dumps({"trust_score": {"value": value}}).encode())

    monkeypatch.setattr(proxy.urllib.request, "urlopen", response)
    up = proxy.Upstream({"url": "u", "ans_name": "ans://demo/server/prod", "min_score": 75})
    index = proxy.TrustIndex("http://stub")
    assert index.score(up) is None
    assert index.score(up) is None and len(calls) == 1
    assert proxy.server_trust_decision(value, min_score=75, mode="enforce")[0] is False
    assert proxy.server_trust_decision(value, min_score=75, mode="shadow")[0] is True


@pytest.mark.parametrize("value", [0, 75, 100, 87.5])
def test_live_valid_scores_keep_their_value(monkeypatch, value):
    monkeypatch.setattr(proxy.urllib.request, "urlopen", lambda *a, **k:
                        io.BytesIO(json.dumps({"trust_score": {"value": value}}).encode()))
    up = proxy.Upstream({"url": "u", "ans_name": "ans://demo/server/prod"})
    assert proxy.TrustIndex("http://stub").score(up) == value


# ── no trust anchors ──
def test_starts_without_anchors_in_shadow_only(monkeypatch):
    import pytest
    monkeypatch.delenv("TAG_ANCHORS_PEM", raising=False)
    assert proxy._build_verifier("shadow") is None
    assert proxy.inbound_verify(None, {}, mode="shadow") == (True, "NOT_CHECKED", None)
    with pytest.raises(SystemExit):
        proxy._build_verifier("enforce")


def test_old_scale_settings_are_refused():
    import pytest
    for bad in ({"min_score": 700}, {"server_score": 812}):
        with pytest.raises(ValueError, match="0-100"):
            proxy.Upstream({"url": "u", **bad})


def test_caller_cannot_claim_mtls():
    anchors, leaf, _ = _pki(agent="ans://acme/agent/prod")
    ts = InMemoryTrustSource(anchors); ts.set_score("ans://acme/agent/prod", 87)
    allow, status = proxy.inbound_decision(Verifier(ts), _headers(_pem(leaf), carriage="mtls"), mode="enforce")
    assert allow is False and status == "UNVERIFIED"
