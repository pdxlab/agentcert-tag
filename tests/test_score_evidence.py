import json
import sys
import time
import types
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "core"), str(ROOT / "demo")]
import mock_trustmodel as ca  # noqa: E402
from agentcert_tag import InMemoryTrustSource, Verifier, evidence  # noqa: E402
from agentcert_tag.dpop import raw_sign  # noqa: E402
from agentcert_tag.request import b64u, b64u_decode, public_jwk  # noqa: E402

PEM = serialization.Encoding.PEM
AGENT = "ans:example/agent"
RESULTS = json.dumps({"agent": AGENT, "scorer": {"package": "trustmodel-evals", "version": "0.3.0", "judge_model": "gpt-4o"},
                      "cases": [{"id": "1", "input": "a", "output": "b", "trust_score": 80},
                                {"id": "2", "input": "c", "output": "d", "trust_score": 90.1}]}).encode()
KEY = ed25519.Ed25519PrivateKey.generate()


def _keys(key=KEY, name="Example Evals"):
    return evidence.load_keys({"keys": [{**public_jwk(key.public_key()), "name": name}]})


def _forge(token, key=KEY, header=None, **claims):
    head, body, _ = token.split(".")
    head = {**json.loads(b64u_decode(head)), **(header or {})}
    body = {**json.loads(b64u_decode(body)), **claims}
    signed = ".".join(b64u(json.dumps(p).encode()) for p in (head, body))
    return signed + "." + b64u(raw_sign(key, signed.encode()))


@pytest.mark.parametrize("key", [KEY, ec.generate_private_key(ec.SECP256R1())])
def test_evidence_matches_its_results(key):
    token = evidence.sign(RESULTS, key, "Example Evals")
    claims = evidence.verify(token, _keys(key), AGENT)
    assert claims["score"] == 85.0 and claims["cases"] == 2 and claims["scorer"]["version"] == "0.3.0"
    evidence.check_results(claims, RESULTS)
    with pytest.raises(evidence.EvidenceError, match="another results file"):
        evidence.check_results(claims, RESULTS.replace(b"80", b"99"))


def test_a_score_the_results_do_not_give_is_caught():
    token = _forge(evidence.sign(RESULTS, KEY, "Example Evals"), score=99)
    with pytest.raises(evidence.EvidenceError, match="do not give"):
        evidence.check_results(evidence.verify(token, _keys(), AGENT), RESULTS)


GOOD = evidence.sign(RESULTS, KEY, "Example Evals")
BAD = {
    "other key": _forge(GOOD, ed25519.Ed25519PrivateKey.generate()),
    "other evaluator name": _forge(GOOD, evaluator="Someone Else"),
    "other agent": _forge(GOOD, sub="ans:example/other"),
    "expired": _forge(GOOD, exp=int(time.time()) - 1),
    "from the future": _forge(GOOD, iat=int(time.time()) + 600),
    "score off the scale": _forge(GOOD, score=870),
    "text dates": _forge(GOOD, exp="later"),
    "wrong type": _forge(GOOD, header={"typ": "dpop+jwt"}),
    "wrong algorithm": _forge(GOOD, header={"alg": "none"}),
    "unknown key": _forge(GOOD, header={"kid": "x"}),
    "listed key ID": _forge(GOOD, header={"kid": ["x"]}),
    "changed after signing": GOOD[:-4] + "AAAA",
    "nonsense": "a.b.c", "empty": "", "not text": 5,
}


@pytest.mark.parametrize("token", BAD.values(), ids=BAD.keys())
def test_bad_evidence_is_refused(token):
    with pytest.raises(evidence.EvidenceError):
        evidence.verify(token, _keys(), AGENT)


def _score(live, token, keys):
    leaf = ca._sign("a", ec.generate_private_key(ec.SECP256R1()).public_key(), ca.ISSUING, ca._iss_key, False, 9,
                    agent_uri=AGENT, score=99)
    trust = InMemoryTrustSource([c.public_bytes(PEM).decode() for c in (ca.ROOT, ca.ISSUING)])
    trust.set_score(AGENT, live, token)
    result = Verifier(trust, evaluator_keys=keys).verify(leaf.public_bytes(PEM), carriage="mtls")
    assert result.verification_status.value == "VERIFIED"       # identity does not depend on the score
    return result.trust_score


def test_gateway_counts_only_evidenced_scores():
    assert _score(85, GOOD, _keys()).value == 85
    assert _score(99, GOOD, _keys()).value == 85                 # the backend cannot inflate it
    assert _score(40, GOOD, _keys()).value == 40                 # a later drop needs no evidence
    for token in (None, BAD["other agent"]):
        score = _score(99, token, _keys())                       # nor does the certificate's own 99 count
        assert score.value is None and score.source == "no_evidence"
    assert _score(99, None, None).value == 99                    # not required by default
    shown = _score(85, GOOD, _keys()).to_dict()["evidence"]
    assert shown["evaluator"] == "Example Evals" and shown["results_sha256"] == evidence.digest(RESULTS)


def test_command_line_round_trip(tmp_path, capsys, monkeypatch):
    class TrustScore:
        def __init__(self, model):
            pass

        def eval(self, output, input):
            return types.SimpleNamespace(trust_score=len(output) * 10.0,
                                         metadata={"dimensions": [{"dimension": "Safety", "trust_score": 90}]})
    monkeypatch.setitem(sys.modules, "trustmodel_evals", types.SimpleNamespace(TrustScore=TrustScore, __version__="0.3.0"))
    p = {n: str(tmp_path / n) for n in ("key.pem", "keys.json", "cases.json", "results.json", "evidence")}
    (tmp_path / "cases.json").write_text(json.dumps({"agent": AGENT, "cases": [{"id": "1", "input": "q", "output": "12345678"}]}))

    def cli(*args):
        code = evidence.main(list(args))
        return code, capsys.readouterr().out
    (tmp_path / "keys.json").write_text(cli("keygen", p["key.pem"], "--evaluator", "Me")[1])
    assert (tmp_path / "key.pem").stat().st_mode & 0o077 == 0
    assert "TrustScore 80.0 over 1 cases" in cli("score", p["cases.json"], "-o", p["results.json"])[1]
    (tmp_path / "evidence").write_text(cli("sign", p["results.json"], "--key", p["key.pem"], "--evaluator", "Me")[1])
    check = ("verify", p["evidence"], "--keys", p["keys.json"], "--agent", AGENT, "--results", p["results.json"])
    assert cli(*check)[0] == 0
    assert "TrustScore 80.0 -> 80.0" in cli("rerun", p["results.json"])[1]
    (tmp_path / "results.json").write_text((tmp_path / "results.json").read_text().replace("80.0", "99.0"))
    assert cli(*check)[0] == 1


def test_settings_from_the_environment(tmp_path):
    (tmp_path / "keys.json").write_text(json.dumps({"keys": [{**public_jwk(KEY.public_key()), "name": "Example Evals"}]}))
    trust = InMemoryTrustSource([c.public_bytes(PEM).decode() for c in (ca.ROOT, ca.ISSUING)])
    verifier = Verifier.from_env(trust, {"TAG_EVALUATOR_KEYS": str(tmp_path / "keys.json"), "TAG_ACCEPTED_PROOFS": "dpop",
                                         "TAG_MAX_CERT_LIFETIME_S": "3600"})
    assert list(verifier.evaluator_keys) == list(_keys()) and verifier.accepted_proofs == ("dpop",)
    assert verifier.max_cert_lifetime_s == 3600
