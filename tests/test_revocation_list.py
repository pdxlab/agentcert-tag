import datetime
import sys
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "core"), str(ROOT / "demo")]
import mock_trustmodel as ca  # noqa: E402
from agentcert_tag import FailMode, InMemoryTrustSource, Verifier  # noqa: E402
from agentcert_tag.crl import RevocationFeed  # noqa: E402

PEM = serialization.Encoding.PEM
AGENT = "ans:example/agent"


def _leaf():
    return ca._sign("agent", ec.generate_private_key(ec.SECP256R1()).public_key(), ca.ISSUING, ca._iss_key,
                    False, 90, agent_uri=AGENT, score=87)


def _crl(*serials, age=0, key=None, issuer=None, next_in=3600, extension=None):
    made = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=age)
    b = (x509.CertificateRevocationListBuilder().issuer_name((issuer or ca.ISSUING).subject)
         .last_update(made).next_update(made + datetime.timedelta(seconds=next_in)))
    for s in serials:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s).revocation_date(made).build())
    if extension:
        b = b.add_extension(extension, critical=True)
    return b.sign(key or ca._iss_key, hashes.SHA256()).public_bytes(PEM)


def _feed(*answers, **kwargs):
    answers = list(answers)

    def fetch():
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer
    feed = RevocationFeed(fetch, [ca.ROOT, ca.ISSUING], **kwargs)
    feed.refresh()
    return feed


def test_listed_and_not_listed():
    bad, good = _leaf(), _leaf()
    feed = _feed(_crl(bad.serial_number))
    assert feed.is_revoked(bad) is True and feed.is_revoked(good) is False


@pytest.mark.parametrize("answer", [
    b"", b"<html>", b"-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----", OSError("down"),
    _crl(key=ec.generate_private_key(ec.SECP256R1())),                      # not signed by the CA
    _crl(issuer=ca.ROOT),                                                   # names a CA that did not sign it
    _crl(age=-3600),                                                        # from the future
    _crl(age=301), _crl(age=100, next_in=50),                               # too old
    _crl(extension=x509.DeltaCRLIndicator(1)),                              # partial lists
    _crl(extension=x509.IssuingDistributionPoint(None, None, False, False, None, False, True)),
])
def test_unusable_lists_say_nothing(answer):
    assert _feed(answer).is_revoked(_leaf()) is None


def test_old_list_cannot_bring_a_revoked_certificate_back():
    bad = _leaf()
    feed = _feed(_crl(bad.serial_number), _crl(age=30))
    feed.refresh()
    assert feed.is_revoked(bad) is True


def test_list_outlives_a_short_outage_and_then_expires(monkeypatch):
    bad = _leaf()
    feed = _feed(_crl(bad.serial_number), OSError("down"))
    assert feed.refresh() is False and feed.is_revoked(bad) is True
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 301)
    assert feed.is_revoked(bad) is None


class _Trust(InMemoryTrustSource):
    def __init__(self, crl):
        super().__init__([c.public_bytes(PEM).decode() for c in (ca.ROOT, ca.ISSUING)])
        self.crl, self.asked = crl, 0
        self.set_score(AGENT, 87)

    def fetch_crl(self):
        return self.crl

    def is_revoked(self, serial_hex):
        self.asked += 1
        return super().is_revoked(serial_hex)


def _status(verifier, leaf):
    return verifier.verify(leaf.public_bytes(PEM), carriage="mtls").verification_status.value


def test_verifier_uses_the_list_and_notices_within_one_refresh():
    leaf = _leaf()
    trust = _Trust(_crl())
    verifier = Verifier(trust, crl_refresh_s=0.1, fail_mode=FailMode.CLOSED)
    try:
        assert _status(verifier, leaf) == "VERIFIED" and trust.asked == 0
        trust.crl = _crl(leaf.serial_number, age=-1)
        time.sleep(0.4)
        assert _status(verifier, leaf) == "REVOKED"
    finally:
        verifier.revocation_feed.stop()


def test_without_a_list_the_single_lookup_still_answers():
    leaf = _leaf()
    trust = _Trust(b"404")
    trust.revoke(format(leaf.serial_number, "x"))
    verifier = Verifier(trust, crl_refresh_s=60)
    assert _status(verifier, leaf) == "REVOKED" and trust.asked == 1
    verifier.revocation_feed.stop()


def test_serial_with_leading_zeros_is_found(monkeypatch):
    from agentcert_tag import HttpTrustSource
    asked = []

    def get(self, path):
        asked.append(path.split("/")[-2])
        return {"status": "revoked" if len(asked[-1]) == 32 else "unknown"}
    monkeypatch.setattr(HttpTrustSource, "_get", get)
    assert HttpTrustSource("http://x", []).is_revoked("abc") is True
    assert asked == ["abc", "abc".zfill(32)]
