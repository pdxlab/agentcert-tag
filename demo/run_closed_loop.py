#!/usr/bin/env python3
"""The life of an AgentCert, checked by the real verifier. No Docker, no network.

    pip install cryptography
    python demo/run_closed_loop.py

A demo certificate authority (demo/mock_trustmodel.py) stands in for TrustModel.
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "core"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from agentcert_tag import InMemoryTrustSource, Verifier, build_assertion  # noqa: E402

AGENT = "ans://demo/support-bot/production"


def new_ca():
    """Each load of the module generates its own root, so two calls are two CAs."""
    spec = importlib.util.spec_from_file_location("demo_ca", os.path.join(HERE, "mock_trustmodel.py"))
    ca = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ca)
    return ca


def issue(ca, score):
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = ca._sign(AGENT, key.public_key(), ca.ISSUING, ca._iss_key, False, 90, agent_uri=AGENT, score=score)
    return leaf.public_bytes(serialization.Encoding.PEM), key, format(leaf.serial_number, "x")


def main():
    ca = new_ca()
    trust = InMemoryTrustSource([c.public_bytes(serialization.Encoding.PEM).decode() for c in (ca.ROOT, ca.ISSUING)])
    trust.set_score(AGENT, 87)
    verifier = Verifier(trust, revocation_max_staleness_s=0)      # no cache, so revocation shows at once
    cert, key, serial = issue(ca, 87)

    def check(step, expected, pem, signing_key):
        proof = build_assertion(signing_key, AGENT) if signing_key else None
        r = verifier.verify(pem, proof=proof)
        status = r.verification_status.value
        print(f"{step:<52} {status}")
        assert status == expected, f"expected {expected}"
        return r

    r = check("1. Agent shows its certificate and proves the key", "VERIFIED", cert, key)
    print(f"{'':<52} TrustScore {r.trust_score.value} ({r.trust_score.tier.value})")
    check("2. Someone copies the certificate, without the key", "UNVERIFIED", cert, None)
    forged, forged_key, _ = issue(new_ca(), 100)
    check("3. Someone forges a certificate with a score of 100", "UNVERIFIED", forged, forged_key)
    trust.revoke(serial)
    check("4. TrustModel revokes the agent", "REVOKED", cert, key)
    print("\nAll four behaved as expected.")


if __name__ == "__main__":
    main()
