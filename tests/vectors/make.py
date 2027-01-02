"""Request-proof cases that the Python verifier and the Kong plugin must both answer alike.

    python tests/vectors/make.py > tests/vectors/request_proofs.json    fixed cases
    python tests/vectors/make.py --fuzz 3000 --seed 1                   random mutations
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import random
import sys
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "core"))
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519  # noqa: E402

from agentcert_tag import InMemoryTrustSource, Proof, RequestContext, Verifier, build_assertion  # noqa: E402
from agentcert_tag import dpop, httpsig  # noqa: E402
from agentcert_tag.request import b64u, jwk_thumbprint, public_jwk  # noqa: E402

NOW = 1798900000
AGENT = "ans:example/agent/production"
URL = "https://api.example.com/v1/pay?to=alice&amount=10"
BODY = b'{"amount": 10}'


def certificate(key):
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "agent")])
    start = datetime.datetime.fromtimestamp(NOW - 86400, datetime.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(7).not_valid_before(start).not_valid_after(start + datetime.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(AGENT)]), False)
            .sign(key, None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()))


def describe(key):
    jwk = public_jwk(key.public_key())
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return {"agent_id": AGENT, "key_pem": pem, "key_type": jwk["kty"], "key_thumbprint": jwk_thumbprint(jwk)}


def python_answer(case, cert):
    """Ask the real verifier, with the clock held still and a fresh one-time store."""
    headers = {k: list(v) for k, v in case["headers"].items()}
    body = case["body"]
    request = RequestContext.build(case["method"], case["url"], headers, body.encode("latin-1"))
    verifier = Verifier(InMemoryTrustSource([]))
    proof = (headers.get("x-agentcert-proof") or [None])
    proof = proof[0] if len(proof) == 1 else None
    with mock.patch("time.time", lambda: case["now"]):
        ok, why, kind = verifier._check_proof(cert, AGENT, proof, None, request)
    return {"ok": ok, "kind": kind, "why": why}


class Maker:
    def __init__(self, key, other):
        self.key, self.other, self.cert = key, other, certificate(key)
        pem = self.cert.public_bytes(serialization.Encoding.PEM)
        self.token = base64.b64encode(pem).decode()
        self.cases = []

    def case(self, name, headers, *, method="POST", url=URL, body=BODY, now=NOW, token=None):
        sent = {"x-agentcert-token": [token or self.token]}
        for k, v in headers.items():
            sent[k.lower()] = v if isinstance(v, list) else [v]
        self.cases.append({"name": name, "method": method, "url": url, "headers": sent,
                           "body": body.decode("latin-1"), "now": now})
        return self.cases[-1]

    def dpop(self, key=None, **change):
        """A DPoP proof with some header or claim members replaced, and signed as changed."""
        key = key or self.key
        h, c, _ = dpop.build(key, "POST", URL, self.token, now=NOW, jti="jti-0123456789").split(".")
        h, c = (json.loads(base64.urlsafe_b64decode(p + "==")) for p in (h, c))
        for name, value in change.items():
            part = h if name in ("typ", "alg", "jwk", "crit") else c
            part.pop(name, None)
            if value is not None:
                part[name] = value
        signed = ".".join(b64u(json.dumps(p).encode()) for p in (h, c))
        return signed + "." + b64u(dpop.raw_sign(key, signed.encode()))

    def signature(self, components=("@method", "@target-uri", "x-agentcert-token", "content-digest"),
                  *, key=None, body=BODY, extra=None, drop=(), **change):
        key = key or self.key
        digest = f"sha-256=:{base64.b64encode(hashlib.sha256(body).digest()).decode()}:"
        params = {"created": NOW, "expires": NOW + 60, "nonce": "nonce-0123456789",
                  "keyid": jwk_thumbprint(public_jwk(key.public_key())), "tag": "agentcert", **change}
        params = [(k, v) for k, v in params.items() if k not in drop]
        sent = {"x-agentcert-token": self.token, "content-digest": digest, **(extra or {})}
        request = RequestContext.build("POST", URL, sent, body)
        try:
            base = httpsig._base(request, components, params)
        except Exception:
            base = b"unsupported"
        inner = " ".join(f'"{c}"' for c in components) + ")" + "".join(f";{k}={httpsig._param(v)}" for k, v in params)
        return {"content-digest": digest, "signature-input": f"sig1=({inner}",
                "signature": f"sig1=:{base64.b64encode(dpop.raw_sign(key, base)).decode()}:", **(extra or {})}

    def fixed(self):
        d, s, c = self.dpop, self.signature, self.case
        # --- DPoP
        c("dpop good", {"dpop": d()})
        c("dpop covers neither query nor body", {"dpop": d()}, url=URL + "0", body=b"changed")
        c("dpop same URL written differently", {"dpop": d()}, url="HTTPS://API.example.com:443/v1/x/../%70ay")
        for name, url in {"path": "https://api.example.com/v1/refund", "host": "https://evil.example.com/v1/pay",
                          "scheme": "http://api.example.com/v1/pay", "port": "https://api.example.com:8443/v1/pay",
                          "encoded slash": "https://api.example.com/v1%2Fpay", "case": "https://api.example.com/V1/pay",
                          "trailing slash": "https://api.example.com/v1/pay/"}.items():
            c(f"dpop other {name}", {"dpop": d()}, url=url)
        c("dpop other method", {"dpop": d()}, method="GET")
        c("dpop twice", {"dpop": [d(), d()]})
        c("dpop other key, its own jwk", {"dpop": d(self.other)})
        c("dpop other key, certificate's jwk", {"dpop": d(self.other, jwk=public_jwk(self.key.public_key()))})
        private = {**public_jwk(self.key.public_key()), "d": "AAAA"}
        for name, change in {
            "without jti": {"jti": None}, "short jti": {"jti": "abc"}, "number as jti": {"jti": 1234567890},
            "long jti": {"jti": "x" * 257}, "wrong typ": {"typ": "JWT"}, "alg none": {"alg": "none"},
            "alg HS256": {"alg": "HS256"}, "alg of another key type": {"alg": "RS256"}, "crit": {"crit": ["x"]},
            "private jwk": {"jwk": private}, "without jwk": {"jwk": None}, "text jwk": {"jwk": "x"},
            "without ath": {"ath": None}, "wrong ath": {"ath": "AAAA"}, "without htm": {"htm": None},
            "without htu": {"htu": None}, "bad htu": {"htu": "https://a@api.example.com/v1/pay"},
            "without iat": {"iat": None}, "text iat": {"iat": str(NOW)}, "true iat": {"iat": True},
            "old": {"iat": NOW - 121}, "almost old": {"iat": NOW - 120}, "fractional iat": {"iat": NOW - 0.5},
            "future": {"iat": NOW + 61}, "clock a little ahead": {"iat": NOW + 60},
            "extra claims": {"nonce": "n", "sub": "someone else"},
        }.items():
            c(f"dpop {name}", {"dpop": d(**change)})
        c("dpop for another certificate with the same key", {"dpop": d()}, token=self.token + "=")
        h, p, sig = d().split(".")
        for name, value in {"two parts": f"{h}.{p}", "four parts": f"{h}.{p}.{sig}.x", "empty": "", "padded": d() + "==",
                            "no signature": f"{h}.{p}.", "array": ".".join([b64u(b"[]"), p, sig]),
                            "stray character": f"{h}.{p}.{sig[:-1]}!", "too long": "a" * 9000}.items():
            c(f"dpop {name}", {"dpop": value})
        # --- HTTP message signatures
        full = ("@method", "@target-uri", "x-agentcert-token", "content-digest")
        c("sig good", s())
        c("sig good, no body", s(full[:3]), body=b"")
        c("sig good, alg named", s(alg=httpsig.ALGS[public_jwk(self.key.public_key())["kty"]]))
        c("sig good, other header", s(full + ("content-type",), extra={"content-type": "application/json"}))
        c("sig good, beside a foreign one", {**s(), "signature-input": [
            'bot=("@authority" "signature-agent";key="x");created=1;tag="web-bot-auth"', s()["signature-input"]],
            "signature": ["bot=:AAAA:", s()["signature"]]})
        c("sig body changed", s(), body=b'{"amount": 99}')
        c("sig body added", s(full[:3]), body=b"x")
        c("sig body removed", s(), body=b"")
        c("sig query changed", s(), url=URL.replace("alice", "mallory"))
        c("sig method changed", s(), method="PUT")
        c("sig host changed", s(), url=URL.replace("api", "evil"))
        c("sig other header changed", {**s(full + ("content-type",), extra={"content-type": "application/json"}),
                                       "content-type": "text/plain"})
        gone = s(full + ("content-type",), extra={"content-type": "application/json"})
        del gone["content-type"]
        c("sig other header removed", gone)
        for name in full:
            c(f"sig without {name}", s(tuple(x for x in full if x != name)))
        c("sig repeated component", s(full + ("@method",)))
        c("sig unsupported component", s(full + ("@status",)))
        c("sig upper-case component", s(full + ("X-Foo",), extra={"x-foo": "1"}))
        c("sig component with parameters", {**s(), "signature-input": s()["signature-input"].replace('"@method"', '"@method";req')})
        for name in ("created", "expires", "nonce", "keyid", "tag"):
            c(f"sig without {name}", s(drop=(name,)))
        for name, change in {
            "expired": {"created": NOW - 100, "expires": NOW - 1}, "expires now": {"created": NOW - 60, "expires": NOW},
            "future": {"created": NOW + 61, "expires": NOW + 90}, "too long-lived": {"expires": NOW + 301},
            "backwards": {"expires": NOW - 1, "created": NOW}, "text created": {"created": str(NOW)},
            "wrong keyid": {"keyid": "AAAA"}, "wrong alg": {"alg": "hmac-sha256"}, "foreign tag": {"tag": "web-bot-auth"},
            "short nonce": {"nonce": "abc"},
        }.items():
            c(f"sig {name}", s(**change))
        c("sig other key", s(key=self.other))
        c("sig other key, certificate's keyid", s(key=self.other, keyid=jwk_thumbprint(public_jwk(self.key.public_key()))))
        c("sig two of ours", {**s(), "signature-input": [s()["signature-input"], s()["signature-input"].replace("sig1", "sig2")]})
        c("sig same label twice", {**s(), "signature-input": [s()["signature-input"]] * 2})
        c("sig label mismatch", {**s(), "signature": s()["signature"].replace("sig1", "sig9")})
        c("sig no signature header", {k: v for k, v in s().items() if k != "signature"})
        c("sig digest of other algorithm", {**s(), "content-digest": "sha-512=:AAAA:"})
        c("sig trailing comma", {**s(), "signature-input": s()["signature-input"] + ","})
        c("sig broken but good dpop present", {**s(nonce="abc"), "dpop": d()})
        # --- stapled
        def staple(key=None, sub=AGENT, now=NOW, ttl=120):
            return b64u(json.dumps(build_assertion(key or self.key, sub, now=now, ttl_s=ttl)).encode())
        c("stapled good", {"x-agentcert-proof": staple()})
        c("stapled other key", {"x-agentcert-proof": staple(self.other)})
        c("stapled other subject", {"x-agentcert-proof": staple(sub="ans:example/other")})
        c("stapled expired", {"x-agentcert-proof": staple(now=NOW - 200)})
        c("stapled too old", {"x-agentcert-proof": staple(now=NOW - 301, ttl=9999)})
        c("stapled future", {"x-agentcert-proof": staple(now=NOW + 61)})
        c("stapled unreadable", {"x-agentcert-proof": "%%%"})
        c("nothing", {})

    def fuzz(self, rng, count):
        seeds = [dict(c) for c in self.cases]
        good = [c for c in seeds if "good" in c["name"]]
        self.cases = []
        for n in range(count):
            case = json.loads(json.dumps(rng.choice(good if rng.random() < .8 else seeds)))
            for _ in range(rng.choice((1, 1, 1, 2, 3))):
                self.mutate(rng, case)
            case["name"] = f"fuzz {n}"
            self.cases.append(case)

    @staticmethod
    def mutate(rng, case):
        names = [h for h in case["headers"] if case["headers"][h]]
        alphabet = '"();=:,.-_ abcABC019+/@%?\t\\*'
        kind = rng.randrange(6)
        if kind <= 2 and names:
            name = rng.choice([h for h in names if h != "x-agentcert-token"] or names)
            value = case["headers"][name][0]
            at = rng.randrange(len(value) + 1)
            edit = rng.choice(alphabet)
            value = rng.choice((value[:at] + edit + value[at + 1:], value[:at] + edit + value[at:], value[:at] + value[at + 1:]))
            case["headers"][name][0] = value
        elif kind == 3:
            at = rng.randrange(8, len(case["url"]))
            case["url"] = case["url"][:at] + rng.choice(("/", "/.", "/..", "%2e", "%2F", "%41", "?", "//", "a", ":443", ";")) + case["url"][at:]
        elif kind == 4 and names:
            name = rng.choice(names)
            case["headers"][name] = rng.choice(([], case["headers"][name] * 2, [" " + case["headers"][name][0] + " "]))
            if not case["headers"][name]:
                del case["headers"][name]
        else:
            case["now"] += rng.choice((-400, -61, -60, 59, 60, 61, 119, 120, 121, 299, 301))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fuzz", type=int, default=0)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    groups = []
    for make in (lambda: ec.generate_private_key(ec.SECP256R1()), ed25519.Ed25519PrivateKey.generate):
        maker = Maker(make(), make())
        maker.fixed()
        if args.fuzz:
            maker.fuzz(random.Random(args.seed), args.fuzz)
        for case in maker.cases:
            case["expect"] = python_answer(case, maker.cert)
        groups.append({"key": describe(maker.key), "token": maker.token,
                       "cert_pem": maker.cert.public_bytes(serialization.Encoding.PEM).decode(), "cases": maker.cases})
    json.dump(groups, sys.stdout, indent=None if args.fuzz else 1)


if __name__ == "__main__":
    main()
