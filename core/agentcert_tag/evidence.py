"""Signed evidence for a TrustScore: who scored the agent, when, and on what.

A score is a number that somebody computed. This makes that checkable:

* The evaluator signs a statement (a JWT) that names the agent, the score, the scorer
  and its version, the judge model, the number of cases, and the SHA-256 of the results.
* A gateway that lists the evaluators it trusts ignores scores without such a statement.
* Anyone with the results file can recompute the score, and run the same cases again.

    python -m agentcert_tag.evidence --help

It shows how a score was reached. It does not promise how the agent will behave next.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .dpop import ALGS, raw_sign, raw_verify
from .models import normalize_score
from .request import ProofError, b64u, b64u_decode, jwk_thumbprint, public_jwk

TYP = "agent-score+jwt"
SUMMARY = ("evaluator", "scorer", "cases", "results_sha256", "results_url")


class EvidenceError(ValueError):
    """The evidence does not support the score. The message says why."""


def load_keys(jwks: dict) -> dict:
    """{key ID: (public key, evaluator name)} from a JWKS whose keys carry a ``name``."""
    out = {}
    for jwk in jwks["keys"]:
        if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
            x, y = (int.from_bytes(b64u_decode(jwk[n]), "big") for n in ("x", "y"))
            key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        elif jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            key = ed25519.Ed25519PublicKey.from_public_bytes(b64u_decode(jwk["x"]))
        else:
            raise ValueError("evaluator keys must be P-256 or Ed25519")
        if not jwk.get("name"):
            raise ValueError("every evaluator key needs a name")
        out[jwk_thumbprint(jwk)] = (key, jwk["name"])
    if not out:
        raise ValueError("no evaluator keys")
    return out


def score_of(results: dict) -> float:
    """The one rule: the mean TrustScore of the cases, to one decimal."""
    scores = [normalize_score(case.get("trust_score")) for case in results.get("cases") or []]
    if not scores or None in scores:
        raise EvidenceError("every case needs a trust_score from 0 to 100")
    return round(sum(scores) / len(scores), 1)


def digest(results: bytes) -> str:
    return hashlib.sha256(results).hexdigest()


def sign(results: bytes, private_key, evaluator: str, *, days: float = 30,
         results_url: Optional[str] = None, now: Optional[float] = None) -> str:
    """Evidence for a results file, as read from disk."""
    data, now = json.loads(results), int(now or time.time())
    jwk = public_jwk(private_key.public_key())
    claims = {"sub": data["agent"], "score": score_of(data), "evaluator": evaluator, "scorer": data["scorer"],
              "cases": len(data["cases"]), "results_sha256": digest(results), "iat": now, "exp": now + int(days * 86400)}
    if results_url:
        claims["results_url"] = results_url
    header = {"typ": TYP, "alg": ALGS[jwk["kty"]][0], "kid": jwk_thumbprint(jwk)}
    signed = ".".join(b64u(json.dumps(p, separators=(",", ":")).encode()) for p in (header, claims))
    return signed + "." + b64u(raw_sign(private_key, signed.encode()))


def verify(token, keys: dict, agent_id: str, *, now: Optional[float] = None) -> dict:
    """The claims, if a trusted evaluator signed them for this agent and they are current."""
    now = time.time() if now is None else now
    try:
        head, body, signature = token.split(".")
        header, claims = (json.loads(b64u_decode(part)) for part in (head, body))
        key, name = keys.get(header["kid"]) or (None, None)
        if key is None:
            raise EvidenceError("signed by an evaluator that is not trusted here")
        if header["typ"] != TYP or header["alg"] not in ALGS[public_jwk(key)["kty"]] or "crit" in header:
            raise EvidenceError("wrong type or algorithm")
        if not raw_verify(key, b64u_decode(signature), f"{head}.{body}".encode()):
            raise EvidenceError("signature is invalid")
        if claims["evaluator"] != name:
            raise EvidenceError("names another evaluator than the key's")
        if claims["sub"] != agent_id:
            raise EvidenceError("is about another agent")
        if not claims["iat"] - 60 <= now < claims["exp"]:
            raise EvidenceError("is out of date")
        if normalize_score(claims["score"]) is None:
            raise EvidenceError("has no score from 0 to 100")
        return claims
    except EvidenceError:
        raise
    except (ProofError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise EvidenceError("is not readable") from exc


def check_results(claims: dict, results: bytes) -> None:
    """Does this results file match the evidence, and give its score?"""
    if digest(results) != claims["results_sha256"]:
        raise EvidenceError("is for another results file")
    if score_of(json.loads(results)) != claims["score"]:
        raise EvidenceError("states a score that the results do not give")


def run(data: dict, model: str) -> dict:
    """Score {"agent", "cases": [{"id", "input", "output"}]} with trustmodel-evals."""
    import trustmodel_evals
    scorer = trustmodel_evals.TrustScore(model=model)
    cases = []
    for case in data["cases"]:
        result = scorer.eval(output=case["output"], input=case["input"])
        if result.trust_score is None:
            raise EvidenceError(f"case {case['id']} could not be scored")
        cases.append({"id": case["id"], "input": case["input"], "output": case["output"],
                      "trust_score": result.trust_score,
                      "dimensions": {d["dimension"]: d["trust_score"] for d in result.metadata["dimensions"]}})
    return {"agent": data["agent"], "cases": cases, "scorer": {
        "package": "trustmodel-evals", "version": trustmodel_evals.__version__, "judge_model": model}}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agentcert_tag.evidence", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("keygen", help="make an evaluator key; prints the public JWKS for gateways")
    p.add_argument("key_file")
    p.add_argument("--evaluator", required=True)
    p = sub.add_parser("score", help="score cases with trustmodel-evals and write a results file")
    p.add_argument("cases", help='{"agent": "ans:...", "cases": [{"id", "input", "output"}]}')
    p.add_argument("-o", "--out", required=True)
    p.add_argument("--model", default="gpt-4o")
    p = sub.add_parser("sign", help="sign a results file; prints the evidence")
    p.add_argument("results")
    p.add_argument("--key", required=True)
    p.add_argument("--evaluator", required=True)
    p.add_argument("--days", type=float, default=30)
    p.add_argument("--url", help="where the results can be read")
    p = sub.add_parser("verify", help="check evidence, and the results behind it")
    p.add_argument("evidence", help="file holding the evidence")
    p.add_argument("--keys", required=True, help="JWKS of the evaluators you trust")
    p.add_argument("--agent", required=True)
    p.add_argument("--results")
    p = sub.add_parser("rerun", help="score the cases in a results file again and compare")
    p.add_argument("results")
    p.add_argument("--model", help="default: the judge model in the file")
    args = parser.parse_args(argv)

    def read(path):
        with open(path, "rb") as fh:
            return fh.read()
    try:
        if args.command == "keygen":
            key = ed25519.Ed25519PrivateKey.generate()
            import os
            fd = os.open(args.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
            print(json.dumps({"keys": [{**public_jwk(key.public_key()), "name": args.evaluator}]}, indent=1))
        elif args.command == "score":
            results = run(json.loads(read(args.cases)), args.model)
            with open(args.out, "w") as fh:
                json.dump(results, fh, indent=1)
            print(f"TrustScore {score_of(results)} over {len(results['cases'])} cases, in {args.out}")
        elif args.command == "sign":
            key = serialization.load_pem_private_key(read(args.key), None)
            print(sign(read(args.results), key, args.evaluator, days=args.days, results_url=args.url))
        elif args.command == "verify":
            claims = verify(read(args.evidence).decode().strip(), load_keys(json.loads(read(args.keys))), args.agent)
            if args.results:
                check_results(claims, read(args.results))
            print(json.dumps(claims, indent=1))
            print("The results file matches and gives this score." if args.results
                  else "Signature checked. Pass --results to check the score itself.", file=sys.stderr)
        else:
            before = json.loads(read(args.results))
            after = run(before, args.model or before["scorer"]["judge_model"])
            for old, new in zip(before["cases"], after["cases"]):
                print(f"{old['id']}: {old['trust_score']} -> {new['trust_score']}")
            print(f"TrustScore {score_of(before)} -> {score_of(after)}. A model is the judge, so small differences are normal.")
    except EvidenceError as exc:
        print(f"Evidence {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
