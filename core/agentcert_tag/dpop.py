"""DPoP proofs (RFC 9449), signed with the AgentCert's own key.

The proof format is the RFC's, so any DPoP library can produce one. The pairing is
ours: RFC 9449 binds a proof to an OAuth access token, and here the AgentCert takes
the token's place. ``ath`` is the hash of the ``X-AgentCert-Token`` value, and the
proof's ``jwk`` must be the certificate's key.

Covers the method, scheme, host and path. It does not cover the query or the body;
for those use ``httpsig.py``.
"""
from __future__ import annotations

import hashlib
import json
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from .request import (TOKEN_HEADER, ProofError, RequestContext, b64u, b64u_decode, jwk_thumbprint,
                      public_jwk, replay_key, split_url)

MAX_AGE_S = 120
MAX_SKEW_S = 60
ALGS = {"EC": ("ES256",), "OKP": ("EdDSA", "Ed25519")}


def raw_sign(key, message: bytes) -> bytes:
    """ES256 as r||s, or Ed25519: the signature form that JOSE and RFC 9421 use."""
    if isinstance(key, ec.EllipticCurvePrivateKey):
        r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return key.sign(message)


def raw_verify(public_key, signature: bytes, message: bytes) -> bool:
    if len(signature) != 64:
        return False
    try:
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
            public_key.verify(der, message, ec.ECDSA(hashes.SHA256()))
        else:
            public_key.verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def build(private_key, method: str, url: str, token: str, *, now: int, jti: str | None = None) -> str:
    jwk = public_jwk(private_key.public_key())
    origin, path, _ = split_url(url)
    header = {"typ": "dpop+jwt", "alg": ALGS[jwk["kty"]][0], "jwk": jwk}
    claims = {"jti": jti or str(uuid.uuid4()), "htm": method, "htu": origin + path, "iat": int(now),
              "ath": b64u(hashlib.sha256(token.encode()).digest())}
    signed = ".".join(b64u(json.dumps(part, separators=(",", ":")).encode()) for part in (header, claims))
    return signed + "." + b64u(raw_sign(private_key, signed.encode()))


def _object(part: str) -> dict:
    try:
        value = json.loads(b64u_decode(part).decode())
    except (ValueError, RecursionError) as exc:
        raise ProofError("DPoP proof is not a readable JWT") from exc
    if not isinstance(value, dict):
        raise ProofError("DPoP proof is not a readable JWT")
    return value


def check(request: RequestContext, public_key, now: float) -> tuple[str, float]:
    """(one-time key, seconds to remember it), or ProofError."""
    sent = request.headers.get("dpop") or []
    if len(sent) != 1 or len(sent[0]) > 8192:
        raise ProofError("expected exactly one DPoP proof")
    parts = sent[0].strip().split(".")
    if len(parts) != 3:
        raise ProofError("DPoP proof is not a readable JWT")
    header, claims, signature = _object(parts[0]), _object(parts[1]), b64u_decode(parts[2])

    key = public_jwk(public_key)
    if header.get("typ") != "dpop+jwt" or header.get("alg") not in ALGS[key["kty"]] or "crit" in header:
        raise ProofError("DPoP proof has the wrong type or algorithm")
    thumbprint = jwk_thumbprint(key)
    if jwk_thumbprint(header.get("jwk")) != thumbprint or "d" in header["jwk"]:
        raise ProofError("DPoP key is not the certificate's key")
    if not raw_verify(public_key, signature, f"{parts[0]}.{parts[1]}".encode()):
        raise ProofError("DPoP signature is invalid")

    if claims.get("htm") != request.method:
        raise ProofError("DPoP proof is for another method")
    if split_url(claims.get("htu"))[:2] != split_url(request.url)[:2]:
        raise ProofError("DPoP proof is for another URL")
    token = request.headers.get(TOKEN_HEADER) or []
    if len(token) != 1 or claims.get("ath") != b64u(hashlib.sha256(token[0].encode()).digest()):
        raise ProofError("DPoP proof is for another certificate")
    iat = claims.get("iat")
    if isinstance(iat, bool) or not isinstance(iat, (int, float)) or not -MAX_SKEW_S <= now - iat <= MAX_AGE_S:
        raise ProofError("DPoP proof is outside its time window")
    return replay_key(thumbprint, claims.get("jti")), iat + MAX_AGE_S - now + 1
