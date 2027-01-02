"""HTTP Message Signatures (RFC 9421), signed with the AgentCert's own key.

A small, strict profile. The signature tagged ``agentcert`` must cover ``@method``,
``@target-uri`` (so the query too), ``x-agentcert-token`` and, when there is a body,
``content-digest`` (RFC 9530, sha-256). It must carry ``created``, ``expires``,
``nonce`` and ``keyid``, the RFC 7638 thumbprint of the certificate's key. It may
cover more headers. Signatures with other tags are left alone.
"""
from __future__ import annotations

import base64
import hashlib
import re
import uuid

from .dpop import raw_sign, raw_verify
from .request import (TOKEN_HEADER, ProofError, RequestContext, jwk_thumbprint, public_jwk,
                      replay_key, split_url)

TAG = "agentcert"
MAX_LIFETIME_S = 300
MAX_SKEW_S = 60
ALGS = {"EC": "ecdsa-p256-sha256", "OKP": "ed25519"}

_KEY = re.compile(r"[a-z*][a-z0-9_.*-]*")
_BARE = re.compile(r'"([ !#-\[\]-~]*)"|(-?[0-9]{1,15})(?![0-9.])|:([A-Za-z0-9+/]*={0,2}):|(\?[01])')


class _Reader:
    """The parts of RFC 8941 that Signature, Signature-Input and Content-Digest use."""

    def __init__(self, text):
        if not text or len(text) > 8192:
            raise ProofError("signature headers are missing or too long")
        self.text, self.at = text, 0

    def match(self, pattern):
        m = pattern.match(self.text, self.at)
        if not m:
            raise ProofError("signature headers are malformed")
        self.at = m.end()
        return m

    def take(self, char) -> bool:
        if self.text.startswith(char, self.at):
            self.at += 1
            return True
        return False

    def spaces(self, chars=" "):
        while self.at < len(self.text) and self.text[self.at] in chars:
            self.at += 1

    def bare(self):
        string, integer, binary, boolean = self.match(_BARE).groups()
        if string is not None:
            return string
        if integer is not None:
            return int(integer)
        if binary is not None:
            try:
                return base64.b64decode(binary, validate=True)
            except ValueError as exc:
                raise ProofError("signature headers are malformed") from exc
        return boolean == "?1"

    def params(self):
        out = []
        while self.take(";"):
            self.spaces()
            name = self.match(_KEY).group()
            if any(name == seen for seen, _ in out):
                raise ProofError("signature headers repeat a parameter")
            out.append((name, self.bare() if self.take("=") else True))
        return out

    def inner_list(self):
        if not self.take("("):
            raise ProofError("signature headers are malformed")
        items = []
        while True:
            self.spaces()
            if self.take(")"):
                return items, self.params()
            if items and self.text[self.at - 1] != " ":
                raise ProofError("signature headers are malformed")
            items.append((self.bare(), self.params()))

    def dictionary(self, value):
        out = {}
        while True:
            name = self.match(_KEY).group()
            if name in out or not self.take("="):
                raise ProofError("signature headers are malformed")
            out[name] = value(self)
            self.spaces(" \t")
            if self.at == len(self.text):
                return out
            if not self.take(","):
                raise ProofError("signature headers are malformed")
            self.spaces(" \t")


def _binary(reader):
    value = reader.bare()
    if reader.params() or not isinstance(value, bytes):
        raise ProofError("signature headers are malformed")
    return value


def has_signature(request: RequestContext) -> bool:
    """Is there a signature that claims to be ours? Cheap, and never raises."""
    return f';tag="{TAG}"' in (request.header("signature-input") or "").replace(" ", "")


def _param(value) -> str:
    return str(value) if isinstance(value, int) else f'"{value}"'


def _base(request: RequestContext, components, params) -> bytes:
    origin, path, query = split_url(request.url)
    lines = []
    for name in components:
        if name == "@method":
            value = request.method
        elif name == "@target-uri":
            value = origin + path + query
        elif name.startswith("@"):
            raise ProofError("unsupported component")
        else:
            value = request.header(name)
            if value is None:
                raise ProofError("a signed header is missing")
        lines.append(f'"{name}": {value}')
    inner = " ".join(f'"{name}"' for name in components)
    tail = "".join(f";{k}={_param(v)}" for k, v in params)
    lines.append(f'"@signature-params": ({inner}){tail}')
    try:
        return "\n".join(lines).encode("latin-1")      # http.server hands header bytes over as latin-1
    except UnicodeEncodeError as exc:
        raise ProofError("a signed header is not plain text") from exc


def build(private_key, method: str, url: str, token: str, body: bytes = b"", *, now: int,
          ttl_s: int = 60, nonce: str | None = None, headers: dict | None = None) -> dict:
    """Headers to add to the request. ``headers``: extra ones to sign, sent by the caller."""
    jwk = public_jwk(private_key.public_key())
    added = {}
    components = ["@method", "@target-uri", TOKEN_HEADER]
    if body:
        added["Content-Digest"] = f"sha-256=:{base64.b64encode(hashlib.sha256(body).digest()).decode()}:"
        components.append("content-digest")
    components += [name.lower() for name in headers or {}]
    request = RequestContext.build(method, url, {**(headers or {}), **added, TOKEN_HEADER: token}, body)
    params = [("created", int(now)), ("expires", int(now) + ttl_s), ("nonce", nonce or uuid.uuid4().hex),
              ("keyid", jwk_thumbprint(jwk)), ("alg", ALGS[jwk["kty"]]), ("tag", TAG)]
    signature = raw_sign(private_key, _base(request, components, params))
    inner = " ".join(f'"{c}"' for c in components)
    added["Signature-Input"] = f"sig1=({inner})" + "".join(f";{k}={_param(v)}" for k, v in params)
    added["Signature"] = f"sig1=:{base64.b64encode(signature).decode()}:"
    return added


def check(request: RequestContext, public_key, now: float) -> tuple[str, float]:
    """(one-time key, seconds to remember it), or ProofError."""
    inputs = _Reader(request.header("signature-input")).dictionary(_Reader.inner_list)
    ours = [(label, items, params) for label, (items, params) in inputs.items() if dict(params).get("tag") == TAG]
    if len(ours) != 1:
        raise ProofError("expected exactly one agentcert signature")
    label, items, params = ours[0]
    signature = _Reader(request.header("signature")).dictionary(_binary).get(label)
    if signature is None:
        raise ProofError("signature is missing")

    components = [name for name, _ in items]
    if any(p for _, p in items) or any(not isinstance(c, str) or c != c.lower() for c in components):
        raise ProofError("unsupported component")
    if len(set(components)) != len(components) or len(components) > 32:
        raise ProofError("a component is repeated")
    required = {"@method", "@target-uri", TOKEN_HEADER}
    if request.body_sha256 is None or not request.body_empty:
        required.add("content-digest")
    if not required <= set(components):
        raise ProofError("signature must cover " + ", ".join(sorted(required - set(components))))
    if len(request.headers.get(TOKEN_HEADER) or []) != 1:
        raise ProofError("expected exactly one certificate")

    values = dict(params)
    if any(isinstance(v, (bool, bytes)) for v in values.values()):
        raise ProofError("unsupported signature parameter")
    jwk = public_jwk(public_key)
    thumbprint = jwk_thumbprint(jwk)
    if values.get("keyid") != thumbprint:
        raise ProofError("signature key is not the certificate's key")
    if values.get("alg", ALGS[jwk["kty"]]) != ALGS[jwk["kty"]]:
        raise ProofError("signature has the wrong algorithm")
    created, expires = values.get("created"), values.get("expires")
    if not isinstance(created, int) or not isinstance(expires, int):
        raise ProofError("signature needs created and expires")
    if not 0 < expires - created <= MAX_LIFETIME_S or created - now > MAX_SKEW_S or now > expires:
        raise ProofError("signature is outside its time window")

    if "content-digest" in components:
        if request.body_sha256 is None:
            raise ProofError("the gateway did not pass on the body to check")
        digests = _Reader(request.header("content-digest")).dictionary(_binary)
        if digests.get("sha-256") != request.body_sha256:
            raise ProofError("the body does not match its signed digest")
    if not raw_verify(public_key, signature, _base(request, components, params)):
        raise ProofError("signature is invalid")
    return replay_key(thumbprint, values.get("nonce")), expires - now + 1
