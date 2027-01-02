"""The HTTP request a proof is checked against, and the one-time-use store."""
from __future__ import annotations

import base64
import hashlib
import heapq
import json
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

TOKEN_HEADER = "x-agentcert-token"


class ProofError(ValueError):
    """The proof is not acceptable. The message says why."""


class ReplayStoreError(RuntimeError):
    """The one-time-use store cannot answer, so the fail policy decides."""


# ---- request ---------------------------------------------------------------

_URL = re.compile(r"(https?)://([^/?#\s@\\]+)(/[^?#\s\\]*)?(\?[^#\s]*)?\Z", re.I | re.A)
_HOST = re.compile(r"(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::(\d{1,5}))?\Z", re.I | re.A)
_UNRESERVED = re.compile(r"[A-Za-z0-9._~-]\Z", re.A)


def _normalize_path(path: str) -> str:
    """RFC 3986 section 6.2.2: percent-encoding and dot segments."""
    def one(m):
        char = chr(int(m.group(1), 16))
        return char if _UNRESERVED.match(char) else "%" + m.group(1).upper()
    path = re.sub(r"%([0-9A-Fa-f]{2})", one, path or "/")
    out = []
    parts = path.split("/")[1:]
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        if part in (".", ".."):
            if part == ".." and out:
                out.pop()
            if last:
                out.append("")
        else:
            out.append(part)
    return "/" + "/".join(out)


def split_url(url: str) -> tuple[str, str, str]:
    """(origin, path, query) in normal form. The query keeps its bytes and its '?'."""
    m = _URL.match(url) if isinstance(url, str) and len(url) <= 8192 and url.isascii() else None
    host = _HOST.match(m.group(2)) if m else None
    if not host:
        raise ProofError("unusable URL")
    scheme, port = m.group(1).lower(), host.group(2)
    origin = f"{scheme}://{host.group(1).lower()}"
    if port and int(port) != {"http": 80, "https": 443}[scheme]:
        origin += f":{int(port)}"
    return origin, _normalize_path(m.group(3)), m.group(4) or ""


@dataclass
class RequestContext:
    """What the gateway itself saw. ``url`` must use the origin callers know:
    behind a load balancer, configure it instead of trusting the Host header."""
    method: str
    url: str
    headers: dict = field(default_factory=dict)      # lower-case name -> list of values
    body_sha256: Optional[bytes] = None              # None: the gateway did not see the body
    body_empty: bool = True

    @classmethod
    def build(cls, method: str, url: str, headers, body: Optional[bytes]) -> "RequestContext":
        """``headers`` is a mapping or (name, value) pairs; repeated names are kept."""
        grouped: dict = {}
        for name, value in (headers.items() if hasattr(headers, "items") else headers):
            grouped.setdefault(name.lower(), []).extend(value if isinstance(value, list) else [value])
        return cls(method, url, grouped,
                   None if body is None else hashlib.sha256(body).digest(), not body)

    def header(self, name: str) -> Optional[str]:
        values = self.headers.get(name)
        return ", ".join(v.strip(" \t") for v in values) if values else None


# ---- keys ------------------------------------------------------------------

def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64u_decode(text) -> bytes:
    # The stdlib decoder skips characters it does not know. A verifier must not.
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text) or len(text) % 4 == 1:
        raise ProofError("bad base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def public_jwk(key) -> dict:
    """The public JWK for a P-256 or Ed25519 key, the two that request proofs support."""
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        n = key.public_numbers()
        return {"crv": "P-256", "kty": "EC", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}
    if isinstance(key, ed25519.Ed25519PublicKey):
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {"crv": "Ed25519", "kty": "OKP", "x": b64u(raw)}
    raise ProofError("request proofs need a P-256 or Ed25519 certificate key")


def jwk_thumbprint(jwk) -> str:
    """RFC 7638. Only the members that define the key take part."""
    names = {"EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x")}.get(
        jwk.get("kty") if isinstance(jwk, dict) else None)
    if not names or not all(isinstance(jwk.get(n), str) and re.fullmatch(r"[A-Za-z0-9_-]+", jwk[n]) for n in names):
        raise ProofError("unsupported JWK")
    return b64u(hashlib.sha256(json.dumps({n: jwk[n] for n in names}, separators=(",", ":")).encode()).digest())


# ---- one-time use ----------------------------------------------------------

class MemoryReplayStore:
    """One process. Full means refuse, never forget: forgetting would allow a replay."""

    def __init__(self, max_entries: int = 200_000):
        self.max_entries = max_entries
        self._until: dict = {}
        self._queue: list = []
        self._lock = threading.Lock()

    def add(self, key: str, ttl_s: float) -> bool:
        """True the first time a key is seen, False while it is remembered."""
        now = time.time()
        with self._lock:
            while self._queue and self._queue[0][0] <= now:
                self._until.pop(heapq.heappop(self._queue)[1], None)
            if key in self._until:
                return False
            if len(self._until) >= self.max_entries:
                raise ReplayStoreError("one-time-use store is full")
            self._until[key] = now + ttl_s
            heapq.heappush(self._queue, (now + ttl_s, key))
            return True


class RedisReplayStore:
    """Shared by every gateway that points at the same Redis. Needs ``pip install redis``."""

    def __init__(self, url: str, prefix: str = "agentcert:used:"):
        import redis
        self._redis = redis.Redis.from_url(url, socket_timeout=0.25, socket_connect_timeout=0.25)
        self._prefix = prefix

    def add(self, key: str, ttl_s: float) -> bool:
        try:
            return bool(self._redis.set(self._prefix + key, 1, nx=True, ex=max(1, int(ttl_s) + 1)))
        except Exception as exc:
            raise ReplayStoreError(f"one-time-use store unreachable: {type(exc).__name__}") from exc


def replay_key(thumbprint: str, nonce) -> str:
    if not isinstance(nonce, str) or not 8 <= len(nonce) <= 256:
        raise ProofError("the proof needs a unique ID of 8 to 256 characters")
    return hashlib.sha256(f"{thumbprint}|{nonce}".encode("utf-8", "surrogatepass")).hexdigest()
