"""For the agent's side: sign each request with the AgentCert's key.

    signer = AgentSigner(cert_pem, private_key)
    requests.post(url, json=data, auth=signer)          # also works as httpx auth

Signs the method, URL and body (RFC 9421). ``AgentSigner(..., scheme="dpop")`` sends a
DPoP proof instead. Needs the certificate's private key, which never leaves here.
"""
from __future__ import annotations

import base64
import threading
import time
from typing import Callable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import dpop, httpsig


class AgentSigner:
    def __init__(self, cert_pem, private_key, *, scheme: str = "http-signature",
                 renew: Optional[Callable[[], tuple]] = None):
        """``renew`` returns a new (cert_pem, private_key). It is called once a third of
        the certificate's life is left, so short-lived certificates need no restarts."""
        if scheme not in ("http-signature", "dpop"):
            raise ValueError("scheme is http-signature or dpop")
        self.scheme, self._renew, self._lock = scheme, renew, threading.Lock()
        self._load(cert_pem, private_key)

    def _load(self, cert_pem, private_key):
        pem = cert_pem.encode() if isinstance(cert_pem, str) else cert_pem
        if isinstance(private_key, (str, bytes)):
            private_key = serialization.load_pem_private_key(
                private_key.encode() if isinstance(private_key, str) else private_key, None)
        cert = x509.load_pem_x509_certificate(pem)
        start, end = cert.not_valid_before_utc.timestamp(), cert.not_valid_after_utc.timestamp()
        self._current = (base64.b64encode(pem).decode(), private_key)
        self._renew_at, self._expires = end - (end - start) / 3, end

    def _credentials(self):
        if self._renew and time.time() >= self._renew_at:
            with self._lock:
                if time.time() >= self._renew_at:
                    try:
                        self._load(*self._renew())
                    except Exception:
                        if time.time() >= self._expires:
                            raise
                        self._renew_at = time.time() + 30       # still valid: retry soon
        return self._current

    def headers(self, method: str, url: str, body: bytes = b"") -> dict:
        """The headers to add to this one request. Call it again for a retry."""
        token, key = self._credentials()
        now = int(time.time())
        if self.scheme == "dpop":
            return {"X-AgentCert-Token": token, "DPoP": dpop.build(key, method, url, token, now=now)}
        return {"X-AgentCert-Token": token, **httpsig.build(key, method, url, token, body, now=now)}

    def __call__(self, request):
        body = request.content if hasattr(request, "content") else request.body
        if isinstance(body, str):
            body = body.encode()
        if body is not None and not isinstance(body, (bytes, bytearray)):
            raise TypeError("sign needs the whole body; streaming is not supported")
        request.headers.update(self.headers(request.method, str(request.url), bytes(body or b"")))
        return request
