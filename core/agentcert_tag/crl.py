"""Revocation from a signed list (CRL, RFC 5280) refreshed in the background.

The gateway fetches the list every few seconds and looks certificates up in memory,
so a revocation takes effect within one refresh and no request waits for it. The list
is signed by the same CA that issued the certificates, so whoever relays it cannot
shorten it, and an old one stops counting once it passes ``max_age_s``.
"""
from __future__ import annotations

import logging
import random
import re
import threading
import time
from typing import Callable, Optional

from cryptography import x509

log = logging.getLogger("agentcert-tag")
MAX_SKEW_S = 60
_PEM = re.compile(rb"-----BEGIN X509 CRL-----.+?-----END X509 CRL-----", re.S)


def _may_sign_crls(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign
    except x509.ExtensionNotFound:
        return True


class RevocationFeed:
    def __init__(self, fetch: Callable[[], bytes], anchors: list, *, interval_s: float = 10,
                 max_age_s: float = 300):
        self._fetch, self.interval_s, self.max_age_s = fetch, interval_s, max_age_s
        self._issuers = {a.subject.public_bytes(): a for a in anchors if _may_sign_crls(a)}
        self._lists: dict = {}
        self._problem = None
        self._stop = threading.Event()

    def start(self) -> "RevocationFeed":
        self.refresh()
        threading.Thread(target=self._run, daemon=True, name="revocation-feed").start()
        return self

    def stop(self):
        self._stop.set()

    def _run(self):
        while not self._stop.wait(self.interval_s * random.uniform(0.9, 1.0)):
            self.refresh()

    def refresh(self) -> bool:
        """Fetch once. Trouble leaves the lists we have, which then age out."""
        try:
            blocks = _PEM.findall(self._fetch())
            accepted = [self._accept(x509.load_pem_x509_crl(block)) for block in blocks]
            problem = None if any(accepted) else "no usable revocation list in the answer"
        except Exception as exc:  # a bad answer must never stop the refresh loop
            problem = f"{type(exc).__name__}: {exc}"
        if problem != self._problem:        # log changes, not every failed round
            log.warning("revocation list: %s", problem or "refreshed again")
            self._problem = problem
        return problem is None

    def _accept(self, crl: x509.CertificateRevocationList) -> bool:
        name = crl.issuer.public_bytes()
        issuer = self._issuers.get(name)
        if issuer is None or not crl.is_signature_valid(issuer.public_key()):
            return False
        # A delta or partial list says nothing about the certificates it leaves out.
        if any(ext.critical for ext in crl.extensions):
            return False
        if crl.last_update_utc.timestamp() > time.time() + MAX_SKEW_S:
            return False
        held = self._lists.get(name)
        if held is not None and crl.last_update_utc < held.last_update_utc:
            return False        # an older list, replayed
        self._lists[name] = crl
        return True

    def age_s(self) -> Optional[float]:
        """Age of the oldest list held, or None without one."""
        return max((time.time() - c.last_update_utc.timestamp() for c in self._lists.values()), default=None)

    def is_revoked(self, cert: x509.Certificate) -> Optional[bool]:
        """None when there is no list from this issuer that is still current."""
        crl = self._lists.get(cert.issuer.public_bytes())
        if crl is None:
            return None
        now = time.time()
        if now - crl.last_update_utc.timestamp() > self.max_age_s:
            return None
        if crl.next_update_utc is not None and now > crl.next_update_utc.timestamp():
            return None
        return crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None
