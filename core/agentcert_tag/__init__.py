"""agentcert_tag — TrustModel TAG verification core (reference implementation).

Turn any gateway/firewall into a verifier of AgentCert (X.509) + TrustScore.
See spec/verification-core.md for the language-agnostic contract.
"""
from .client import AgentSigner
from .models import (
    Attestation,
    TrustScore,
    TrustTier,
    VerificationResult,
    VerificationStatus,
    normalize_score,
)
from .pop import build_assertion, decode_proof
from .request import MemoryReplayStore, RedisReplayStore, RequestContext
from .trust import HttpTrustSource, InMemoryTrustSource, Reputation, TrustSource
from .verify import Carriage, DEFAULT_REVOCATION_MAX_STALENESS_S, FailMode, Mode, Proof, Verifier

__version__ = "0.1.0"
__all__ = [
    "Verifier", "Mode", "FailMode", "Carriage", "DEFAULT_REVOCATION_MAX_STALENESS_S",
    "TrustSource", "HttpTrustSource", "InMemoryTrustSource", "Reputation",
    "VerificationResult", "VerificationStatus", "TrustScore", "TrustTier", "Attestation",
    "build_assertion", "decode_proof", "normalize_score",
    "AgentSigner", "Proof", "RequestContext", "MemoryReplayStore", "RedisReplayStore",
]
