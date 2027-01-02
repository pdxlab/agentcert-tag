"""Good and bad agents against the Kong demo. Run with ./e2e.sh.

Every line is a real HTTP request to Kong. The certificates come from the demo's
throwaway CA, and the signing is agentcert_tag's own client.
"""
import base64
import json
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from agentcert_tag import AgentSigner, build_assertion
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

CA, KONG = "http://mock-trustmodel:9000", "http://kong:8000"
failed = 0


def post(url, body, headers=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, body, headers or {}), timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def issue(name, score=87):
    """A new key and its certificate. The CA only ever sees the public half."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key, hashes.SHA256())
    _, body = post(f"{CA}/v1/agentcert/issue/", json.dumps({
        "agent_uri": name, "initial_score": score,
        "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode()}).encode())
    return key, json.loads(body)


def check(what, want, answer, text=""):
    global failed
    code, body = answer
    ok = code == want and text in body
    failed += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {code}  {what}" + ("" if ok else f"\n      wanted {want} {text!r}, got {body[:300]}"))


AGENT = "ans:example/demo-agent/production"
key, cert = issue(AGENT)
signer, dpop = AgentSigner(cert["cert_pem"], key), AgentSigner(cert["cert_pem"], key, scheme="dpop")
token = {"X-AgentCert-Token": base64.b64encode(cert["cert_pem"].encode()).decode()}
pay, body = f"{KONG}/pay?to=alice", b'{"amount": 10}'

print("Let in")
check("signed request (RFC 9421)", 200, post(pay, body, signer.headers("POST", pay, body)), '"x-agentcert-proof-type": "http-signature"')
check("DPoP (RFC 9449)", 200, post(pay, body, dpop.headers("POST", pay)), '"x-agentcert-proof-type": "dpop"')
big = b"x" * 300_000
check("signed 300 KB body", 200, post(pay, big, signer.headers("POST", pay, big)))

print("\nCaptured and sent again")
captured = signer.headers("POST", pay, body)
check("first use", 200, post(pay, body, captured))
check("the same request again", 403, post(pay, body, captured))
check("with another body", 403, post(pay, b'{"amount": 9999}', signer.headers("POST", pay, body)))
check("with a large body changed at the end", 403, post(pay, big[:-1] + b"y", signer.headers("POST", pay, big)))
check("with another query", 403, post(pay.replace("alice", "mallory"), body, signer.headers("POST", pay, body)))
check("a DPoP proof on another path", 403, post(f"{KONG}/refund", body, dpop.headers("POST", pay)))
captured = dpop.headers("POST", pay)
with ThreadPoolExecutor(40) as pool:
    codes = [code for code, _ in pool.map(lambda _: post(pay, body, captured), range(40))]
check(f"40 at once: {codes.count(200)} got in", 200, (200 if codes.count(200) == 1 and codes.count(403) == 39 else 500, str(codes)))

print("\nPretending to be the agent")
check("no certificate", 403, post(pay, body))
check("copied certificate, no proof", 403, post(pay, body, token))
thief = AgentSigner(cert["cert_pem"], ec.generate_private_key(ec.SECP256R1()))
check("copied certificate, other key", 403, post(pay, body, thief.headers("POST", pay, body)))
old = base64.urlsafe_b64encode(json.dumps(build_assertion(key, AGENT)).encode()).decode()
check("older proof that can be replayed", 403, post(pay, body, {**token, "X-AgentCert-Proof": old}))

print("\nOut of date or not good enough")
real = time.time
for what, shift in (("signed 10 minutes ago", -600), ("dated 1 hour ahead", 3600)):
    time.time = lambda: real() + shift
    headers = signer.headers("POST", pay, body)
    time.time = real
    check(what, 403, post(pay, body, headers))
gone_key, gone = issue("ans:example/retired-agent/production")
post(f"{CA}/v1/agentcert/revoke/", json.dumps({"serial_hex": gone["serial_hex"]}).encode())
check("revoked certificate", 403, post(pay, body, AgentSigner(gone["cert_pem"], gone_key).headers("POST", pay, body)), "REVOKED")
live_key, live = issue("ans:example/live-agent/production")
live_signer = AgentSigner(live["cert_pem"], live_key)
check("working agent", 200, post(pay, body, live_signer.headers("POST", pay, body)))
post(f"{CA}/v1/agentcert/revoke/", json.dumps({"serial_hex": live["serial_hex"]}).encode())
start = time.time()
while (answer := post(pay, body, live_signer.headers("POST", pay, body)))[0] == 200 and time.time() - start < 20:
    time.sleep(0.25)
check(f"revoked while working: stopped after {time.time() - start:.1f} s", 403, answer, "REVOKED")
low_key, low = issue("ans:example/low-score-agent/production", score=60)
check("TrustScore 60, minimum 75", 403, post(pay, body, AgentSigner(low["cert_pem"], low_key).headers("POST", pay, body)), "below the minimum of 75")

print(f"\n{failed} failed" if failed else "\nAll as expected.")
sys.exit(1 if failed else 0)
