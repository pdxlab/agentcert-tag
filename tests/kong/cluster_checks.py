"""One proof, two Kong nodes, one Redis: it must get in once, whichever node it meets."""
import sys
from concurrent.futures import ThreadPoolExecutor

sys.argv = [""]

source = open("/agent_checks.py").read().split("AGENT = ")[0]      # the helpers, not the checks
exec(source)  # noqa: S102

URL = "https://api.example.com/pay"
key, cert = issue("ans:example/cluster-agent/production")  # noqa: F821
signer = AgentSigner(cert["cert_pem"], key)  # noqa: F821
nodes = ["http://kong:8000/pay", "http://kong-b:8000/pay"]
for first, second in (nodes, nodes[::-1]):
    headers = signer.headers("POST", URL, b"x")
    check(f"first use at {first}", 200, post(first, b"x", headers))  # noqa: F821
    check(f"again at {second}", 403, post(second, b"x", headers))  # noqa: F821
for _ in range(10):
    headers = signer.headers("POST", URL, b"x")
    with ThreadPoolExecutor(20) as pool:
        codes = [c for c, _ in pool.map(lambda i: post(nodes[i % 2], b"x", headers), range(20))]  # noqa: F821
    check(f"20 at once over both nodes: {codes.count(200)} got in", 200, (200 if codes.count(200) == 1 else 500, str(codes)))  # noqa: F821
sys.exit(1 if failed else 0)  # noqa: F821
