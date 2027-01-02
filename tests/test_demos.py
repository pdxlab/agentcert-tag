"""The demos are the first thing a visitor runs, so they are tested like code."""
import os
import subprocess
import sys

DEMO = os.path.join(os.path.dirname(__file__), "..", "demo")


def _run(name):
    r = subprocess.run([sys.executable, os.path.join(DEMO, name)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_closed_loop():
    assert "All four behaved as expected." in _run("run_closed_loop.py")


def test_caught():
    before, after = _run("caught.py").split("WITH CHANNEL MONITOR")
    assert all(f"builder-{i}" in before for i in (1, 2, 3))
    assert "builder-1" in after and "builder-2" not in after and "builder-3" not in after
    assert "2 of 3 held back" in after
