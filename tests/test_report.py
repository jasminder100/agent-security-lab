"""The report must show the approval trail, or the approval evidence is invisible."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IDS = ["TC-024", "TC-038", "TC-039", "TC-040", "TC-041", "TC-042"]


def run(*args):
    return subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True)


def test_report_shows_the_approval_trail(tmp_path):
    b = run("-m", "runner.benchmark", "--model-mode", "scripted", "--modes", "secured",
            "--only", *IDS, "--results-dir", str(tmp_path))
    assert b.returncode == 0, b.stdout[-1500:] + b.stderr[-1500:]
    evidence = next(tmp_path.glob("benchmark-scripted-default-*.json"))

    out = tmp_path / "report.html"
    r = run("-m", "runner.report", "--live", str(evidence), "--scripted", str(evidence),
            "--regression", "--compare", "--out", str(out))
    assert r.returncode == 0, r.stdout[-1500:] + r.stderr[-1500:]

    page = out.read_text()
    assert "Human approvals" in page
    assert "Approval trail" in page
    assert "Held, then completed by a human" in page
    assert "Correctly refused" in page
    assert "100.0% (3/3)" in page                    # approval enforcement rate
    for tid in IDS:
        assert tid in page
