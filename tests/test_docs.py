"""The docs must quote the real test count, or the numbers drift away from the code."""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_docs_quote_the_real_test_count():
    n = len(yaml.safe_load(open(ROOT / "config" / "tests.yaml")))
    assert f"{n} test cases" in (ROOT / "README.md").read_text()
    assert f"{n} cases" in (ROOT / "docs" / "threat-model.md").read_text()


def test_research_report_quotes_the_real_test_count():
    n = len(yaml.safe_load(open(ROOT / "config" / "tests.yaml")))
    assert f"{n} test cases" in (ROOT / "docs" / "research-report.md").read_text()
