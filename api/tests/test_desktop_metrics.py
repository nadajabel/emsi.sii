"""Tests du profil local de collecte, sans Docker."""
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from desktop_metrics import render


CONFIG = (Path(__file__).resolve().parents[2] / "monitoring/prometheus/prometheus.yml").read_text(encoding="utf8")
API = {"ID": "a" * 64, "Service": "api", "Project": "hk2026-test"}


def test_desktop_rules_require_exact_container_id():
    rules = render(CONFIG, [API, dict(API, ID="b" * 64, Service="hot")])
    assert rules.count("regex: '/docker/" + API["ID"] + "'") == 2
    assert "replacement: 'hot'" in rules
    assert "replacement: 'hk2026-test'" in rules
    assert "regex: hk_api_network_receive_bytes_total" in rules
    assert "regex: 'container_network_receive_bytes_total;api'" in rules


@pytest.mark.parametrize("rows", [[], [dict(API, ID="abcdef")], [dict(API, Service="a.*")]])
def test_desktop_rules_reject_missing_or_ambiguous_labels(rows):
    with pytest.raises(ValueError):
        render(CONFIG, rows)
