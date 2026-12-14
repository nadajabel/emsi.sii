"""Partie 5 : règles d'accès forensique et chaînage de l'audit (sans Docker)."""

import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
pytest.importorskip("minio")  # forensics importe archive (client MinIO) : test lancé dans le conteneur api
from app import audit, forensics, hklib  # noqa: E402

GOOD = {"x-hk-role": "investigator", "x-hk-case-id": "DOSSIER-2026-001", "x-hk-reason": "Enquête sur intrusion SSH du 14/12"}
SETTINGS = SimpleNamespace(approval_a="aaa", approval_b="bbb")


@pytest.mark.parametrize("missing,reason", [("x-hk-role", "role"), ("x-hk-case-id", "case"), ("x-hk-reason", "reason")])
def test_each_missing_header_is_denied_with_its_reason(missing, reason):
    headers = {k: v for k, v in GOOD.items() if k != missing}
    with pytest.raises(forensics.Denied) as err:
        forensics.check_headers(headers)
    assert err.value.reason == reason and err.value.code == 403


def test_wrong_role_and_short_or_long_reason_denied():
    for bad in ({**GOOD, "x-hk-role": "admin"}, {**GOOD, "x-hk-reason": "trop court"},
                {**GOOD, "x-hk-reason": "x" * 301}, {**GOOD, "x-hk-case-id": "   "}):
        with pytest.raises(forensics.Denied):
            forensics.check_headers(bad)
    assert forensics.check_headers(GOOD)[1] == "DOSSIER-2026-001"


def test_two_approvals_needed():
    assert forensics.approvals({}, SETTINGS) == "none"
    assert forensics.approvals({"x-hk-approval-a": "aaa"}, SETTINGS) == "partial"
    assert forensics.approvals({"x-hk-approval-a": "aaa", "x-hk-approval-b": "faux"}, SETTINGS) == "partial"
    assert forensics.approvals({"x-hk-approval-a": "aaa", "x-hk-approval-b": "bbb"}, SETTINGS) == "both"
    assert forensics.approvals({"x-hk-approval-a": "", "x-hk-approval-b": ""}, SimpleNamespace(approval_a="", approval_b="")) == "partial"


def test_export_guard():
    guard = forensics.ExportGuard()
    guard.check("c1", 1, 100)
    for page, size in ((1, 101), (6, 100), (51, 10)):
        with pytest.raises(forensics.Denied) as err:
            guard.check("c1", page, size)
        assert err.value.reason == "export"
    guard.record("c1", 1000)
    with pytest.raises(forensics.Denied):
        guard.check("c1", 1, 10)
    guard.check("c2", 1, 10)  # un autre dossier n'est pas touché


def test_query_kinds():
    assert forensics.where_clause("0b4f6f6e-1111-4222-8333-444455556666")[1][0] == "0b4f6f6e-1111-4222-8333-444455556666"
    assert len(forensics.where_clause("0123456789abcdef")[1]) == 4
    assert forensics.where_clause("a" * 64) is not None
    assert forensics.where_clause("%") is None and forensics.where_clause("198.51.100.7") is None


def test_audit_line_hash_chains_and_detects_tampering():
    at = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
    h1 = audit.line_hash(hklib.GENESIS_HASH, at, "erase", None, None, None, "success", {"subject_ref": "abc"})
    h2 = audit.line_hash(h1, at, "forensic_search", "investigator", "D1", "x" * 20, "allowed", {})
    assert h1 != h2 and len(h2) == 64
    assert audit.line_hash(hklib.GENESIS_HASH, at, "erase", None, None, None, "success", {"subject_ref": "abd"}) != h1
