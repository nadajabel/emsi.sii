"""Portier (partie 2) : ordre des 7 contrôles, sans Docker.

    python -m pytest api/tests -q
"""

import base64
import copy
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib, ingest  # noqa: E402

DEV_FINGERPRINT = "d1c90cffe462bc92086e78e181b40a7f3b83435ce1d95ac2df8ce6ba4149adba"
FIXTURE_NOW = datetime(2026, 1, 15, 10, 0, 30, tzinfo=timezone.utc)  # les fixtures sont datées 10:00:00Z


def _corpus() -> Path:
    for parent in Path(__file__).resolve().parents:
        for candidate in parent.glob("*/KIT/sample-corpus"):
            return candidate
    pytest.skip("KIT/sample-corpus introuvable")


def load(name: str) -> dict:
    return json.loads((_corpus() / name).read_text(encoding="utf-8"))


def verdict(b, bits=6, fingerprint=DEV_FINGERPRINT, now=FIXTURE_NOW):
    """Renvoie (cause, code) du premier contrôle raté, ou None si les contrôles 1 à 6 passent."""
    try:
        if not ingest.structure_ok(b):
            raise ingest.Rejected("structure", 422)
        ingest.check_batch(b, bits, fingerprint, now)
    except ingest.Rejected as err:
        return err.cause, err.code
    return None


def sign(b: dict, key: ec.EllipticCurvePrivateKey, bits: int = 6) -> dict:
    """Re-signe un lot avec `key`, recalcule hash et PoW (comme un vrai générateur)."""
    b = copy.deepcopy(b)
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    b["public_key"] = base64.b64encode(der).decode()
    b["payload_hash"] = hklib.payload_hash(b["logs"])
    b["signature"] = base64.b64encode(key.sign(hklib.canonical_json(b["logs"]), ec.ECDSA(hashes.SHA256()))).decode()
    b["pow_nonce"] = next(n for n in range(10**7) if hklib.pow_ok(b["pow_challenge"], b["payload_hash"], n, bits))
    b["pow_difficulty"] = bits
    return b


@pytest.mark.parametrize("name", ["01-normal-batch.json", "02-mixed-security-batch.json",
                                  "03-secret-leak-batch.json", "05-replay-first.json"])
def test_valid_fixtures_pass(name):
    assert verdict(load(name)) is None


@pytest.mark.parametrize("name,expected", [("04-invalid-signature-batch.json", 403),
                                           ("07-insufficient-pow-batch.json", 429),
                                           ("08-clock-skew-future.json", 422)])
def test_bad_fixtures_get_expected_code(name, expected):
    assert verdict(load(name))[1] == expected


def test_structure_errors():
    b = load("01-normal-batch.json")
    for broken in ({**b, "extra": 1}, {**b, "logs": []}, {**b, "logs": b["logs"] * 51},
                   {**b, "pow_nonce": True}, {**b, "batch_id": "pas-un-uuid"}, None, [], "texte"):
        assert verdict(broken) == ("structure", 422)
    event = {**b["logs"][0], "status": 600}
    assert verdict({**b, "logs": [event]}) == ("structure", 422)


def test_first_failed_check_wins():
    b = load("01-normal-batch.json")
    # hash faux + signature fausse + horloge fausse : c'est le hash (contrôle 3) qui répond
    tampered = copy.deepcopy(b)
    tampered["logs"][0]["action"] = "modifié"
    tampered["created_at"] = "2030-01-01T00:00:00Z"
    assert verdict(tampered) == ("hash", 422)
    # PoW insuffisante + tout le reste faux : la PoW (contrôle 2) répond avant
    assert verdict(load("07-insufficient-pow-batch.json") | {"created_at": "2030-01-01T00:00:00Z"})[0] == "pow"


def test_other_key_correctly_signed_is_403():
    other = sign(load("01-normal-batch.json"), ec.generate_private_key(ec.SECP256R1()))
    assert verdict(other) == ("key", 403)
    assert verdict(other, fingerprint=hklib.key_fingerprint(other["public_key"])) is None


def test_clock_plus_minus_5_minutes():
    b = load("01-normal-batch.json")
    assert verdict(b, now=FIXTURE_NOW + timedelta(minutes=5)) == ("clock", 422)
    assert verdict(b, now=FIXTURE_NOW - timedelta(minutes=5)) == ("clock", 422)
    assert verdict(b, now=FIXTURE_NOW + timedelta(seconds=89)) is None


def test_server_difficulty_not_client_value():
    b = load("01-normal-batch.json")  # PoW faite à 6 bits
    assert verdict(b, bits=6) is None
    if hklib.leading_zero_bits(hklib.pow_digest(b["pow_challenge"], b["payload_hash"], b["pow_nonce"])) < 8:
        assert verdict(b, bits=8) == ("pow", 429)


def test_pow_window_switches_and_recovers():
    w = ingest.PowWindow()
    assert w.add(20_000, now=0.0) == 6          # 20 000 tout juste : encore 6
    assert w.add(500, now=0.5) == 8             # au-delà de 20 000 dans la seconde : 8
    assert w.count(now=1.4) == 500              # le premier paquet est sorti de la fenêtre
    assert w.required_bits() == 6
    assert w.count(now=3.0) == 0


def test_copy_rows_escape_text_format():
    cleaned = [{"log_id": "l1", "event_ts": datetime(2026, 1, 1, tzinfo=timezone.utc), "source_type": "http",
                "source_node": "n", "src_ip_pseudo": "a", "dst_ip_pseudo": "b", "subject_pseudo": "c",
                "actor_pseudo": "d", "action": "tab\there", "status": 200, "event_type": "normal",
                "content_masked": "ligne1\nligne2 \\ fin\r", "personal": b""},
               {**dict.fromkeys(("log_id", "source_type", "source_node", "src_ip_pseudo", "dst_ip_pseudo",
                                 "subject_pseudo", "actor_pseudo", "action", "event_type"), "x"),
                "event_ts": datetime(2026, 1, 1, tzinfo=timezone.utc), "status": 1, "content_masked": None}]
    data = ingest.copy_rows("b1", cleaned, [b"\x01" * 32, b"\x02" * 32]).decode()
    lines = data.split("\n")
    assert len(lines) == 3 and lines[2] == ""                       # une ligne par événement, rien de cassé
    first = lines[0].split("\t")
    assert len(first) == 15 and first[9] == "tab\\there" and first[12] == "ligne1\\nligne2 \\\\ fin\\r"
    assert lines[1].split("\t")[12] == "\\N"                          # NULL


def test_verified_bytes_produce_official_merkle_leaves():
    batch = load("01-normal-batch.json")
    assert ingest.check_batch(batch, 6, DEV_FINGERPRINT, FIXTURE_NOW) == hklib.merkle_leaves(batch["logs"])
