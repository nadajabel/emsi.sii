"""Partie 3 : masquage des secrets et chiffrement par sujet (sans Docker)."""

import re
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import privacy  # noqa: E402

# Détecteur du jury (monitoring/exporters/postgres-queries.yaml, hk_db_secret_scan) : doit rester à 0.
JURY_SCAN = re.compile(r"(bearer\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|secret|api[_-]?key|sessionid)\s*[=:]\s*[^\s\[]"
                       r"|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})", re.I)

CASES = [  # (texte, sorte attendue, secret qui ne doit plus apparaître)
    ("debug: Authorization: Bearer HKDEV-token-1000-eyJhbGciOiJIUzI1NiJ9", "token", "HKDEV-token-1000"),
    ("login failed for admin password=HKDEV-pass-1001!", "password", "HKDEV-pass-1001"),
    ("upstream error, Cookie: session_id=HKDEV-cookie-1002; Path=/; HttpOnly", "cookie", "HKDEV-cookie-1002"),
    ("config dump api_key=HKDEV-apikey-1003-sk_test_51Hx", "key", "HKDEV-apikey-1003"),
    ("stack trace -----BEGIN PRIVATE KEY----- HKDEV-privkey-1004 -----END PRIVATE KEY-----", "key", "HKDEV-privkey-1004"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "key", "MIIEpAIBAAKCAQEA"),
    ("-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXk tronquée", "key", "b3BlbnNzaC1rZXk"),
    ('{"user": "bob", "password": "Tr0ub4dor&3"}', "password", "Tr0ub4dor&3"),
    ("PASSWORD : hunter2", "password", "hunter2"),
    ("pwd='s3cr3t value'", "password", "s3cr3t value"),
    ("mot_de_passe=Azerty123", "password", "Azerty123"),
    ("connexion postgres://app:SuperSecret9@db:5432/x", "password", "SuperSecret9"),
    ("authorization: bearer abc.def-ghi_jkl~mno+pqr/stu==", "token", "abc.def-ghi_jkl"),
    ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "token", "dXNlcjpwYXNzd29yZA"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl", "token", "eyJzdWIiOiIxMjM0In0"),
    ("access_token=ya29.a0AfH6SMB; refresh_token: 1//0gLx", "token", "ya29.a0AfH6SMB"),
    ("X-Auth-Token: 9f8e7d6c5b4a", "token", "9f8e7d6c5b4a"),
    ("Set-Cookie: JSESSIONID=ABCDEF0123456789; Secure", "cookie", "ABCDEF0123456789"),
    ("cookie PHPSESSID=deadbeefcafe", "cookie", "deadbeefcafe"),
    ("sessionid=0123456789abcdef", "cookie", "0123456789abcdef"),
    ('{"apiKey": "AbCdEf123456"}', "key", "AbCdEf123456"),
    ("x-api-key: zzKEYzz123", "key", "zzKEYzz123"),
    ("aws AKIAIOSFODNN7EXAMPLE", "key", "AKIAIOSFODNN7EXAMPLE"),
    ("client_secret=shhh-42", "key", "shhh-42"),
    ("secret_key=AbC/123+xyz", "key", "AbC/123+xyz"),
    ("stripe sk_live_4eC39HqLyjWDarjtT1zdp7dc", "key", "sk_live_4eC39HqLyjWDarjtT1zdp7dc"),
    ("github ghp_1234567890abcdefghijABCDEFGHIJ123456", "key", "ghp_1234567890abcdefghij"),
]


@pytest.mark.parametrize("text,kind,secret", CASES)
def test_secret_is_masked_and_counted(text, kind, secret):
    counts = Counter()
    out = privacy.redact(text, counts)
    assert secret not in out, out
    assert f"[REDACTED:{kind}]" in out and counts[kind] >= 1, (out, counts)
    assert not JURY_SCAN.search(out), out


def test_harmless_text_untouched_and_idempotent():
    counts = Counter()
    for text in ("Opération locale terminée", "Motif SQL suspect détecté: UNION SELECT", "Échec d’authentification répété"):
        assert privacy.redact(text, counts) == text
    once = privacy.redact("password=x1 Bearer abcdefghijklmnop", counts)
    assert privacy.redact(once, Counter()) == once
    assert sum(counts.values()) == 2


def test_identifiers_removed_from_free_text():
    event = {"subject_id": "subject-042", "actor": "user-007", "src_ip": "198.51.100.7", "dst_ip": "203.0.113.9"}
    out = privacy.scrub_identifiers("user-007 a vu subject-042 depuis 198.51.100.7 vers 10.1.2.3", event, lambda v: "p")
    assert not any(v in out for v in (*event.values(), "10.1.2.3")), out


def test_key_wrapping_and_sealing():
    kek = privacy.kek("master")
    dek, wrapped = privacy.new_wrapped_key(kek, "subj")
    assert dek not in wrapped and privacy.unwrap_key(kek, "subj", wrapped) == dek
    with pytest.raises(Exception):
        privacy.unwrap_key(privacy.kek("autre"), "subj", wrapped)
    sealed = privacy.seal(dek, b"donnee", b"aad")
    assert privacy.open_sealed(dek, sealed, b"aad") == b"donnee"
    with pytest.raises(Exception):
        privacy.open_sealed(dek, sealed, b"autre-aad")
