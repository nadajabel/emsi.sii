"""Nettoyage (partie 3) : masquage des secrets et chiffrement par sujet.

- `redact` remplace les secrets de `free_text` par `[REDACTED:<kind>]` AVANT tout stockage.
- Chaque sujet a sa clé de données (DEK, AES-256-GCM) ; elle est stockée dans `subject_keys`
  chiffrée par une clé dérivée de HK_MASTER_KEY (KEK). Détruire la DEK = crypto-effacement (partie 5).
"""

from __future__ import annotations

import hashlib
import os
import re
from collections import Counter

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- masquage des secrets -------------------------------------------------------------------
# Ordre important : un bloc de clé privée ou un en-tête Cookie entier passe avant les motifs plus fins.
# On garde le nom du champ (« password= ») et on remplace la valeur : l'enquêteur sait QU'il y avait un secret.
_V = r"""(?!\[REDACTED:)(?:"[^"]*"|'[^']*'|[^\s,;&"'}\]]+)"""  # valeur pas encore masquée, entre guillemets ou jusqu'au séparateur
_RULES: list[tuple[str, re.Pattern, str]] = [
    ("key", re.compile(r"-----BEGIN[A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END[A-Z0-9 ]*PRIVATE KEY-----|$)", re.S), ""),
    ("cookie", re.compile(r"(?i)\b((?:set-)?cookie\s*:\s*)[^\r\n]+"), r"\1"),
    ("token", re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1"),
    ("token", re.compile(r"(?i)\b(authorization\s*[:=]\s*(?:basic|token|digest)?\s*)(?!\[REDACTED|bearer\b)[^\s,;]+"), r"\1"),
    ("token", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?"), ""),
    ("password", re.compile(r"(?i)(://[^\s:/@]+:)[^\s@/]+(?=@)"), r"\1"),
    ("password", re.compile(
        r"""(?i)(["']?\b(?:password|passwd|pwd|pass|passphrase|mot_?de_?passe|mdp|secret)["']?\s*[:=]\s*)""" + _V), r"\1"),
    ("cookie", re.compile(
        r"""(?i)(["']?\b(?:session_?id|sessid|phpsessid|jsessionid|sid|connect\.sid|session|csrftoken|auth_?cookie)["']?\s*[:=]\s*)"""
        + _V), r"\1"),
    ("token", re.compile(
        r"""(?i)(["']?\b(?:[a-z]+[_-])*(?:token|jwt)["']?\s*[:=]\s*)""" + _V), r"\1"),
    ("key", re.compile(
        r"""(?i)(["']?\b(?:x-)?(?:api[_-]?key|apikey|access[_-]?key(?:[_-]?id)?|secret[_-]?(?:access[_-]?)?key|client[_-]?secret|private[_-]?key|signing[_-]?key)["']?\s*[:=]\s*)"""
        + _V), r"\1"),
    ("key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{6,}|\bgh[pousr]_[A-Za-z0-9]{20,}"
                       r"|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{30,}"), ""),
]
# Pré-filtre : chaque règle ci-dessus contient au moins un de ces indices. Sans indice, le texte est sûr
# et on évite les 12 motifs (la plupart des logs). Toute nouvelle règle doit aussi être couverte par ce préfiltre.
_HINT = re.compile(r"(?i)bearer|cookie|authoriz|eyj|://|pass|pwd|mot_?de|mdp|secret|sess|sid|csrf|token|jwt|key"
                   r"|akia|asia|[spr]k_|gh[pousr]_|xox|aiza|private")


# Sans casse Unicode, la recherche sur une chaîne ASCII déjà passée
# en minuscules évite les comparaisons insensibles à la casse à chaque position.
_ASCII_HINT = re.compile(_HINT.pattern.removeprefix("(?i)"))


def redact(text: str, counts: Counter) -> str:
    """Remplace chaque secret par `[REDACTED:<kind>]` et compte par sorte dans `counts`."""
    if not (_ASCII_HINT.search(text.lower()) if text.isascii() else _HINT.search(text)):
        return text
    for kind, pattern, keep in _RULES:
        def repl(m: re.Match, kind=kind, keep=keep) -> str:
            counts[kind] += 1
            return (m.group(1) if keep else "") + f"[REDACTED:{kind}]"
        text = pattern.sub(repl, text)
    return text


_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")


def scrub_identifiers(text: str, event: dict, pseudo) -> str:
    """Retire du texte libre les identifiants de la personne (IP, sujet, acteur) : remplacés par leur pseudonyme."""
    for field in ("subject_id", "actor", "src_ip", "dst_ip"):
        value = event[field]
        if len(value) >= 3 and value in text:
            text = text.replace(value, f"[{field}:{pseudo(value)}]")
    if "." not in text and ":" not in text:
        return text
    return _IP.sub(lambda m: f"[ip:{pseudo(m.group(0))}]", text)


# --- chiffrement par sujet --------------------------------------------------------------------

def kek(master_key: str) -> AESGCM:
    """Clé de chiffrement des clés (KEK), dérivée de HK_MASTER_KEY (jamais stockée)."""
    return AESGCM(hashlib.sha256(b"hk2026-kek|" + master_key.encode("utf-8")).digest())


def new_wrapped_key(k: AESGCM, subject_pseudo: str) -> tuple[bytes, bytes]:
    """Nouvelle DEK de 256 bits ; renvoie (dek, dek chiffrée = nonce || AES-GCM(KEK))."""
    dek, nonce = AESGCM.generate_key(256), os.urandom(12)
    return dek, nonce + k.encrypt(nonce, dek, subject_pseudo.encode())


def unwrap_key(k: AESGCM, subject_pseudo: str, wrapped: bytes) -> bytes:
    return k.decrypt(wrapped[:12], wrapped[12:], subject_pseudo.encode())


def seal(dek: bytes | AESGCM, plaintext: bytes, aad: bytes) -> bytes:
    """nonce aléatoire de 96 bits || AES-GCM ; accepte la clé ou un AESGCM déjà construit (réutilisé dans un lot)."""
    nonce = os.urandom(12)
    return nonce + (dek if isinstance(dek, AESGCM) else AESGCM(dek)).encrypt(nonce, plaintext, aad)


def open_sealed(dek: bytes, sealed: bytes, aad: bytes) -> bytes:
    return AESGCM(dek).decrypt(sealed[:12], sealed[12:], aad)
