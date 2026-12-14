"""Portier (partie 2) : les 7 contrôles d'un lot, sans accès base ni MinIO.

`check_batch` fait les contrôles 1 à 6 (CPU seulement) ; le contrôle 7 (rejeu) se fait en base,
dans la même transaction que l'écriture (contrainte UNIQUE sur custody.batch_id).
"""

from __future__ import annotations

import base64
import functools
import hashlib
import time
import re
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import codec, hklib, privacy

MAX_EVENTS = 500
CLOCK_TOLERANCE_S = 120
POW_WINDOW_S = 1.0
POW_THRESHOLD = 20_000  # événements/s : au-delà, 8 bits exigés au lieu de 6

BATCH_FIELDS = {"batch_id", "created_at", "source_module", "public_key", "payload_hash", "signature",
                "pow_challenge", "pow_nonce", "pow_difficulty", "logs"}
EVENT_FIELDS = {"log_id", "timestamp", "source_type", "source_node", "src_ip", "dst_ip", "subject_id",
                "actor", "action", "status", "free_text", "event_type"}
B64 = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
HEX = set("0123456789abcdef")


class Rejected(Exception):
    def __init__(self, cause: str, code: int):
        super().__init__(cause)
        self.cause, self.code = cause, code


# --- 1. structure (batch.schema.json + event.schema.json, sans dépendance) -------------

def _str(v: Any, lo: int = 0, hi: int = 1 << 30) -> bool:
    return isinstance(v, str) and lo <= len(v) <= hi


def _int(v: Any, lo: int, hi: int | None = None) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= lo and (hi is None or v <= hi)


_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")


def _uuid(v: Any) -> bool:
    return isinstance(v, str) and _UUID.fullmatch(v) is not None


def parse_datetime(v: Any) -> datetime | None:
    """date-time RFC 3339 avec fuseau obligatoire ; None si invalide."""
    if not isinstance(v, str) or "T" not in v.upper():
        return None
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else None


def _b64(v: Any, lo: int, hi: int) -> bool:
    if not _str(v, lo, hi):
        return False
    body = v.rstrip("=")
    return len(v) - len(body) <= 2 and bool(body) and set(body) <= B64


def _event_ok(e: Any) -> bool:
    return (isinstance(e, dict) and set(e) == EVENT_FIELDS
            and _uuid(e["log_id"]) and parse_datetime(e["timestamp"]) is not None
            and e["source_type"] in ("http", "ssh", "db")
            and _str(e["source_node"], 1, 64) and _str(e["src_ip"], 2, 45) and _str(e["dst_ip"], 2, 45)
            and _str(e["subject_id"], 1, 128) and _str(e["actor"], 1, 128) and _str(e["action"], 1, 512)
            and _int(e["status"], 0, 599) and _str(e["free_text"], 0, 4096)
            and e["event_type"] in ("normal", "ddos", "brute_force", "sqli", "secret_leak"))


def structure_ok(b: Any) -> bool:
    if not isinstance(b, dict) or set(b) != BATCH_FIELDS:
        return False
    logs = b["logs"]
    return (_uuid(b["batch_id"]) and parse_datetime(b["created_at"]) is not None
            and _str(b["source_module"], 1, 64) and _b64(b["public_key"], 80, 1024)
            and _str(b["payload_hash"], 64, 64) and set(b["payload_hash"]) <= HEX
            and _b64(b["signature"], 80, 256) and _str(b["pow_challenge"], 8, 128)
            and _int(b["pow_nonce"], 0) and b["pow_difficulty"] in (6, 8) and not isinstance(b["pow_difficulty"], bool)
            and isinstance(logs, list) and 1 <= len(logs) <= MAX_EVENTS and all(_event_ok(e) for e in logs))


# --- 2. fenêtre glissante de la preuve de travail -------------------------------------

class PowWindow:
    """Événements reçus pendant la dernière seconde ; donne la difficulté exigée par le serveur."""

    def __init__(self) -> None:
        self._items: deque[tuple[float, int]] = deque()
        self._total = 0

    def _trim(self, now: float) -> None:
        while self._items and now - self._items[0][0] > POW_WINDOW_S:
            self._total -= self._items.popleft()[1]

    def add(self, count: int, now: float | None = None) -> int:
        """Ajoute le lot courant puis renvoie la difficulté exigée (lot courant compris)."""
        now = time.monotonic() if now is None else now
        self._trim(now)
        self._items.append((now, count))
        self._total += count
        return self.required_bits()

    def count(self, now: float | None = None) -> int:
        self._trim(time.monotonic() if now is None else now)
        return self._total

    def required_bits(self) -> int:
        return 8 if self._total > POW_THRESHOLD else 6


# --- contrôles 2 à 6 ------------------------------------------------------------------

_key_cache: dict[str, Any] = {}


def check_batch(b: dict, required_bits: int, trusted_fingerprint: str, now: datetime | None = None) -> list[bytes]:
    """Contrôles 2 à 6 dans l'ordre imposé ; lève Rejected au premier échec. La structure est déjà vérifiée."""
    if not hklib.pow_ok(b["pow_challenge"], b["payload_hash"], b["pow_nonce"], required_bits):
        raise Rejected("pow", 429)
    # Le tableau canonique est la concaténation des événements canoniques.
    # Réutiliser les mêmes octets pour les feuilles évite une seconde sérialisation.
    encoded = [codec.canonical(event) for event in b["logs"]]
    canonical = b"[" + b",".join(encoded) + b"]"
    if hklib.sha256_hex(canonical) != b["payload_hash"]:
        raise Rejected("hash", 422)
    try:
        fingerprint = hklib.key_fingerprint(b["public_key"])
    except ValueError:
        raise Rejected("key", 403) from None
    if not trusted_fingerprint or fingerprint != trusted_fingerprint:
        raise Rejected("key", 403)
    key = _key_cache.get(b["public_key"])
    if key is None:
        try:
            key = _key_cache[b["public_key"]] = hklib.load_public_key(b["public_key"])
        except ValueError:
            raise Rejected("signature", 403) from None
    try:  # = hklib.verify_signature, sans recalculer le JSON canonique
        key.verify(base64.b64decode(b["signature"], validate=True), canonical, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise Rejected("signature", 403) from None
    now = now or datetime.now(timezone.utc)
    if abs((now - parse_datetime(b["created_at"])).total_seconds()) >= CLOCK_TOLERANCE_S:
        raise Rejected("clock", 422)
    return [hashlib.sha256(event).digest() for event in encoded]


def clean_event(e: dict, pseudo, counts: Counter) -> dict:
    """Minimise, pseudonymise et masque UN événement. Seul `personal` garde des données en clair :
    il ne sera stocké que chiffré par la clé du sujet (archive N1/N2/N3)."""
    free_text = privacy.redact(e["free_text"], counts)  # secrets masqués AVANT tout stockage, même chiffré
    action = privacy.redact(e["action"], counts)
    return {
        "log_id": e["log_id"], "timestamp": e["timestamp"], "event_ts": parse_datetime(e["timestamp"]),
        "source_type": e["source_type"], "source_node": e["source_node"], "event_type": e["event_type"],
        "status": e["status"], "action": privacy.scrub_identifiers(action, e, pseudo),
        "src_ip_pseudo": pseudo(e["src_ip"]), "dst_ip_pseudo": pseudo(e["dst_ip"]),
        "subject_pseudo": pseudo(e["subject_id"]), "actor_pseudo": pseudo(e["actor"]),
        "content_masked": privacy.scrub_identifiers(free_text, e, pseudo),
        "personal": codec.canonical({"src_ip": e["src_ip"], "dst_ip": e["dst_ip"], "subject_id": e["subject_id"],
                                          "actor": e["actor"], "action": action,
                                          "free_text": free_text}),
    }


def run_checks(b: Any, required_bits: int, trusted_fingerprint: str, hmac_key: str
               ) -> tuple[list[bytes], list[dict], Counter]:
    """Contrôles 1 à 6 puis nettoyage (feuilles Merkle, événements nettoyés, secrets comptés). En thread : pur CPU."""
    if not structure_ok(b):
        raise Rejected("structure", 422)
    leaves = check_batch(b, required_bits, trusted_fingerprint)
    pseudo = lambda v: hklib.pseudonym(hmac_key, v)  # noqa: E731
    counts: Counter = Counter()
    return leaves, [clean_event(e, pseudo, counts) for e in b["logs"]], counts


# --- processus de calcul (ProcessPoolExecutor) ---------------------------------------------------
# Le processus principal (un seul GIL) ne garde que le rejeu, la chaîne de garde et l'écriture en base.
# Ici : JSON, contrôles 1 à 6, Merkle, nettoyage, clés des sujets, chiffrement, objet archivé, lignes COPY.

_worker: dict[str, Any] = {}


def init_worker(fingerprint: str, hmac_key: str, master_key: str, dsn: str) -> None:
    _worker.update(fingerprint=fingerprint, hmac_key=hmac_key, kek=privacy.kek(master_key), dsn=dsn, conn=None,
                   pseudo=functools.lru_cache(maxsize=200_000)(lambda v: hklib.pseudonym(hmac_key, v)),
                   unwrapped={})
    from . import archive  # noqa: F401 - imports lourds (MinIO, psycopg) faits ici, pas au premier lot
    try:
        _db()
    except Exception:  # noqa: BLE001 - base pas encore prête : connexion ouverte au premier lot
        _worker["conn"] = None


def ping() -> bool:
    return True


def _db():
    import psycopg  # import tardif : les tests unitaires du portier n'en ont pas besoin
    if _worker["conn"] is None or _worker["conn"].closed:
        _worker["conn"] = psycopg.connect(_worker["dsn"], autocommit=True, connect_timeout=3)
    return _worker["conn"]


def subject_deks(pseudos: set[str]) -> dict[str, bytes | None]:
    import psycopg
    try:
        return _subject_deks(pseudos)
    except psycopg.OperationalError:  # connexion coupée (base redémarrée) : une nouvelle, un seul essai de plus
        _worker["conn"] = None
        return _subject_deks(pseudos)


def _subject_deks(pseudos: set[str]) -> dict[str, bytes | None]:
    """Clé de données de chaque sujet (None = effacé) ; crée les manquantes. Relu en base à chaque lot :
    un effacement est vu immédiatement. Seul un lot qui a passé les contrôles 1 à 6 arrive ici."""
    kek, unwrapped = _worker["kek"], _worker["unwrapped"]
    found: dict[str, bytes | None] = {}
    need = sorted(pseudos)
    for _ in range(2):  # 2e tour : clé créée au même instant par un autre lot
        rows = _db().execute("SELECT subject_pseudo, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                             (need,)).fetchall()
        for pseudo, wrapped in rows:
            if wrapped is None:
                found[pseudo] = None
            else:
                wrapped = bytes(wrapped)
                if wrapped not in unwrapped:  # cache par clé CHIFFRÉE : une clé détruite n'est plus jamais servie
                    unwrapped[wrapped] = privacy.unwrap_key(kek, pseudo, wrapped)
                found[pseudo] = unwrapped[wrapped]
        new = [p for p in need if p not in found]
        if not new:
            break
        fresh = {p: privacy.new_wrapped_key(kek, p) for p in new}
        inserted = _db().execute(
            "INSERT INTO subject_keys (subject_pseudo, wrapped_key)"
            " SELECT * FROM unnest(%s::text[], %s::bytea[]) ORDER BY 1 ON CONFLICT DO NOTHING RETURNING subject_pseudo",
            (new, [fresh[p][1] for p in new])).fetchall()
        for (pseudo,) in inserted:
            found[pseudo] = fresh[pseudo][0]
        need = [p for p in new if p not in found]
    if len(unwrapped) > 200_000:
        unwrapped.clear()
    return found


def _copy_field(value: Any) -> str:
    if value is None:
        return "\\N"
    if isinstance(value, datetime):
        return value.isoformat()
    return (str(value).replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")
            .replace("\r", "\\r"))


def copy_rows(batch_id: str, cleaned: list[dict], leaves: list[bytes]) -> bytes:
    """Lignes `events` au format texte de COPY (le processus principal les écrit sans les relire)."""
    lines = []
    for i, (e, leaf) in enumerate(zip(cleaned, leaves)):
        # UUID validés, énumérations, entiers, empreintes et dates normalisées
        # ne contiennent aucun séparateur COPY. Échapper tous les textes libres.
        fields = (e["log_id"], batch_id, e["event_ts"].isoformat(), e["source_type"],
                  _copy_field(e["source_node"]), e["src_ip_pseudo"], e["dst_ip_pseudo"],
                  e["subject_pseudo"], e["actor_pseudo"], _copy_field(e["action"]), str(e["status"]),
                  e["event_type"], _copy_field(e["content_masked"]), str(i), leaf.hex())
        lines.append("\t".join(fields))
    return ("\n".join(lines) + "\n").encode("utf-8")


def prepare(raw: bytes, required_bits: int) -> dict:
    """Tout le travail CPU d'un lot. Renvoie {"ok": False, cause, code...} ou le lot prêt à enregistrer."""
    from . import archive  # import tardif : évite le client MinIO dans les tests du portier
    try:
        b = codec.loads(raw)
    except ValueError:
        b = None
    meta = {"source_module": b.get("source_module") if isinstance(b, dict) else None,
            "batch_id": b.get("batch_id") if isinstance(b, dict) else None,
            "n": len(b["logs"]) if isinstance(b, dict) and isinstance(b.get("logs"), list) else 0}
    try:
        if not structure_ok(b):
            raise Rejected("structure", 422)
        leaves = check_batch(b, required_bits, _worker["fingerprint"])
    except Rejected as err:
        return {"ok": False, "cause": err.cause, "code": err.code, **meta}
    root = hklib.merkle_root(leaves)
    counts: Counter = Counter()
    cleaned = [clean_event(e, _worker["pseudo"], counts) for e in b["logs"]]
    deks = subject_deks({e["subject_pseudo"] for e in cleaned})
    obj = archive.build_object(b, cleaned, leaves, root, deks)
    return {"ok": True, **meta, "created_at": b["created_at"], "payload_hash": b["payload_hash"],
            "pow_nonce": b["pow_nonce"], "pow_difficulty": b["pow_difficulty"], "leaves": leaves, "root": root,
            "object": obj, "sha256": hklib.sha256_hex(obj), "copy": copy_rows(b["batch_id"], cleaned, leaves),
            "secrets": dict(counts)}
