"""Journal d'audit chaîné (`audit_log`) : chaque ligne scelle la précédente.

current_hash = SHA256(previous_hash + canonical_json(contenu de la ligne)) ; première ligne : 64 « 0 ».
Jamais de donnée personnelle en clair dans une ligne : seulement des pseudonymes, références et compteurs.
"""

from __future__ import annotations

from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from . import hklib

AUDIT_LOCK_ID = 2027  # un seul écrivain à la fois sur la tête de chaîne


def iso(at: datetime) -> str:
    return at.astimezone(timezone.utc).isoformat()


def line_hash(previous: str, at: datetime, action: str, role, case_id, reason, result: str, details: dict) -> str:
    content = hklib.canonical_json({"at": iso(at), "action": action, "role": role, "case_id": case_id,
                                    "reason": reason, "result": result, "details": details})
    return hklib.sha256_hex(previous.encode() + content)


async def append(conn, metrics, action: str, result: str, details: dict | None = None,
                 role: str | None = None, case_id: str | None = None, reason: str | None = None) -> str:
    """Ajoute une ligne chaînée. À appeler dans une transaction (le verrou est relâché au commit)."""
    details = details or {}
    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_ID,))
    cur = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
    head = await cur.fetchone()
    previous = head[0] if head else hklib.GENESIS_HASH
    at = datetime.now(timezone.utc)
    current = line_hash(previous, at, action, role, case_id, reason, result, details)
    await conn.execute(
        "INSERT INTO audit_log (at, action, role, case_id, reason, result, details, previous_hash, current_hash)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (at, action, role, case_id, reason, result, Jsonb(details), previous, current))
    metrics.audit_entries.labels(action=action, result=result).inc()
    return current


async def chain_valid(conn) -> bool:
    """Recalcule toute la chaîne d'audit depuis la genèse."""
    # shortcut: relit toute la table à chaque passage ; au-delà de ~100 000 lignes, vérifier par tranches
    cur = await conn.execute("SELECT at, action, role, case_id, reason, result, details, previous_hash, current_hash"
                             " FROM audit_log ORDER BY seq")
    previous = hklib.GENESIS_HASH
    for at, action, role, case_id, reason, result, details, prev, current in await cur.fetchall():
        if prev != previous or line_hash(prev, at, action, role, case_id, reason, result, details) != current:
            return False
        previous = current
    return True
