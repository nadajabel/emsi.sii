"""Enquêter sans surveiller (partie 5) : recherche contrôlée, déchiffrement à deux clés, effacement, audit.

Règles :
- recherche : X-HK-Role=investigator, X-HK-Case-ID non vide, X-HK-Reason de 20 à 300 caractères, sinon 403 audité ;
- résultat masqué (pseudonymes, secrets masqués) ; contenu déchiffré seulement avec les DEUX approbations ;
- anti-export : 100 résultats par page au plus, 500 par requête (page × taille), 1 000 par dossier sur 10 min ;
- jamais de donnée personnelle en clair dans l'audit : la requête est remplacée par son pseudonyme HMAC.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import json
import re
import time
from collections import defaultdict, deque

from . import archive, audit, hklib, privacy

PAGE_MAX = 100
QUERY_MAX = 500           # page × taille au-delà : export massif
CASE_WINDOW_S = 600
CASE_MAX_RESULTS = 1000   # résultats servis par dossier sur 10 min
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
PSEUDO = re.compile(r"^[0-9a-f]{16}$")
HASH = re.compile(r"^[0-9a-f]{64}$")
EVENT_COLS = ("log_id::text, batch_id::text, event_ts, source_type, source_node, src_ip_pseudo, dst_ip_pseudo,"
              " subject_pseudo, actor_pseudo, action, status, event_type, content_masked, leaf_index, leaf_hash")


class Denied(Exception):
    def __init__(self, reason: str, code: int, detail: str):
        super().__init__(detail)
        self.reason, self.code, self.detail = reason, code, detail


def same(a: str | None, b: str) -> bool:
    return bool(b) and a is not None and hmac.compare_digest(a.encode(), b.encode())


def check_headers(headers) -> tuple[str, str, str]:
    """Les trois en-têtes, dans l'ordre rôle -> dossier -> justification ; lève Denied au premier manquant."""
    role, case_id, reason = (headers.get("x-hk-role"), headers.get("x-hk-case-id"), headers.get("x-hk-reason"))
    if role != "investigator":
        raise Denied("role", 403, "rôle investigator requis (X-HK-Role)")
    if not case_id or not case_id.strip() or len(case_id) > 128:
        raise Denied("case", 403, "numéro de dossier requis (X-HK-Case-ID)")
    if not reason or not 20 <= len(reason.strip()) <= 300:
        raise Denied("reason", 403, "justification de 20 à 300 caractères requise (X-HK-Reason)")
    return role, case_id.strip(), reason.strip()


def approvals(headers, settings) -> str:
    """'both' (les deux valides), 'none' (aucune fournie) ou 'partial' (une seule, ou une fausse)."""
    a, b = headers.get("x-hk-approval-a"), headers.get("x-hk-approval-b")
    if a is None and b is None:
        return "none"
    return "both" if same(a, settings.approval_a) and same(b, settings.approval_b) else "partial"


class ExportGuard:
    def __init__(self) -> None:
        self.served: dict[str, deque] = defaultdict(deque)

    def check(self, case_id: str, page: int, size: int) -> None:
        if size > PAGE_MAX or page * size > QUERY_MAX:
            raise Denied("export", 403, f"export massif refusé : {PAGE_MAX} résultats par page, {QUERY_MAX} par requête")
        window, now = self.served[case_id], time.monotonic()
        while window and now - window[0][0] > CASE_WINDOW_S:
            window.popleft()
        if sum(n for _, n in window) >= CASE_MAX_RESULTS:
            raise Denied("export", 429, f"export massif refusé : {CASE_MAX_RESULTS} résultats par dossier en 10 min")

    def record(self, case_id: str, count: int) -> None:
        self.served[case_id].append((time.monotonic(), count))


def where_clause(q: str) -> tuple[str, tuple] | None:
    """log_id | batch_id | pseudonyme (IP, sujet, acteur) | hash (feuille, payload, racine, maillon)."""
    if UUID.match(q):
        return "log_id = %s OR batch_id = %s", (q.lower(), q.lower())
    if PSEUDO.match(q):
        return "src_ip_pseudo = %s OR dst_ip_pseudo = %s OR subject_pseudo = %s OR actor_pseudo = %s", (q,) * 4
    if HASH.match(q):
        return ("leaf_hash = %s OR batch_id IN (SELECT batch_id FROM custody WHERE payload_hash = %s"
                " OR merkle_root = %s OR current_hash = %s)"), (q,) * 4
    return None


async def search(app, metrics, headers, q: str, page: int, size: int) -> tuple[int, dict]:
    s = app.state.settings
    query_ref = hklib.pseudonym(s.hmac_key, q or "")
    role, case_id, reason = headers.get("x-hk-role"), headers.get("x-hk-case-id"), headers.get("x-hk-reason")
    try:
        role, case_id, reason = check_headers(headers)
        app.state.export_guard.check(case_id, page, size)
    except Denied as d:
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason=d.reason).inc()
        async with app.state.db.connection(timeout=5) as conn, conn.transaction():
            await audit.append(conn, metrics, "export" if d.reason == "export" else "forensic_denied", "denied",
                               {"denial": d.reason, "query_ref": query_ref, "page": page, "page_size": size},
                               role=(role or "")[:32] or None, case_id=(case_id or "")[:128] or None,
                               reason=(reason or "")[:300] or None)
        return d.code, {"detail": d.detail, "denial": d.reason}

    clause = where_clause(q or "")
    approval = approvals(headers, s)
    async with app.state.db.connection(timeout=5) as conn:
        rows, total = [], 0
        if clause:
            sql, params = clause
            cur = await conn.execute(f"SELECT count(*) FROM events WHERE {sql}", params)
            total = (await cur.fetchone())[0]
            cur = await conn.execute(f"SELECT {EVENT_COLS} FROM events WHERE {sql} ORDER BY received_at DESC, leaf_index"
                                     f" LIMIT %s OFFSET %s", (*params, size, (page - 1) * size))
            rows = await cur.fetchall()
        proofs = await build_proofs(app, conn, rows, decrypt=(approval == "both"))
        async with conn.transaction():
            await audit.append(conn, metrics, "forensic_search", "allowed",
                               {"query_ref": query_ref, "results": len(rows), "total": total, "page": page,
                                "page_size": size, "decrypted": approval == "both"},
                               role=role, case_id=case_id, reason=reason)
            if approval == "both" and rows:
                await audit.append(conn, metrics, "forensic_decrypt", "allowed",
                                   {"query_ref": query_ref, "log_count": len(rows)},
                                   role=role, case_id=case_id, reason=reason)
            elif approval == "partial":
                await audit.append(conn, metrics, "forensic_decrypt", "denied",
                                   {"query_ref": query_ref, "denial": "approval"},
                                   role=role, case_id=case_id, reason=reason)
    metrics.forensic_access.labels(result="allowed").inc()
    if approval == "partial":
        metrics.forensic_denials.labels(reason="approval").inc()
    app.state.export_guard.record(case_id, len(rows))
    body = {"query": q, "page": page, "page_size": size, "total": total, "decrypted": approval == "both",
            "approval": approval, "results": proofs}
    if proofs:  # le premier résultat à la racine : la réponse est elle-même conforme à forensic-proof.schema.json
        body.update({k: proofs[0][k] for k in ("log", "merkle_proof", "custody")})
    return (200 if proofs else 404), body


async def build_proofs(app, conn, rows, decrypt: bool) -> list[dict]:
    if not rows:
        return []
    batch_ids = sorted({r[1] for r in rows})
    cur = await conn.execute(
        "SELECT batch_id::text, source_module, received_at, storage, signature_valid, integrity_status, merkle_root,"
        " payload_hash, created_at, pow_nonce, pow_difficulty, previous_hash, current_hash, key_fingerprint,"
        " EXISTS (SELECT 1 FROM custody p WHERE p.current_hash = c.previous_hash) OR previous_hash = %s"
        " FROM custody c WHERE batch_id = ANY(%s::uuid[])", (hklib.GENESIS_HASH, batch_ids))
    custody = {r[0]: r for r in await cur.fetchall()}
    cur = await conn.execute("SELECT batch_id::text, leaf_index, leaf_hash FROM events WHERE batch_id = ANY(%s::uuid[])"
                             " ORDER BY batch_id, leaf_index", (batch_ids,))
    leaves: dict[str, list[bytes]] = defaultdict(list)
    for batch_id, _, leaf in await cur.fetchall():
        leaves[batch_id].append(bytes.fromhex(leaf))
    subjects = sorted({r[7] for r in rows})
    cur = await conn.execute("SELECT subject_pseudo, wrapped_key, destroyed_at FROM subject_keys"
                             " WHERE subject_pseudo = ANY(%s)", (subjects,))
    keys = {p: (w, d) for p, w, d in await cur.fetchall()}
    objects = {}
    if decrypt:
        for batch_id in batch_ids:
            objects[batch_id] = await asyncio.to_thread(read_archive, app, custody[batch_id][3])
    chain_ok = app.state.metrics.chain_valid.labels(chain="custody")._value.get() == 1
    out = []
    for (log_id, batch_id, event_ts, source_type, source_node, src, dst, subject, actor, action, status, event_type,
         content, index, leaf) in rows:
        c = custody[batch_id]
        (_, source_module, received_at, storage, sig_ok, integrity, root, payload, created, nonce, difficulty,
         previous, current, fingerprint, parent_ok) = c
        siblings = hklib.merkle_proof(leaves[batch_id], index)
        link_ok = hklib.custody_hash(previous, batch_id, payload, root, created, source_module, nonce, difficulty) == current
        wrapped, destroyed = keys.get(subject, (None, None))
        erased = destroyed is not None
        masked = {"event_ts": event_ts.isoformat(), "source_type": source_type, "source_node": source_node,
                  "event_type": event_type, "status": status, "action": action, "src_ip_pseudo": src,
                  "dst_ip_pseudo": dst, "subject_pseudo": subject, "actor_pseudo": actor,
                  "content_masked": None if erased else content}
        if decrypt:
            masked["personal"] = ("effacé (clé du sujet détruite)" if erased
                                  else decrypt_personal(app, objects.get(batch_id), batch_id, log_id, subject, wrapped))
        out.append({
            "log": {"log_id": log_id, "content": json.dumps(masked, ensure_ascii=False, sort_keys=True)},
            "merkle_proof": {"leaf_hash": leaf, "siblings": siblings, "root": root,
                             "valid": hklib.verify_merkle_proof(leaf, siblings, root)
                             and hklib.merkle_root(leaves[batch_id]) == root},
            "custody": {"batch_id": batch_id, "source_module": source_module,
                        "received_at": received_at.isoformat().replace("+00:00", "Z"),
                        "storage_nodes": [n for n in archive.NODES if n in storage],
                        "chain_valid": bool(link_ok and parent_ok and chain_ok), "signature_valid": bool(sig_ok),
                        "integrity_status": "erased" if erased else integrity,
                        "created_at": created, "payload_hash": payload, "previous_hash": previous,
                        "current_hash": current, "key_fingerprint": fingerprint,
                        "object_sha256": storage.get("sha256"), "pow": {"nonce": nonce, "difficulty": difficulty}},
        })
    return out


def read_archive(app, storage: dict) -> dict | None:
    """Objet archivé, lu dans N2 (version notée), sinon N3, sinon N1 ; SHA-256 contrôlé contre custody."""
    for node in ("n2", "n3", "n1"):
        if node in storage and archive.node_up(app.state.metrics, node):
            try:
                data = archive.get(app.state.minio[node], storage["key"], storage[node].get("version_id"))
            except Exception:  # noqa: BLE001
                continue
            if hklib.sha256_hex(data) == storage.get("sha256"):
                return json.loads(data)
    return None


def decrypt_personal(app, obj: dict | None, batch_id: str, log_id: str, subject: str, wrapped: bytes | None):
    if obj is None or wrapped is None:
        return "illisible (archive ou clé indisponible)"
    event = next((e for e in obj["events"] if e["log_id"] == log_id), None)
    if event is None or event.get("personal") is None:
        return "illisible (donnée non conservée)"
    dek = privacy.unwrap_key(app.state.kek, subject, wrapped)
    plain = privacy.open_sealed(dek, base64.b64decode(event["personal"]), f"{batch_id}|{log_id}".encode())
    return json.loads(plain)


async def erase(app, metrics, headers, subject_id: str, jury_ok: bool) -> tuple[int, dict]:
    s = app.state.settings
    pseudo = hklib.pseudonym(s.hmac_key, subject_id)
    approval = approvals(headers, s)
    if not jury_ok or approval != "both":
        reason = "jury_token" if not jury_ok else "approval"
        metrics.privacy_erasure.labels(result="failed").inc()
        async with app.state.db.connection(timeout=5) as conn, conn.transaction():
            await audit.append(conn, metrics, "erase", "denied", {"subject_ref": pseudo, "denial": reason})
        return (401 if not jury_ok else 403), {"detail": "jeton jury et deux approbations requis", "denial": reason}
    async with app.state.db.connection(timeout=5) as conn:
        async with conn.transaction():
            cur = await conn.execute("SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s"
                                     " FOR UPDATE", (pseudo,))
            row = await cur.fetchone()
            if row and row[1] is not None:
                proof = await last_erasure(conn, pseudo)
                return 200, {"status": "already_erased", "subject_ref": pseudo, "proof": proof}
            key_ref = hklib.sha256_hex(b"hk2026-key-ref|" + row[0])[:16] if row else None
            if row:
                await conn.execute("UPDATE subject_keys SET wrapped_key = NULL, destroyed_at = now()"
                                   " WHERE subject_pseudo = %s", (pseudo,))
            else:  # sujet jamais vu : pierre tombale, ses futures données ne seront jamais conservées
                await conn.execute("INSERT INTO subject_keys (subject_pseudo, wrapped_key, destroyed_at)"
                                   " VALUES (%s, NULL, now())", (pseudo,))
            cur = await conn.execute("UPDATE events SET content_masked = NULL WHERE subject_pseudo = %s"
                                     " AND content_masked IS NOT NULL", (pseudo,))
            scrubbed = cur.rowcount
            proof = {"subject_ref": pseudo, "destroyed_key_ref": key_ref, "hot_texts_cleared": scrubbed,
                     "worm_objects_untouched": True, "custody_untouched": True}
            await audit.append(conn, metrics, "erase", "success", proof)
    metrics.privacy_erasure.labels(result="success").inc()
    return 200, {"status": "erased", **proof, "proof": await proof_row(app, pseudo)}


async def last_erasure(conn, pseudo: str) -> dict | None:
    cur = await conn.execute("SELECT seq, at, current_hash, details FROM audit_log WHERE action = 'erase'"
                             " AND result = 'success' AND details->>'subject_ref' = %s ORDER BY seq DESC LIMIT 1",
                             (pseudo,))
    row = await cur.fetchone()
    return {"audit_seq": row[0], "at": row[1].isoformat(), "audit_hash": row[2], **row[3]} if row else None


async def proof_row(app, pseudo: str) -> dict | None:
    async with app.state.db.connection(timeout=5) as conn:
        return await last_erasure(conn, pseudo)


async def status(app, subject_id: str) -> dict:
    """Effacé ou non, rien d'autre (on ne dit pas si le sujet existe)."""
    pseudo = hklib.pseudonym(app.state.settings.hmac_key, subject_id)
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute("SELECT destroyed_at FROM subject_keys WHERE subject_pseudo = %s"
                                 " AND destroyed_at IS NOT NULL", (pseudo,))
        row = await cur.fetchone()
        proof = await last_erasure(conn, pseudo) if row else None
    return {"subject_ref": pseudo, "erased": row is not None,
            "erased_at": row[0].isoformat() if row else None,
            "proof": {"audit_seq": proof["audit_seq"], "audit_hash": proof["audit_hash"],
                      "destroyed_key_ref": proof.get("destroyed_key_ref")} if proof else None}


async def audit_access(app, metrics, headers, params) -> tuple[int, dict]:
    role = headers.get("x-hk-role")
    if role != "investigator":
        metrics.forensic_denials.labels(reason="role").inc()
        async with app.state.db.connection(timeout=5) as conn, conn.transaction():
            await audit.append(conn, metrics, "audit_read", "denied", {"denial": "role"}, role=(role or "")[:32] or None)
        return 403, {"detail": "rôle investigator requis (X-HK-Role)"}
    try:
        page, size = max(int(params.get("page", 1)), 1), min(max(int(params.get("page_size", 50)), 1), PAGE_MAX)
    except ValueError:
        return 422, {"detail": "page et page_size doivent être des entiers"}
    filters, values = [], []
    for name in ("action", "result", "case_id"):
        if params.get(name):
            filters.append(f"{name} = %s")
            values.append(params[name])
    if params.get("since"):
        filters.append("at >= %s::timestamptz")
        values.append(params["since"])
    where = (" WHERE " + " AND ".join(filters)) if filters else ""
    async with app.state.db.connection(timeout=5) as conn:
        try:
            cur = await conn.execute(f"SELECT count(*) FROM audit_log{where}", values)
        except Exception:  # noqa: BLE001 - date invalide
            return 422, {"detail": "filtre invalide"}
        total = (await cur.fetchone())[0]
        cur = await conn.execute(f"SELECT seq, at, action, role, case_id, reason, result, details, previous_hash,"
                                 f" current_hash FROM audit_log{where} ORDER BY seq DESC LIMIT %s OFFSET %s",
                                 (*values, size, (page - 1) * size))
        rows = await cur.fetchall()
        chain_ok = await audit.chain_valid(conn)
        async with conn.transaction():
            await audit.append(conn, metrics, "audit_read", "allowed", {"page": page, "results": len(rows)},
                               role=role, case_id=headers.get("x-hk-case-id"))
    entries = [{"seq": r[0], "at": r[1].isoformat(), "action": r[2], "role": r[3], "case_id": r[4], "reason": r[5],
                "result": r[6], "details": r[7], "previous_hash": r[8], "current_hash": r[9]} for r in rows]
    return 200, {"page": page, "page_size": size, "total": total, "chain_valid": chain_ok, "entries": entries}
