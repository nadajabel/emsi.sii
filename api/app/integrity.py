"""Détecter et réparer (partie 4).

Toutes les HK_INTEGRITY_INTERVAL_SECONDS (≤ 10) secondes, un passage :
1. liste les versions de N1 (une requête) : tout objet dont la version courante n'est plus celle notée dans
   `custody` a été réécrit ou supprimé -> suspect (N1 est versionné : on ne peut pas le modifier sans le voir) ;
2. relit en entier et recalcule le SHA-256 des suspects, des objets récents et d'une tranche tournante des
   anciens (une altération faite directement sur le disque garde sa version : la relecture la trouve) ;
3. compare au SHA-256 attendu, pris dans `custody` (jamais dans N1, ni dans le manifeste posé à côté) ;
4. corruption -> incident + audit, recopie depuis N2 (version exacte notée dans custody, SHA-256 contrôlé ;
   N3 en secours) = nouvelle version dans N1, relue et vérifiée, incident clos + audit ;
5. recalcule la chaîne de garde et la chaîne d'audit (hk_chain_valid).
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from . import archive, audit, hklib

DEEP_RECENT = 100   # derniers lots toujours relus en entier
DEEP_ROTATE = 50    # + une tranche tournante des plus anciens à chaque passage
READ_PARALLEL = 8
# Chaque passage contrôle TOUS les lots, mais n'écrit leur date de vérification qu'au plus une fois par minute :
# réécrire toute la table custody toutes les 10 s ralentissait l'enregistrement des lots.
STAMP_EVERY_S = 60


def list_latest(client) -> dict[str, str]:
    """Clé -> version courante de chaque objet `batches/` de N1 (les marqueurs de suppression comptent comme absence)."""
    latest = {}
    for obj in client.list_objects(archive.BUCKET, prefix="batches/", recursive=True, include_version=True):
        if obj.is_latest in (True, "true") and not obj.is_delete_marker:
            latest[obj.object_name] = obj.version_id
    return latest


class Verifier:
    def __init__(self, app, metrics) -> None:
        self.app, self.m = app, metrics
        self.lock = asyncio.Lock()
        self.rotate = 0
        self.last: dict = {}
        self.failed_logged: set[int] = set()

    async def loop(self) -> None:
        interval = min(max(self.app.state.settings.integrity_interval_s, 1), 10)
        while True:
            started = time.monotonic()
            try:
                await self.run_pass()
            except Exception:  # noqa: BLE001 - base ou N1 indisponible : on réessaie au prochain passage
                pass
            # L'intervalle sépare les débuts des passages. Conserver une pause
            # minimale si le contrôle lui-même dépasse la période prévue.
            await asyncio.sleep(max(0.5, interval - (time.monotonic() - started)))

    async def sha_of_n1(self, gate: asyncio.Semaphore, key: str) -> str | None:
        async with gate:
            try:
                return hklib.sha256_hex(await asyncio.to_thread(archive.get, self.app.state.minio["n1"], key))
            except Exception:  # noqa: BLE001 - objet absent ou illisible = corrompu
                return None

    async def run_pass(self) -> dict:
        async with self.lock:
            start = time.perf_counter()
            async with self.app.state.db.connection(timeout=5) as conn:
                cur = await conn.execute(
                    "SELECT batch_id::text, storage FROM custody WHERE storage ? 'n1' ORDER BY seq")
                rows = await cur.fetchall()
            latest = await asyncio.to_thread(list_latest, self.app.state.minio["n1"])
            suspects = {b for b, st in rows if latest.get(st["n1"]["key"]) != st["n1"].get("version_id")}
            older = rows[:-DEEP_RECENT]
            rotating = older[self.rotate:self.rotate + DEEP_ROTATE] if older else []
            self.rotate = self.rotate + DEEP_ROTATE if self.rotate + DEEP_ROTATE < len(older) else 0
            deep = {b: st for b, st in rows[-DEEP_RECENT:] + rotating}
            deep.update({b: st for b, st in rows if b in suspects})
            gate = asyncio.Semaphore(READ_PARALLEL)
            shas = await asyncio.gather(*(self.sha_of_n1(gate, st["n1"]["key"]) for st in deep.values()))
            self.m.integrity_objects_verified.inc(len(deep))
            corrupt = {b: found for (b, st), found in zip(deep.items(), shas) if found != st["sha256"]}

            restored = 0
            for batch_id, found in corrupt.items():
                restored += await self.repair(batch_id, deep[batch_id], found)
            ok_ids = [b for b, _ in rows if b not in corrupt]
            async with self.app.state.db.connection(timeout=5) as conn:
                if ok_ids:
                    await conn.execute(
                        "UPDATE custody SET last_verified_at = now(), integrity_status = CASE"
                        " WHEN integrity_status = 'pending' THEN 'valid' ELSE integrity_status END"
                        " WHERE batch_id = ANY(%s::uuid[]) AND (last_verified_at IS NULL"
                        " OR last_verified_at < now() - make_interval(secs => %s))", (ok_ids, STAMP_EVERY_S))
                custody_ok = await self.custody_chain_valid(conn)
                audit_ok = await audit.chain_valid(conn)
            self.m.chain_valid.labels(chain="custody").set(1 if custody_ok else 0)
            self.m.chain_valid.labels(chain="audit").set(1 if audit_ok else 0)
            now = time.time()
            self.m.integrity_last_verification.set(now)
            duration = time.perf_counter() - start
            self.m.integrity_verification_seconds.observe(duration)
            self.last = {"at": datetime.fromtimestamp(now, timezone.utc).isoformat().replace("+00:00", "Z"),
                         "duration_seconds": round(duration, 3), "objects_checked_version": len(rows),
                         "objects_reread_sha256": len(deep), "corrupt_found": len(corrupt), "restored": restored,
                         "custody_chain_valid": custody_ok, "audit_chain_valid": audit_ok}
            return self.last

    async def repair(self, batch_id: str, storage: dict, found: str | None) -> int:
        """Incident + audit, recopie depuis N2 (N3 en secours), relecture, incident clos + audit. 1 si réparé."""
        key, expected = storage["n1"]["key"], storage["sha256"]
        async with self.app.state.db.connection(timeout=5) as conn:
            async with conn.transaction():
                cur = await conn.execute("SELECT id FROM integrity_incidents WHERE batch_id = %s AND node = 'n1'"
                                         " AND status = 'open'", (batch_id,))
                row = await cur.fetchone()
                if row:  # déjà ouvert (réparation précédente échouée) : on réessaie sans doublon
                    incident = row[0]
                else:
                    cur = await conn.execute(
                        "INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256, found_sha256)"
                        " VALUES (%s, 'n1', %s, %s, %s) RETURNING id", (batch_id, key, expected, found))
                    incident = (await cur.fetchone())[0]
                    await conn.execute("UPDATE custody SET integrity_status = 'corrupt' WHERE batch_id = %s", (batch_id,))
                    await audit.append(conn, self.m, "integrity_incident", "failed", {
                        "incident_id": incident, "batch_id": batch_id, "node": "n1", "object_key": key,
                        "expected_sha256": expected, "found_sha256": found})
                    self.m.integrity_incidents.inc()
        for source in ("n2", "n3"):
            if source not in storage or not archive.node_up(self.m, source):
                continue
            try:
                data = await asyncio.to_thread(archive.get, self.app.state.minio[source], key,
                                               storage[source].get("version_id"))
                if hklib.sha256_hex(data) != expected:
                    continue  # la copie de secours doit elle-même être intacte
                version = await asyncio.to_thread(archive.put, self.app.state.minio["n1"], key, data)
                check = await asyncio.to_thread(archive.get, self.app.state.minio["n1"], key)
                if hklib.sha256_hex(check) != expected:
                    continue
            except Exception:  # noqa: BLE001
                continue
            entry = {"key": key, "version_id": version, "sha256": expected, "at": archive.now_iso(), "restored_from": source}
            async with self.app.state.db.connection(timeout=5) as conn:
                async with conn.transaction():
                    await conn.execute("UPDATE integrity_incidents SET status = 'restored', resolved_at = now()"
                                       " WHERE id = %s", (incident,))
                    await conn.execute(
                        "UPDATE custody SET storage = storage || %s, integrity_status = 'restored',"
                        " last_verified_at = now() WHERE batch_id = %s", (Jsonb({"n1": entry}), batch_id))
                    await audit.append(conn, self.m, "restore", "success", {
                        "incident_id": incident, "batch_id": batch_id, "source": source, "target": "n1",
                        "object_key": key, "sha256": expected, "new_version_id": version})
            self.m.restorations.labels(source=source, target="n1").inc()
            return 1
        if incident in self.failed_logged:  # un seul « échec » audité par incident, pas un par passage
            return 0
        self.failed_logged.add(incident)
        async with self.app.state.db.connection(timeout=5) as conn:
            async with conn.transaction():
                await audit.append(conn, self.m, "restore", "failed", {
                    "incident_id": incident, "batch_id": batch_id, "target": "n1", "detail": "aucune copie saine joignable"})
        return 0

    async def custody_chain_valid(self, conn) -> bool:
        """Recalcule toute la chaîne de garde depuis la genèse avec hklib.custody_hash."""
        # shortcut: relit toute la chaîne à chaque passage ; au-delà de ~200 000 maillons, vérifier par tranches
        cur = await conn.execute("SELECT batch_id::text, payload_hash, merkle_root, created_at, source_module, pow_nonce,"
                                 " pow_difficulty, previous_hash, current_hash FROM custody ORDER BY seq")
        previous = hklib.GENESIS_HASH
        for batch_id, payload, root, created, source, nonce, difficulty, prev, current in await cur.fetchall():
            if prev != previous or hklib.custody_hash(prev, batch_id, payload, root, created, source, nonce,
                                                      difficulty) != current:
                return False
            previous = current
        return True
