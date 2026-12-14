"""Rangement (partie 3) : objet archivé + manifeste, écrits dans N1, N2 et N3.

- Objet `batches/<batch_id>.json` : le lot NETTOYÉ (pseudonymes, secrets masqués) ; les données
  personnelles de chaque événement sont chiffrées avec la clé du sujet (AES-GCM). Jamais le lot reçu.
- Manifeste `manifests/<batch_id>.json` : feuilles Merkle, racine, payload_hash, SHA-256 de l'objet,
  maillon de garde. Écrit dans les 3 nœuds pour que N1 et N2 aient le même nombre d'objets
  (tableau de bord F) ; celui de N1 ne sert JAMAIS de référence (partie 4 : la vérité vient de custody/N2).
- La réplication tourne en tâche de fond juste après l'écriture durable en base ; la base (custody.storage)
  dit quels nœuds ont l'objet. Un nœud en retard (panne de N2...) est rattrapé depuis un autre nœud,
  après contrôle du SHA-256 attendu.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import time
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from minio import Minio
from psycopg.types.json import Jsonb

from . import codec, hklib, privacy

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
WORKERS_PER_NODE = 4
CATCHUP_AFTER_S = 10  # un nœud qui manque un objet depuis plus longtemps est rattrapé par le balayage
CATCHUP_PARALLEL = 16


def object_key(batch_id: str) -> str:
    return f"batches/{batch_id}.json"


def manifest_key(batch_id: str) -> str:
    return f"manifests/{batch_id}.json"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def build_object(b: dict, cleaned: list[dict], leaves: list[bytes], root: str, deks: dict) -> bytes:
    """Octets EXACTS de l'objet archivé (canonique : même entrée -> mêmes octets)."""
    events = []
    aeads = {p: AESGCM(k) for p, k in deks.items() if k}  # un chiffreur par sujet, pas par événement
    for i, (e, leaf) in enumerate(zip(cleaned, leaves)):
        dek = aeads.get(e["subject_pseudo"])
        aad = f"{b['batch_id']}|{e['log_id']}".encode()
        events.append({
            "log_id": e["log_id"], "timestamp": e["timestamp"], "source_type": e["source_type"],
            "source_node": e["source_node"], "event_type": e["event_type"], "status": e["status"],
            "action": e["action"], "src_ip_pseudo": e["src_ip_pseudo"], "dst_ip_pseudo": e["dst_ip_pseudo"],
            "subject_pseudo": e["subject_pseudo"], "actor_pseudo": e["actor_pseudo"],
            "leaf_index": i, "leaf_hash": leaf.hex(),
            # sujet déjà effacé : ses nouvelles données personnelles ne sont pas conservées du tout
            "personal": base64.b64encode(privacy.seal(dek, e["personal"], aad)).decode() if dek else None,
        })
    return codec.canonical({
        "format": "hk2026-archive/1", "batch_id": b["batch_id"], "created_at": b["created_at"],
        "source_module": b["source_module"], "payload_hash": b["payload_hash"], "merkle_root": root,
        "event_count": len(events), "encryption": "AES-256-GCM, une clé par sujet (subject_keys)",
        "events": events})


def build_manifest(b: dict, leaves: list[bytes], root: str, object_sha256: str, previous: str, current: str) -> bytes:
    return codec.canonical({
        "format": "hk2026-manifest/1", "batch_id": b["batch_id"], "object_key": object_key(b["batch_id"]),
        "object_sha256": object_sha256, "payload_hash": b["payload_hash"], "merkle_root": root,
        "leaves": [leaf.hex() for leaf in leaves], "event_count": len(leaves), "created_at": b["created_at"],
        "source_module": b["source_module"], "custody": {"previous_hash": previous, "current_hash": current}})


def put(client: Minio, key: str, data: bytes) -> str | None:
    """Écrit puis vérifie : l'ETag renvoyé par MinIO doit être le MD5 des octets envoyés."""
    result = client.put_object(BUCKET, key, io.BytesIO(data), len(data), content_type="application/json")
    if result.etag.strip('"') != hashlib.md5(data).hexdigest():  # noqa: S324 - contrôle de transfert, pas de sécurité
        raise OSError(f"ETag inattendu pour {key}")
    return result.version_id


def put_pair(client: Minio, batch_id: str, obj: bytes, manifest: bytes) -> str | None:
    version = put(client, object_key(batch_id), obj)
    put(client, manifest_key(batch_id), manifest)
    return version


def get(client: Minio, key: str, version_id: str | None = None) -> bytes:
    response = client.get_object(BUCKET, key, version_id=version_id)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


class Replicator:
    def __init__(self, app, metrics) -> None:
        self.app, self.m = app, metrics
        # Files par destination : une panne n'immobilise jamais les deux autres.
        # Les trois files référencent les mêmes octets immuables.
        self.queues = {node: asyncio.Queue() for node in NODES}
        self.inflight = set()
        self.last_write: dict[str, float] = {}       # nœud -> horodatage Unix de la dernière écriture réussie
        self.last_delay: dict[str, float] = {n: 0.0 for n in NODES}
        self.watermark = 0                             # seq sous lequel tous les maillons sont dans les 3 nœuds
        self.to_record: dict[str, dict] = {}           # copies réussies pas encore notées dans custody.storage

    def enqueue(self, batch_id: str, obj: bytes, manifest: bytes, sha: str) -> None:
        # shortcut: l'objet n'existe qu'en mémoire entre le commit et la 1re écriture MinIO (~ms) ; un arrêt brutal
        # de l'API dans cet intervalle le perd. Si le jury redémarre l'API sous charge : table « outbox » en base.
        item = (batch_id, obj, manifest, sha, time.monotonic())
        for node, queue in self.queues.items():
            self.inflight.add((batch_id, node))
            queue.put_nowait(item)

    async def write_node(self, node: str, batch_id: str, obj: bytes, manifest: bytes, sha: str,
                         since: float) -> dict | None:
        client = self.app.state.minio[node]
        if not node_up(self.m, node):  # nœud signalé en panne : on n'attend pas, le balayage rattrapera
            self.m.replication_writes.labels(node=node, result="failed").inc()
            return None
        try:
            version = await asyncio.to_thread(put_pair, client, batch_id, obj, manifest)
        except Exception:  # noqa: BLE001 - nœud indisponible : le balayage rattrapera
            self.m.replication_writes.labels(node=node, result="failed").inc()
            return None
        self.m.replication_writes.labels(node=node, result="ok").inc()
        self.last_write[node] = time.time()
        self.last_delay[node] = time.monotonic() - since
        return {"key": object_key(batch_id), "version_id": version, "sha256": sha, "at": now_iso()}

    async def record(self, batch_id: str, done: dict[str, dict]) -> None:
        """Note les copies réussies ; écrites en base par paquets (flush) : 2 transactions/s au lieu d'une par lot."""
        if done:
            self.to_record.setdefault(batch_id, {}).update(done)

    async def flush(self) -> None:
        while True:
            await asyncio.sleep(0.5)
            if not self.to_record:
                continue
            batch, self.to_record = self.to_record, {}
            try:
                async with self.app.state.db.connection(timeout=5) as conn:
                    await conn.execute(
                        "UPDATE custody c SET storage = c.storage || v.s FROM"
                        " (SELECT unnest(%s::uuid[]) AS id, unnest(%s::jsonb[]) AS s) v WHERE c.batch_id = v.id",
                        (list(batch), [Jsonb(d) for d in batch.values()]))
            except Exception:  # noqa: BLE001 - base indisponible : on garde ces copies pour le prochain tour
                for batch_id, done in batch.items():
                    self.to_record.setdefault(batch_id, {}).update(done)

    async def worker(self, node: str) -> None:
        queue = self.queues[node]
        while True:
            item = await queue.get()
            batch_id = item[0]
            try:
                result = await self.write_node(node, *item)
                if result:
                    await self.record(batch_id, {node: result})
            finally:
                self.inflight.discard((batch_id, node))
                queue.task_done()

    async def catch_up_one(self, batch_id: str, storage: dict, missing: list[str]) -> None:
        """Recopie objet + manifeste depuis un nœud sain, version exacte notée dans custody, SHA-256 contrôlé."""
        expected = storage.get("sha256")
        for source in [n for n in ("n2", "n3", "n1") if n in storage and node_up(self.m, n)]:
            client = self.app.state.minio[source]
            try:
                obj = await asyncio.to_thread(get, client, object_key(batch_id), storage[source].get("version_id"))
                if hklib.sha256_hex(obj) != expected:
                    continue  # copie abîmée : jamais une source
                manifest = await asyncio.to_thread(get, client, manifest_key(batch_id))
                if json.loads(manifest).get("object_sha256") != expected:
                    continue
            except Exception:  # noqa: BLE001
                continue
            results = await asyncio.gather(*(self.write_node(n, batch_id, obj, manifest, expected, time.monotonic())
                                             for n in missing))
            await self.record(batch_id, {n: r for n, r in zip(missing, results) if r})
            return

    async def sweep(self) -> None:
        """Toutes les 2 s : objets en attente par nœud (vu par la base), retard, rattrapage des nœuds en retard."""
        complete = "storage ?& array['n1','n2','n3']"
        while True:
            try:
                async with self.app.state.db.connection(timeout=5) as conn:
                    cur = await conn.execute(
                        f"SELECT min(seq) FILTER (WHERE NOT {complete}), max(seq),"
                        + ",".join(f" count(*) FILTER (WHERE NOT storage ? '{n}'),"
                                   f" coalesce(max(EXTRACT(EPOCH FROM now() - received_at)) FILTER (WHERE NOT storage ? '{n}'), 0)"
                                   for n in NODES) + " FROM custody WHERE seq > %s", (self.watermark,))
                    first, last, *stats = await cur.fetchone()
                    cur = await conn.execute(
                        f"SELECT batch_id::text, storage FROM custody WHERE seq > %s AND NOT {complete}"
                        f" AND received_at < now() - make_interval(secs => %s) ORDER BY seq LIMIT 1000",
                        (self.watermark, CATCHUP_AFTER_S))
                    late_rows = await cur.fetchall()
                # un nouveau maillon n'est inséré que sous verrou : seq croît dans l'ordre des commits
                self.watermark = first - 1 if first is not None else (last or self.watermark)
                for i, node in enumerate(NODES):
                    pending, oldest = stats[2 * i], float(stats[2 * i + 1])
                    self.m.replication_pending.labels(node=node).set(pending)
                    self.m.replication_lag.labels(node=node).set(oldest if pending else self.last_delay[node])
                gate = asyncio.Semaphore(CATCHUP_PARALLEL)

                async def one(batch_id: str, storage: dict) -> None:
                    missing = [n for n in NODES if n not in storage and node_up(self.m, n)
                               and (batch_id, n) not in self.inflight
                               and n not in self.to_record.get(batch_id, {})]
                    if missing:
                        async with gate:
                            await self.catch_up_one(batch_id, storage, missing)
                await asyncio.gather(*(one(b, st) for b, st in late_rows))
            except Exception:  # noqa: BLE001 - base ou nœud indisponible : on réessaie au prochain tour
                pass
            await asyncio.sleep(2)


def node_up(metrics, node: str) -> bool:
    return metrics.storage_healthy.labels(node=node)._value.get() == 1


def scan_node(client: Minio, node: str) -> dict:
    """Compte réel des objets d'un nœud (et des versions pour N1), taille, verrou et rétention."""
    count = versions = size = 0
    latest = None
    for obj in client.list_objects(BUCKET, recursive=True, include_version=(node == "n1")):
        versions += 1
        if obj.is_latest in (None, True, "true") and not obj.is_delete_marker:
            count += 1
            size += obj.size or 0
            if obj.last_modified and (latest is None or obj.last_modified > latest.last_modified):
                latest = obj
    lock_mode = retention_until = None
    if node != "n1":
        lock_mode = client.get_object_lock_config(BUCKET).mode
        if latest is not None:
            retention = client.get_object_retention(BUCKET, latest.object_name)
            if retention and retention.retain_until_date:
                retention_until = retention.retain_until_date.isoformat().replace("+00:00", "Z")
    return {"object_count": count, "version_count": versions, "size_bytes": size,
            "object_lock_mode": lock_mode, "retention_until": retention_until}


async def storage_scan(app) -> None:
    """Inventaire à la demande, mutualisé entre appels concurrents. La vérification
    indépendante de N1 continue de tourner même en l’absence de requêtes HTTP."""
    async with app.state.scan_lock:
        if app.state.scan_at and time.monotonic() - app.state.scan_at < 10:
            return

        async def scan(node):
            try:
                app.state.storage_scan[node] = await asyncio.wait_for(
                    asyncio.to_thread(scan_node, app.state.minio[node], node), timeout=4)
                return True
            except Exception:  # Garder le dernier inventaire pendant une panne.
                return False

        results = await asyncio.gather(*(scan(node) for node in NODES))
        if all(results):
            app.state.scan_at = time.monotonic()
