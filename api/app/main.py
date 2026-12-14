"""API HK 2026 : point de départ fourni par l'organisation.

Ce qui MARCHE déjà :
  - lecture des variables d'environnement du jury (classe Settings) ;
  - connexion à TimescaleDB (pool asynchrone `app.state.db`) ;
  - connexion aux trois MinIO (`app.state.minio["n1" | "n2" | "n3"]`, bucket `logs` déjà créé) ;
  - déclaration des 14 métriques obligatoires et des métriques de tableau de bord (module `metrics`) ;
  - GET /health et GET /metrics ;
  - mise à jour de hk_storage_healthy toutes les 5 s ;
  - métriques alimentées automatiquement : requêtes HTTP par route et code (hk_http_*),
    hk_build_info, et toutes les 10 s depuis la base : hk_custody_chain_length,
    hk_privacy_subjects, hk_integrity_incidents_open.

Ce qui reste à coder par l'équipe : toutes les routes qui répondent 501 (voir SUJET.md, partie
indiquée dans chaque route) et l'alimentation des métriques marquées « À ALIMENTER ».
Vous pouvez réorganiser ce fichier comme vous voulez, sans renommer les métriques.
Les calculs communs (signature, PoW, Merkle, chaîne de garde, pseudonyme) sont dans `app/hklib.py`.
"""

from __future__ import annotations

import asyncio
import hmac
import multiprocessing
from pathlib import Path
import os
import time
from concurrent.futures import ProcessPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client.core import CounterMetricFamily, REGISTRY
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
import urllib3
from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from . import archive, forensics, hklib, ingest, integrity, privacy

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
POOL_WORKERS = 3  # processus de calcul des lots (conteneur limité à 1,40 vCPU ; ils attendent aussi la base)


# --- configuration (noms imposés par le jury) -----------------------------------

@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(default_factory=lambda: (
        f"host=hot dbname={os.environ.get('HK_DB_NAME', 'hk2026')} user={os.environ.get('HK_DB_USER', 'hk2026')} "
        f"password={os.environ.get('HK_DB_PASSWORD', '')}"))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")))


MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


# --- les 14 métriques obligatoires (noms exacts, ne pas renommer) ----------------

class metrics:  # noqa: N801 - simple espace de noms
    logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et stockés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds", "Réception complète -> écriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5))
    pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
    replication_lag = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"])
    storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage répond", ["node"])
    integrity_last_verification = Gauge("hk_integrity_last_verification_timestamp", "Horodatage Unix de la dernière vérification")
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    # --- métriques de tableau de bord (contracts/metrics-dashboard.txt) ---------------
    # Alimentées par le socle :
    http_requests = Counter("hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"])
    http_duration = Histogram(
        "hk_http_request_duration_seconds", "Durée des requêtes HTTP par route", ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0))
    build_info = Gauge("hk_build_info", "Identité du rendu (valeur 1)", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
    privacy_subjects = Gauge("hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"])
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)")
    # À ALIMENTER par l'équipe :
    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s")
    replication_writes = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"])
    replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"])
    integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés")
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds", "Durée d'un passage du vérificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0))
    chain_valid = Gauge("hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"])
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])


REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


def _init_label_sets() -> None:
    """Crée chaque série à 0 pour que Grafana affiche les panneaux dès le démarrage."""
    # Une réponse 500 reste comptée à zéro tant que la route fonctionne.
    metrics.http_requests.labels(route="/ingest/batch", method="POST", code="500")
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
    metrics.restorations.labels(source="n2", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    # Tableau de bord : les compteurs démarrent à 0. hk_chain_valid n'est PAS initialisé :
    # tant que l'équipe ne le calcule pas, Grafana affiche « pas de mesure » plutôt qu'un faux 1.
    metrics.build_info.labels(team=os.environ.get("HK_TEAM_SLUG", "inconnue")).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for node in NODES:
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.pow_window_events.set(0)


# --- dépendances --------------------------------------------------------------

async def check_hot(app: FastAPI) -> dict:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET), timeout=2)
        status = "healthy" if ok else "degraded"
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {"status": status, "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        metrics.storage_healthy.labels(node=node).set(0)
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(check_minio(app, node) for node in NODES))
        await asyncio.sleep(5)


async def db_watch(app: FastAPI) -> None:
    """Toutes les 10 s : quelques compteurs lus directement en base pour le tableau de bord."""
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')")
                links, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001 - la base peut redémarrer ; on réessaie
            pass
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.db = AsyncConnectionPool(settings.db_dsn, min_size=4, max_size=20, open=False,
                                       check=AsyncConnectionPool.check_connection)  # écarte une connexion morte (base redémarrée)
    await app.state.db.open(wait=False)
    # délais courts : un MinIO arrêté doit échouer vite (l'ingestion continue, le rattrapage suit)
    http = urllib3.PoolManager(timeout=urllib3.Timeout(connect=1.0, read=5.0), maxsize=32,
                               retries=urllib3.Retry(total=1, backoff_factor=0.1, status_forcelist=(500, 502, 503, 504)))
    app.state.minio = {
        node: Minio(MINIO_HOSTS[node], access_key=settings.minio_user, secret_key=settings.minio_password, secure=False,
                    http_client=http)
        for node in NODES
    }
    _init_label_sets()
    app.state.pow = ingest.PowWindow()
    app.state.kek = privacy.kek(settings.master_key)
    # calcul des lots dans des processus séparés : le GIL du processus principal reste libre (latence)
    app.state.pool = ProcessPoolExecutor(
        max_workers=POOL_WORKERS, mp_context=multiprocessing.get_context("spawn"), initializer=ingest.init_worker,
        initargs=(settings.generator_key_fingerprint, settings.hmac_key, settings.master_key, settings.db_dsn))
    loop = asyncio.get_running_loop()
    await asyncio.gather(*(loop.run_in_executor(app.state.pool, ingest.ping) for _ in range(POOL_WORKERS)))
    app.state.storage_scan = {}
    app.state.scan_lock = asyncio.Lock()
    app.state.scan_at = 0.0
    app.state.replicator = archive.Replicator(app, metrics)
    app.state.chain_queue = asyncio.Queue()
    app.state.verifier = integrity.Verifier(app, metrics)
    app.state.metrics = metrics
    app.state.export_guard = forensics.ExportGuard()
    watchers = [asyncio.create_task(storage_watch(app)), asyncio.create_task(db_watch(app)),
                asyncio.create_task(pow_watch(app)), asyncio.create_task(app.state.replicator.sweep()), asyncio.create_task(app.state.replicator.flush()),
                asyncio.create_task(chain_writer(app)),
                asyncio.create_task(app.state.verifier.loop())]
    watchers += [asyncio.create_task(app.state.replicator.worker(node))
                 for node in NODES for _ in range(archive.WORKERS_PER_NODE)]
    # À vous : démarrer ici vos tâches de fond (vérificateur d'intégrité, réplication...).
    yield
    for watcher in watchers:
        watcher.cancel()
    app.state.pool.shutdown(cancel_futures=True)
    await app.state.db.close()


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Compte chaque requête par route (gabarit, pas l'URL brute), méthode et code HTTP."""
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


@app.get("/health")
async def health(request: Request):
    hot = await check_hot(request.app)
    nodes = await asyncio.gather(*(check_minio(request.app, node) for node in NODES))
    dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {"status": status, "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "dependencies": dependencies}
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


class NetworkCollector:
    """Octets reçus dans le namespace réseau de l'API, hors boucle locale."""

    def collect(self):
        try:
            counters = receive_bytes(Path("/proc/self/net/dev").read_text())
        except (OSError, ValueError, IndexError):
            return
        metric = CounterMetricFamily("hk_api_network_receive_bytes", "Octets reçus", labels=["interface"])
        for interface, count in counters.items():
            metric.add_metric([interface], count)
        yield metric


def receive_bytes(raw: str) -> dict[str, int]:
    result = {}
    for line in raw.splitlines()[2:]:
        interface, columns = line.strip().rsplit(":", 1)
        if interface != "lo":
            result[interface] = int(columns.split()[0])
    return result


REGISTRY.register(NetworkCollector())


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


EVENT_COLUMNS = ("log_id, batch_id, event_ts, source_type, source_node, src_ip_pseudo, dst_ip_pseudo, subject_pseudo,"
                 " actor_pseudo, action, status, event_type, content_masked, leaf_index, leaf_hash")
CHAIN_LOCK_ID = 2026  # verrou consultatif : un seul écrivain à la fois prend la tête de la chaîne de garde


async def pow_watch(app: FastAPI) -> None:
    """Publie la fenêtre glissante même sans trafic, pour que la difficulté redescende à 6 après un pic."""
    while True:
        count = app.state.pow.count()
        metrics.pow_window_events.set(count)
        metrics.pow_difficulty.set(app.state.pow.required_bits())
        await asyncio.sleep(0.25)


GROUP_MAX = 16  # lots au plus par transaction de l'écrivain de chaîne


async def store_batch(app: FastAPI, p: dict) -> dict:
    """Confie le lot (déjà contrôlé 1 à 6) à l'écrivain de chaîne ; attend son maillon ou son refus."""
    future = asyncio.get_running_loop().create_future()
    await app.state.chain_queue.put((p, future))
    return await asyncio.shield(future)


async def chain_writer(app: FastAPI) -> None:
    """Seul à écrire la chaîne de garde. Écriture groupée : tous les lots en attente partent dans UNE transaction
    (un seul fsync), chacun dans son SAVEPOINT. Un lot rejoué ou en erreur est annulé seul (aucune trace) ;
    les autres suivent. Rien n'est répondu, ni archivé, avant le COMMIT."""
    queue: asyncio.Queue = app.state.chain_queue
    s = app.state.settings
    while True:
        group = [await queue.get()]
        while len(group) < GROUP_MAX and not queue.empty():
            group.append(queue.get_nowait())
        done: list[tuple[dict, asyncio.Future, str, str]] = []
        try:
            async with app.state.db.connection(timeout=5) as conn:
                async with conn.transaction():
                    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (CHAIN_LOCK_ID,))
                    # Nouvelle lecture après acquisition du verrou pour voir le dernier commit.
                    cur = await conn.execute(
                        "SELECT (SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1),"
                        " ARRAY(SELECT batch_id::text FROM custody WHERE batch_id = ANY(%s::uuid[]))",
                        ([p["batch_id"] for p, _ in group],))
                    head, existing = await cur.fetchone()
                    seen = set(existing)
                    previous = head or hklib.GENESIS_HASH
                    for p, future in group:
                        if p["batch_id"].lower() in seen:  # rejeu (y compris deux fois dans le même groupe)
                            future.set_exception(ingest.Rejected("replay", 409))
                            continue
                        current = hklib.custody_hash(previous, p["batch_id"], p["payload_hash"], p["root"],
                                                     p["created_at"], p["source_module"], p["pow_nonce"],
                                                     p["pow_difficulty"])
                        try:
                            async with conn.transaction():  # SAVEPOINT : ce lot seul, tout ou rien
                                await conn.execute(
                                    "INSERT INTO custody (batch_id, source_module, key_fingerprint, created_at,"
                                    " event_count, payload_hash, merkle_root, previous_hash, current_hash,"
                                    " signature_valid, pow_nonce, pow_difficulty, storage)"
                                    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s, %s, %s)",
                                    (p["batch_id"], p["source_module"], s.generator_key_fingerprint, p["created_at"],
                                     p["n"], p["payload_hash"], p["root"], previous, current, p["pow_nonce"],
                                     p["pow_difficulty"],
                                     Jsonb({"key": archive.object_key(p["batch_id"]), "sha256": p["sha256"]})))
                                async with conn.cursor() as c2, c2.copy(f"COPY events ({EVENT_COLUMNS}) FROM STDIN") as cp:
                                    await cp.write(p["copy"])
                        except UniqueViolation:  # ex. log_id déjà présent : refus de CE lot, sans trace
                            future.set_exception(ingest.Rejected("replay", 409))
                            continue
                        except Exception as exc:  # noqa: BLE001 - lot invalide pour la base : lui seul échoue
                            future.set_exception(exc)
                            continue
                        seen.add(p["batch_id"].lower())
                        done.append((p, future, previous, current))
                        previous = current
        except Exception as exc:  # noqa: BLE001 - COMMIT ou connexion en échec : rien n'est écrit, 503 pour tous
            for p, future in group:
                if not future.done():
                    future.set_exception(exc)
            continue
        for p, future, previous, current in done:
            manifest = archive.build_manifest(p, p["leaves"], p["root"], p["sha256"], previous, current)
            app.state.replicator.enqueue(p["batch_id"], p["object"], manifest, p["sha256"])
            future.set_result({"merkle_root": p["root"], "current_hash": current, "object_sha256": p["sha256"]})


async def record_rejection(app: FastAPI, b: object, ip: str, err: ingest.Rejected) -> None:
    """Preuve minimale d'un refus : jamais le contenu du lot."""
    s = app.state.settings
    source = b.get("source_module") if isinstance(b, dict) else None
    batch_id = b.get("batch_id") if isinstance(b, dict) else None
    sender = hklib.pseudonym(s.hmac_key, f"{source if isinstance(source, str) else ''}|{ip}")
    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute(
                "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) VALUES (%s, %s, %s, %s)",
                (batch_id[:64] if isinstance(batch_id, str) else None, sender, err.cause, err.code))
    except Exception:  # noqa: BLE001 - la base indisponible ne doit pas transformer un refus en 500
        pass


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    raw = await request.body()
    start = time.perf_counter()  # hk_ingestion_seconds : lot reçu en entier -> écriture durable
    ip = request.client.host if request.client else ""
    # La difficulté exigée doit être connue AVANT le calcul : on compte les événements sans parser le JSON.
    # shortcut: un lot forgé peut gonfler ce compte (chaînes contenant "log_id") ; il ne fait que durcir la PoW
    n = raw.count(b'"log_id"')
    metrics.logs_received.inc(n)
    required_bits = request.app.state.pow.add(n)
    metrics.pow_difficulty.set(required_bits)
    metrics.pow_window_events.set(request.app.state.pow.count())
    try:
        p = await asyncio.get_running_loop().run_in_executor(request.app.state.pool, ingest.prepare, raw, required_bits)
        if not p["ok"]:
            raise ingest.Rejected(p["cause"], p["code"])
        metrics.pow_validations.labels(result="accepted").inc()
        result = await store_batch(request.app, p)
    except ingest.Rejected as err:
        if err.cause == "pow":
            metrics.pow_validations.labels(result="rejected").inc()
        elif err.cause in ("hash", "key", "signature", "clock"):  # la PoW est passée, échec plus loin
            metrics.pow_validations.labels(result="accepted").inc()
        metrics.batches.labels(result="rejected").inc()
        metrics.rejections.labels(cause=err.cause).inc()
        await record_rejection(request.app, p if isinstance(p, dict) else None, ip, err)
        return JSONResponse({"status": "rejected", "cause": err.cause}, status_code=err.code)
    except Exception as exc:  # noqa: BLE001 - base indisponible : rien n'a été écrit, le client peut renvoyer
        return JSONResponse({"status": "unavailable", "detail": type(exc).__name__}, status_code=503)
    metrics.ingestion_seconds.observe(time.perf_counter() - start)
    metrics.logs_accepted.inc(p["n"])
    for kind, count in p["secrets"].items():
        metrics.secret_redactions.labels(kind=kind).inc(count)
    metrics.batches.labels(result="accepted").inc()
    return JSONResponse({"status": "accepted", "batch_id": p["batch_id"], "events": p["n"], **result}, status_code=202)


@app.get("/storage/status")
async def storage_status(request: Request):
    """contracts/storage-status.schema.json : disponibilité testée maintenant, comptes relevés dans MinIO (≤ 10 s)."""
    app_ = request.app
    checks, _ = await asyncio.gather(
        asyncio.gather(*(check_minio(app_, node) for node in NODES)), archive.storage_scan(app_))
    nodes = {}
    for node, check in zip(NODES, checks):
        scan = app_.state.storage_scan.get(node, {})
        last = app_.state.replicator.last_write.get(node)
        nodes[node] = {
            "healthy": check["status"] == "healthy",
            "object_count": scan.get("object_count", 0),
            "version_count": scan.get("version_count", 0),
            "size_bytes": scan.get("size_bytes", 0),
            "replication_lag_seconds": round(metrics.replication_lag.labels(node=node)._value.get(), 3),
            "pending_objects": int(metrics.replication_pending.labels(node=node)._value.get()),
            "last_sync_at": datetime.fromtimestamp(last, timezone.utc).isoformat().replace("+00:00", "Z") if last else None,
            "object_lock_mode": scan.get("object_lock_mode"),
            "retention_until": scan.get("retention_until"),
        }
    return {"timestamp": archive.now_iso(), "nodes": nodes}


def jury_authorized(request: Request) -> bool:
    """Bearer HK_JURY_TOKEN, comparé en temps constant ; un jeton vide n'ouvre jamais rien."""
    token = request.app.state.settings.jury_token
    sent = request.headers.get("authorization", "")
    return bool(token) and hmac.compare_digest(sent.encode(), f"Bearer {token}".encode())


@app.get("/integrity/status")
async def integrity_status(request: Request):
    async with request.app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute("SELECT status, count(*) FROM integrity_incidents GROUP BY status")
        by_status = dict(await cur.fetchall())
        cur = await conn.execute(
            "SELECT id, detected_at, batch_id::text, node, object_key, expected_sha256, found_sha256, status, resolved_at"
            " FROM integrity_incidents ORDER BY id DESC LIMIT 20")
        recent = [{"id": i, "detected_at": d.isoformat(), "batch_id": b, "node": n, "object_key": k,
                   "expected_sha256": e, "found_sha256": f, "status": st,
                   "resolved_at": r.isoformat() if r else None} for i, d, b, n, k, e, f, st, r in await cur.fetchall()]
    last_ts = metrics.integrity_last_verification._value.get()
    return {
        "timestamp": archive.now_iso(),
        "interval_seconds": min(request.app.state.settings.integrity_interval_s, 10),
        "last_verification": request.app.state.verifier.last or None,
        "last_verification_age_seconds": round(time.time() - last_ts, 3) if last_ts else None,
        "expected_hash_source": "custody (base) ; copie de réparation : N2 (version notée dans custody), N3 en secours",
        "incidents": {"open": by_status.get("open", 0), "restored": by_status.get("restored", 0),
                      "failed": by_status.get("failed", 0), "recent": recent},
        "restorations": {f"{s_}->{t}": int(metrics.restorations.labels(source=s_, target=t)._value.get())
                         for s_, t in (("n2", "n1"), ("n3", "n1"))},
    }


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    if not jury_authorized(request):
        return JSONResponse({"detail": "jeton jury requis (Authorization: Bearer ...)"}, status_code=401)
    return {"status": "done", "verification": await request.app.state.verifier.run_pass()}


@app.get("/forensics/search")
async def forensics_search(request: Request):
    try:
        page = max(int(request.query_params.get("page", 1)), 1)
        size = max(int(request.query_params.get("page_size", 20)), 1)
    except ValueError:
        return JSONResponse({"detail": "page et page_size doivent être des entiers"}, status_code=422)
    code, body = await forensics.search(request.app, metrics, request.headers, request.query_params.get("q", ""),
                                        page, size)
    return JSONResponse(body, status_code=code)


@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    code, body = await forensics.erase(request.app, metrics, request.headers, subject_id, jury_authorized(request))
    return JSONResponse(body, status_code=code)


@app.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    return await forensics.status(request.app, subject_id)


@app.get("/audit/access")
async def audit_access(request: Request):
    code, body = await forensics.audit_access(request.app, metrics, request.headers, request.query_params)
    return JSONResponse(body, status_code=code)
