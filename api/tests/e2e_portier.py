"""Essai de bout en bout, parties 2 et 3, contre le socle qui tourne (preuves pour PREUVES.md).

    python api/tests/e2e_portier.py        (socle démarré, clé DEV du kit dans .env ; pip install jsonschema)

Tout est vérifié DIRECTEMENT : TimescaleDB (psql dans `hot`), les 3 MinIO (client Python dans le conteneur
`api`), Prometheus et `docker compose logs` ; jamais sur la seule parole de l'API.
"""

import base64
import copy
import json
import random
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KIT = next(ROOT.parent.glob("*/KIT"))
sys.path.insert(0, str(KIT / "generator-dev"))
sys.path.insert(0, str(ROOT / "api"))
import hk2026_generator as gen  # noqa: E402
from app import hklib  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

API = f"http://127.0.0.1:{int(os.getenv('HK_PUBLIC_PORT', '19443'))}"
DEV = gen.derive_dev_private_key()
SECRET_VARIANTS = [  # nos propres variantes, en plus de 03-secret-leak-batch.json
    '{"user": "bob", "password": "Tr0ub4dor&3"}', "PASSWORD : hunter2xx", "pwd='s3cr3t value'",
    "connexion postgres://app:SuperSecret9@db:5432/x", "Authorization: Basic dXNlcjpwYXNzd29yZA==",
    "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl", "access_token=ya29a0AfH6SMBzz",
    "Set-Cookie: JSESSIONID=ABCDEF0123456789; Secure", "x-api-key: zzKEYzz123456", "aws AKIAIOSFODNN7EXAMPLE",
    "stripe sk_live_4eC39HqLyjWDarjtT1zdp7dc", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAzz\n-----END RSA PRIVATE KEY-----",
]
SECRET_TOKENS = ["HKDEV-", "Tr0ub4dor", "hunter2xx", "s3cr3t value", "SuperSecret9", "dXNlcjpwYXNzd29yZA",
                 "eyJzdWIiOiIxMjM0In0", "ya29a0AfH6SMBzz", "ABCDEF0123456789", "zzKEYzz123456", "AKIAIOSFODNN7EXAMPLE",
                 "sk_live_4eC39HqLyjWDarjtT1zdp7dc", "MIIEpAIBAAKCAQEAzz"]
results: list[tuple[bool, str]] = []


def check(ok: bool, label: str) -> bool:
    results.append((bool(ok), label))
    print(f"{'OK ' if ok else 'KO '} {label}")
    return ok


def post(batch) -> int:
    req = urllib.request.Request(f"{API}/ingest/batch", data=json.dumps(batch).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def batch(created_at=None, key=DEV, count=20, scenario="mixed"):
    return gen.generate_batch(seed=random.randrange(1 << 40), count=count, scenario=scenario,
                              created_at=created_at or datetime.now(timezone.utc), difficulty=6, private_key=key)


def resign(b: dict) -> dict:
    """Même logs, nouvel envoi : batch_id neuf, created_at = maintenant, signature/hash/PoW recalculés (clé DEV)."""
    b = copy.deepcopy(b)
    b["batch_id"] = gen.deterministic_uuid(random.Random())
    b["created_at"] = gen.iso_utc(datetime.now(timezone.utc))
    b["payload_hash"] = hklib.payload_hash(b["logs"])
    b["signature"] = base64.b64encode(DEV.sign(hklib.canonical_json(b["logs"]), ec.ECDSA(hashes.SHA256()))).decode()
    b["pow_nonce"], _ = gen.find_pow(b["pow_challenge"], b["payload_hash"], 6)
    b["pow_difficulty"] = 6
    return b


def sql(query: str) -> str:
    return subprocess.run(["docker", "compose", "exec", "-T", "hot", "psql", "-U", "hk2026", "-d", "hk2026",
                           "-tAc", query], cwd=ROOT, capture_output=True, text=True, encoding="utf-8").stdout.strip()


MINIO_PRELUDE = """
import os, io, json, sys
from minio import Minio
H = {'n1': 'warm-n1:9000', 'n2': 'cold-n2:9000', 'n3': 'cold-n3:9000'}
C = {n: Minio(h, os.environ['HK_MINIO_ROOT_USER'], os.environ['HK_MINIO_ROOT_PASSWORD'], secure=False) for n, h in H.items()}
"""


def in_api(code: str) -> str:
    """Exécute du Python dans le conteneur api (seul accès réseau aux MinIO, avec le compte root)."""
    r = subprocess.run(["docker", "compose", "exec", "-T", "api", "python", "-"], input=MINIO_PRELUDE + code,
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    return r.stdout.strip() + r.stderr.strip()


def minio_counts() -> dict:
    return json.loads(in_api("print(json.dumps({n: sum(1 for _ in c.list_objects('logs', recursive=True)) for n, c in C.items()}))"))


def prom(query: str) -> str:
    out = subprocess.run(["docker", "compose", "exec", "-T", "prometheus", "wget", "-qO-",
                          f"http://localhost:9090/api/v1/query?query={urllib.request.quote(query)}"],
                         cwd=ROOT, capture_output=True, text=True).stdout
    res = json.loads(out)["data"]["result"]
    return res[0]["value"][1] if res else "pas de mesure"


def bad_pow(b):
    b = copy.deepcopy(b)
    b["pow_nonce"] = gen.find_invalid_pow_nonce(b["pow_challenge"], b["payload_hash"], 6)
    return b


def part2() -> dict:
    print("== Partie 2 : les 7 contrôles")
    before = {t: int(sql(f"SELECT count(*) FROM {t}")) for t in ("custody", "events", "rejections")}
    objects_before = minio_counts()
    ok = batch()
    tampered = copy.deepcopy(batch())
    tampered["logs"][0]["action"] = "modifié en route"
    cases = [
        ("lot valide", ok, 202), ("rejeu du même lot", ok, 409),
        ("structure : 0 événement", {**batch(), "logs": []}, 422), ("PoW insuffisante", bad_pow(batch()), 429),
        ("lot modifié (hash)", tampered, 422), ("cumul PoW + hash -> PoW d'abord", bad_pow(tampered), 429),
        ("autre clé, bien signé", batch(key=ec.generate_private_key(ec.SECP256R1())), 403),
        ("horloge +5 min", batch(created_at=datetime.now(timezone.utc) + timedelta(minutes=5)), 422),
        ("horloge -5 min", batch(created_at=datetime.now(timezone.utc) - timedelta(minutes=5)), 422),
    ]
    manifest = json.loads((KIT / "sample-corpus/manifest.json").read_text(encoding="utf-8"))["cases"]
    for case in manifest:
        if "expected_http" in case and case["file"] != "06-replay-copy.json":
            cases.append((f"corpus {case['file']}", json.loads((KIT / "sample-corpus" / case["file"]).read_text(
                encoding="utf-8")), case["expected_http"]))
    for name, b, expected in cases:
        got = post(b)
        check(got == expected, f"{got} (attendu {expected})  {name}")
    time.sleep(3)
    after = {t: int(sql(f"SELECT count(*) FROM {t}")) for t in ("custody", "events", "rejections")}
    delta = {t: after[t] - before[t] for t in after}
    refused = sum(1 for _, _, e in cases if e != 202)
    check(delta == {"custody": 1, "events": len(ok["logs"]), "rejections": refused},
          f"refus sans trace : nouvelles lignes {delta} (attendu custody=1, events={len(ok['logs'])}, rejections={refused})")
    objects_after = minio_counts()
    check(all(objects_after[n] - objects_before[n] == 2 for n in objects_after),
          f"MinIO : seul le lot accepté est archivé (objet + manifeste) {objects_before} -> {objects_after}")
    return ok


def part3(first_ok: dict) -> None:
    print("\n== Partie 3 : nettoyer, ranger, prouver")
    leak = resign(json.loads((KIT / "sample-corpus/03-secret-leak-batch.json").read_text(encoding="utf-8")))
    variants = batch(count=len(SECRET_VARIANTS), scenario="secret_leak")
    for e, text in zip(variants["logs"], SECRET_VARIANTS):
        e["free_text"] = f"{text} (de {e['subject_id']} sur {e['src_ip']})"
    variants = resign(variants)
    sent = [first_ok, leak, variants]
    t0 = time.monotonic()
    check(post(leak) == 202 and post(variants) == 202, "03-secret-leak (re-daté) et nos variantes de secrets acceptés")

    # chaque lot accepté : 1 custody, ses events, objet dans N1/N2/N3 en moins de 5 s
    ids = [b["batch_id"] for b in sent]
    id_list = ",".join(f"'{i}'" for i in ids)
    while time.monotonic() - t0 < 5 and sql(
            f"SELECT count(*) FROM custody WHERE batch_id IN ({id_list}) AND storage ?& array['n1','n2','n3']") != "3":
        time.sleep(0.2)
    elapsed = time.monotonic() - t0
    rows = sql(f"SELECT c.batch_id, c.event_count, (SELECT count(*) FROM events e WHERE e.batch_id = c.batch_id),"
               f" c.storage ?& array['n1','n2','n3'] FROM custody c WHERE c.batch_id IN ({id_list})").splitlines()
    check(len(rows) == 3 and all(r.split("|")[1] == r.split("|")[2] and r.endswith("|t") for r in rows),
          f"1 ligne custody + ses events + objet N1/N2/N3 pour chaque lot, en {elapsed:.2f} s (< 5 s)")
    present = json.loads(in_api(f"""
ids = {ids!r}
out = {{}}
for n, c in C.items():
    out[n] = all(c.stat_object('logs', f'batches/{{i}}.json') and c.stat_object('logs', f'manifests/{{i}}.json') for i in ids)
print(json.dumps(out))"""))
    check(all(present.values()), f"objets et manifestes présents, relus dans MinIO : {present}")

    # aucune donnée personnelle ni aucun secret en clair : base, N1/N2/N3, logs
    clear = sorted({v for b in sent for e in b["logs"] for v in (e["src_ip"], e["dst_ip"], e["subject_id"], e["actor"])})
    needles = clear + SECRET_TOKENS
    found_db = sql("SELECT string_agg(t, ',') FROM unnest(ARRAY[" + ",".join("'" + n.replace("'", "''") + "'" for n in needles)
                   + "]) AS t WHERE EXISTS (SELECT 1 FROM events WHERE events::text LIKE '%' || t || '%')"
                   " OR EXISTS (SELECT 1 FROM custody WHERE custody::text LIKE '%' || t || '%')"
                   " OR EXISTS (SELECT 1 FROM rejections WHERE rejections::text LIKE '%' || t || '%')"
                   " OR EXISTS (SELECT 1 FROM subject_keys WHERE subject_keys::text LIKE '%' || t || '%')")
    check(not found_db, f"base (events, custody, rejections, subject_keys) : aucune des {len(needles)} valeurs en clair {found_db}")
    found_minio = in_api(f"""
needles = {needles!r}
hits = set()
for n, c in C.items():
    for o in c.list_objects('logs', recursive=True, include_version=True):
        if o.is_delete_marker:
            continue
        data = c.get_object('logs', o.object_name, version_id=o.version_id).read().decode()
        hits |= {{f'{{n}}:{{x}}' for x in needles if x in data}}
print(sorted(hits))""")
    check(found_minio == "[]", f"N1, N2, N3 (toutes versions) : aucune valeur en clair {found_minio}")
    logs = subprocess.run(["docker", "compose", "logs", "--no-color"], cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", errors="replace").stdout
    found_logs = [x for x in needles if x in logs]
    check(not found_logs, f"docker compose logs : aucune valeur en clair {found_logs}")
    sample = sql(f"SELECT string_agg(content_masked, ' || ') FROM (SELECT content_masked FROM events"
                 f" WHERE batch_id = '{variants['batch_id']}' LIMIT 4) s")
    print("    exemple content_masked :", sample[:300])
    redactions = prom("sum(hk_secret_redactions_total)")
    check(redactions not in ("0", "pas de mesure"), f"hk_secret_redactions_total = {redactions}")

    # données personnelles chiffrées par sujet, clés chiffrées par HK_MASTER_KEY
    keys = sql("SELECT count(*), count(wrapped_key), count(destroyed_at), min(length(wrapped_key)) FROM subject_keys").split("|")
    subjects = len({e["subject_id"] for b in sent for e in b["logs"]})
    check(int(keys[0]) >= subjects and int(keys[1]) + int(keys[2]) == int(keys[0]) and keys[3] == "60",
          f"subject_keys : {keys[0]} clés (≥ {subjects} sujets) : {keys[1]} chiffrées (60 octets = nonce + DEK + tag),"
          f" {keys[2]} détruites (effacement)")

    # Merkle et chaîne de garde recalculés à la main avec hklib
    for b in sent:
        root = hklib.merkle_root(hklib.merkle_leaves(b["logs"]))
        prev, current, db_root = sql(f"SELECT previous_hash, current_hash, merkle_root FROM custody"
                                     f" WHERE batch_id = '{b['batch_id']}'").split("|")
        mine = hklib.custody_hash(prev, b["batch_id"], b["payload_hash"], root, b["created_at"], b["source_module"],
                                  b["pow_nonce"], b["pow_difficulty"])
        check(root == db_root and mine == current, f"racine Merkle et current_hash recalculés = les nôtres ({b['batch_id'][:8]})")
    manifest = json.loads(in_api(f"print(C['n2'].get_object('logs', 'manifests/{leak['batch_id']}.json').read().decode())"))
    check(manifest["leaves"] == [x.hex() for x in hklib.merkle_leaves(leak["logs"])]
          and manifest["object_sha256"] == sql(f"SELECT storage->>'sha256' FROM custody WHERE batch_id='{leak['batch_id']}'"),
          "manifeste N2 : feuilles = hklib.merkle_leaves, SHA-256 objet = custody")

    # 100 lots en parallèle : aucune branche
    burst = [batch(count=10) for _ in range(100)]
    with ThreadPoolExecutor(32) as pool:
        codes = list(pool.map(post, burst))
    check(codes.count(202) == 100, f"100 lots en parallèle : {codes.count(202)} x 202")
    chain = sql("SELECT previous_hash || ' ' || current_hash FROM custody ORDER BY seq").splitlines()
    links = dict(line.split() for line in chain)
    walk, node = 0, hklib.GENESIS_HASH
    while node in links:
        node, walk = links[node], walk + 1
    check(walk == len(chain) == len(links), f"chaîne de garde : {len(chain)} maillons, parcours linéaire depuis la genèse = {walk}, aucune branche")

    # WORM : suppression et écrasement avec le compte root
    worm = in_api(f"""
key = 'batches/{leak['batch_id']}.json'
for n in ('n2', 'n3'):
    c = C[n]
    v = c.stat_object('logs', key)
    before = c.get_object('logs', key, version_id=v.version_id).read()
    try:
        c.remove_object('logs', key, version_id=v.version_id); deleted = 'SUPPRIMÉ'
    except Exception as e: deleted = 'refusé (' + getattr(e, 'code', type(e).__name__) + ')'
    try:
        c.put_object('logs', key, io.BytesIO(b'pirate'), 6); put = 'nouvelle version créée'
    except Exception as e: put = 'refusé (' + getattr(e, 'code', type(e).__name__) + ')'
    intact = c.get_object('logs', key, version_id=v.version_id).read() == before
    try:
        c.remove_object('logs', key, version_id=v.version_id); still = 'SUPPRIMÉ'
    except Exception as e: still = 'refusé'
    print(n, '| suppression de la version :', deleted, '| écrasement :', put, '| version d origine intacte :', intact)""")
    print("   ", worm.replace("\n", "\n    "))
    check("SUPPRIMÉ" not in worm and worm.count("intacte : True") == 2,
          "N2/N3 : suppression refusée ; un écrasement ne crée qu'une nouvelle version, l'original reste intact")

    # /storage/status selon le schéma
    status = json.loads(urllib.request.urlopen(f"{API}/storage/status", timeout=5).read())
    try:
        import jsonschema
        jsonschema.validate(status, json.loads((KIT / "contracts/storage-status.schema.json").read_text(encoding="utf-8")))
        valid = "conforme au schéma"
    except ImportError:
        valid = "jsonschema absent (pip install jsonschema)"
    except Exception as e:  # noqa: BLE001
        valid = f"NON conforme : {e}"
    print("   ", json.dumps(status["nodes"]["n2"]))
    check(valid == "conforme au schéma" and all(n["healthy"] for n in status["nodes"].values())
          and status["nodes"]["n2"]["object_lock_mode"] == "COMPLIANCE", f"/storage/status : {valid}")

    # Grafana (via Prometheus) : zones 3/4 et tableau G
    time.sleep(4)
    for query in ("max(hk_replication_lag_seconds)", "sum(hk_replication_pending_objects)",
                  'sum(hk_replication_writes_total{result="ok"})', 'sum(hk_replication_writes_total{result="failed"})',
                  "min(hk_storage_healthy)", "max_over_time(hk_db_secret_scan_suspects[5m])", "hk_db_secret_scan_sampled"):
        print(f"    {query} = {prom(query)}")
    check(prom("max_over_time(hk_db_secret_scan_suspects[5m])") == "0", "tableau G : secrets suspects restés en clair = 0")
    check(float(prom("max(hk_replication_lag_seconds)")) < 5 and prom("sum(hk_replication_pending_objects)") == "0",
          "réplication : retard < 5 s, aucun objet en attente")


def main() -> int:
    ok = part2()
    part3(ok)
    failed = [label for good, label in results if not good]
    print(f"\nRÉSULTAT : {len(results) - len(failed)}/{len(results)} OK" + ("" if not failed else " — échecs :"))
    for label in failed:
        print("  -", label)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
