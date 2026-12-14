"""Essai réel de la partie 4 (épreuves C et F) contre le socle qui tourne. Preuves pour PREUVES.md.

    python api/tests/e2e_partie4.py

C : un octet d'un objet N1 modifié + son manifeste N1 (« le hash affiché à côté ») ; puis objet N1 supprimé.
F : `docker compose stop cold-n2` sous charge, puis `start` ; rattrapage mesuré.
Tout est constaté dans TimescaleDB, les MinIO et Prometheus, pas sur la parole de l'API.
"""

import json
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_portier import API, ROOT, batch, check, in_api, post, prom, results, sql  # noqa: E402


def env(name: str) -> str:
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(name + "="):
            return line.split("=", 1)[1]
    return ""


def http(method: str, path: str, token: str | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(API + path, method=method, headers={"Authorization": f"Bearer {token}"} if token else {})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, {}


def wait(predicate, timeout: float, step: float = 0.5):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        value = predicate()
        if value:
            return time.monotonic() - start, value
        time.sleep(step)
    return None, None


def compose(*args: str) -> None:
    subprocess.run(["docker", "compose", *args], cwd=ROOT, capture_output=True)


def attack_c() -> None:
    print("== Épreuve C : pirate silencieux")
    sent = [batch(count=50) for _ in range(3)]
    check(all(post(b) == 202 for b in sent), "3 lots acceptés")
    target = sent[1]["batch_id"]
    wait(lambda: sql(f"SELECT storage ?& array['n1','n2','n3'] FROM custody WHERE batch_id='{target}'") == "t", 10)
    key = f"batches/{target}.json"
    tamper = in_api(f"""
import hashlib
c = C['n1']
data = bytearray(c.get_object('logs', '{key}').read())
data[len(data) // 2] ^= 0x01                      # un seul octet modifié
c.put_object('logs', '{key}', io.BytesIO(bytes(data)), len(data))
m = json.loads(c.get_object('logs', 'manifests/{target}.json').read())
m['object_sha256'] = hashlib.sha256(bytes(data)).hexdigest()   # le hash posé à côté, falsifié lui aussi
raw = json.dumps(m).encode(); c.put_object('logs', 'manifests/{target}.json', io.BytesIO(raw), len(raw))
print(hashlib.sha256(bytes(data)).hexdigest())""")
    t0 = time.monotonic()
    print("    objet N1 modifié (1 octet) + manifeste N1 falsifié ; sha trouvé =", tamper[:16])
    detected, _ = wait(lambda: sql(f"SELECT id FROM integrity_incidents WHERE batch_id='{target}'"), 30, 0.2)
    check(detected is not None and detected < 15, f"incident détecté en {detected and round(detected, 1)} s (< 15 s)")
    repaired, _ = wait(lambda: sql(f"SELECT 1 FROM integrity_incidents WHERE batch_id='{target}' AND status='restored'"), 30, 0.2)
    print(f"    réparé {repaired and round(repaired + (detected or 0), 1)} s après l'altération ;",
          sql(f"SELECT id, node, left(expected_sha256,16), left(found_sha256,16), status, resolved_at - detected_at"
              f" FROM integrity_incidents WHERE batch_id='{target}'"))
    same = in_api(f"""
import hashlib
n1 = C['n1'].get_object('logs', '{key}').read()
v2 = {json.dumps(sql(f"SELECT storage->'n2'->>'version_id' FROM custody WHERE batch_id='{target}'"))}
n2 = C['n2'].get_object('logs', '{key}', version_id=v2).read()
print(n1 == n2, hashlib.sha256(n1).hexdigest() == {json.dumps(sql(f"SELECT storage->>'sha256' FROM custody WHERE batch_id='{target}'"))})""")
    check(same == "True True", f"objet N1 identique octet pour octet à N2, SHA-256 = custody : {same}")
    trail = sql(f"SELECT string_agg(action || ':' || result, ', ' ORDER BY seq) FROM audit_log WHERE details->>'batch_id' = '{target}'")
    check(trail == "integrity_incident:failed, restore:success", f"audit : {trail}")
    check(sql(f"SELECT integrity_status FROM custody WHERE batch_id='{target}'") == "restored", "custody.integrity_status = restored")

    victim = sent[2]["batch_id"]
    in_api(f"C['n1'].remove_object('logs', 'batches/{victim}.json')")
    took, _ = wait(lambda: sql(f"SELECT 1 FROM integrity_incidents WHERE batch_id='{victim}' AND status='restored'"), 30, 0.2)
    check(took is not None and took < 15, f"objet N1 supprimé : détecté et recopié depuis N2 en {took and round(took, 1)} s")

    for query in ('sum(hk_integrity_incidents_total)', 'sum(hk_restorations_total)', 'hk_chain_valid{chain="custody"}',
                  'hk_chain_valid{chain="audit"}', 'time() - hk_integrity_last_verification_timestamp',
                  'rate(hk_integrity_objects_verified_total[30s])'):
        print(f"    {query} = {prom(query)}")
    check(prom('hk_chain_valid{chain="custody"}') == "1" and prom('hk_chain_valid{chain="audit"}') == "1",
          "chaînes de garde et d'audit recalculées : intactes")
    check(float(prom("time() - hk_integrity_last_verification_timestamp")) < 15, "dernière vérification il y a moins de 15 s")
    code, _ = http("POST", "/integrity/verify")
    code_ok, body = http("POST", "/integrity/verify", env("HK_JURY_TOKEN"))
    check(code == 401 and code_ok == 200 and body["verification"]["custody_chain_valid"],
          f"POST /integrity/verify : sans jeton {code}, avec jeton {code_ok} {body.get('verification')}")


def attack_f() -> None:
    print("\n== Épreuve F : perte d'une archive")
    codes: list[int] = []
    stop = threading.Event()

    def feed():
        while not stop.is_set():
            codes.append(post(batch(count=200)))
            time.sleep(0.05)
    feeders = [threading.Thread(target=feed) for _ in range(4)]
    for t in feeders:
        t.start()
    time.sleep(3)
    compose("stop", "cold-n2")
    t0 = time.monotonic()
    seen, _ = wait(lambda: prom('hk_storage_healthy{node="n2"}') == "0", 60)
    check(seen is not None and seen < 30, f"N2 arrêté : hk_storage_healthy{{n2}}=0 vu dans Prometheus en {seen and round(seen, 1)} s (< 30 s)")
    _, health = http("GET", "/health")
    print("    /health pendant la panne :", health.get("status"), {k: v["status"] for k, v in health.get("dependencies", {}).items()})
    time.sleep(max(0, 40 - (time.monotonic() - t0)))
    print(f"    pendant la panne : n2 en attente = {prom('hk_replication_pending_objects{node=\"n2\"}')},"
          f" retard n2 = {prom('hk_replication_lag_seconds{node=\"n2\"}')}")
    compose("start", "cold-n2")
    t1 = time.monotonic()
    time.sleep(5)
    stop.set()
    for t in feeders:
        t.join()
    server_errors = [c for c in codes if c >= 500]
    check(not server_errors and codes.count(202) == len(codes),
          f"ingestion pendant la panne : {len(codes)} lots, {codes.count(202)} x 202, {len(server_errors)} x 5xx")
    caught, _ = wait(lambda: sql("SELECT count(*) FROM custody WHERE NOT storage ? 'n2'") == "0", 180, 2)
    elapsed = caught + 5 if caught is not None else None
    check(elapsed is not None and elapsed < 120, f"N2 relancé : tous les objets manquants recopiés en {elapsed and round(elapsed)} s (< 2 min)")
    counts = in_api("print(json.dumps({n: sum(1 for _ in c.list_objects('logs', recursive=True)) for n, c in C.items()}))")
    sample = sql("SELECT string_agg(batch_id || '=' || (storage->'n2'->>'version_id') || '=' || (storage->>'sha256'), ';')"
                 " FROM (SELECT * FROM custody ORDER BY seq DESC LIMIT 20) s")
    verified = in_api(f"""
import hashlib
bad = 0
for item in {json.dumps(sample)}.split(';'):
    b, v, sha = item.split('=')
    bad += hashlib.sha256(C['n2'].get_object('logs', f'batches/{{b}}.json', version_id=v).read()).hexdigest() != sha
print(bad)""")
    check(verified == "0", f"20 derniers objets relus dans N2 : SHA-256 = custody ({verified} écart)")
    n = json.loads(counts)
    check(n["n1"] == n["n2"] == n["n3"], f"nombre d'objets N1/N2/N3 : {n}")
    print(f"    après rattrapage : en attente n2 = {prom('hk_replication_pending_objects{node=\"n2\"}')},"
          f" écritures n2 échouées = {prom('hk_replication_writes_total{node=\"n2\",result=\"failed\"}')}")
    _ = t1


def main() -> int:
    attack_c()
    attack_f()
    failed = [label for good, label in results if not good]
    print(f"\nRÉSULTAT : {len(results) - len(failed)}/{len(results)} OK" + ("" if not failed else " — échecs :"))
    for label in failed:
        print("  -", label)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
