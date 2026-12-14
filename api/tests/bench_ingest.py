"""Tir officiel sur une pile dédiée, mesure indépendante des lots entre deux séquences."""
import argparse
import json
import math
from pathlib import Path
import subprocess
import sys
import time
from urllib.request import urlopen

from e2e_portier import API, KIT, ROOT, sql


def histogram():
    with urlopen(API + "/metrics", timeout=10) as r:
        rows = r.read().decode().splitlines()
    return {line.split('"')[1]: int(float(line.split()[-1])) for line in rows
            if line.startswith('hk_ingestion_seconds_bucket{le="')}


def run(prefix, seed, duration):
    first = int(sql("SELECT coalesce(max(seq),0) FROM custody"))
    before = histogram()
    report = ROOT / "preuves" / (prefix + ".json")
    subprocess.run([sys.executable, str(KIT / "generator-dev/hk2026_generator.py"), "load",
                    "--url", API + "/ingest/batch", "--rate", "15000", "--duration", str(duration),
                    "--seed", str(seed), "--report", str(report)], check=True)
    after = histogram()
    buckets = {k: v - before[k] for k, v in after.items()}
    expected = duration * 30
    print("Histogramme serveur, effectifs cumulés du tir", buckets, flush=True)
    limit = time.monotonic() + 180
    while True:
        pending = int(sql(f"SELECT count(*) FROM custody WHERE seq > {first} AND NOT storage ?& array['n1','n2','n3']"))
        if not pending or time.monotonic() > limit:
            break
        time.sleep(2)
    print("Copies incomplètes (lots)", pending)
    counts = sql(f"""WITH actual AS (SELECT batch_id, count(*) AS n FROM events
                     JOIN custody USING(batch_id) WHERE seq > {first} GROUP BY batch_id)
                     SELECT count(*), sum(event_count), sum(coalesce(n,0)), count(*) FILTER (WHERE n IS DISTINCT FROM event_count)
                     FROM custody LEFT JOIN actual USING(batch_id) WHERE seq > {first}""")
    print("Lots | événements attendus | en base | lots incohérents", counts)
    on_time = True
    for node in ("n1", "n2", "n3"):
        delay = sql(f"""WITH d AS (SELECT extract(epoch FROM (storage->'{node}'->>'at')::timestamptz - received_at) AS s
                        FROM custody WHERE seq > {first})
                        SELECT count(s), round(percentile_disc(0.99) WITHIN GROUP (ORDER BY s),3),
                        round(max(s),3), count(*) FILTER (WHERE s >= 5) FROM d""")
        print(node, "copies | p99 (s) | max (s) | >= 5 s", delay)
        on_time &= delay.split("|")[0] == str(expected) and delay.endswith("|0")
    result = json.loads(report.read_text(encoding="utf8"))
    complete = counts == f"{expected}|{expected*500}|{expected*500}|0" and result["status_counts"] == {"202": expected}
    latency = buckets["+Inf"] == expected and buckets["0.05"] >= math.ceil(expected * 0.99)
    rate = result["achieved_events_per_second"] >= 15000
    print("Complet", complete, "p99 <= 50 ms", latency, "débit atteint", rate, "réplication < 5 s", on_time)
    return all((complete, latency, rate, on_time, not pending))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("prefix", type=lambda s: Path(s).name)
    parser.add_argument("--duration", type=int, default=60)
    parser.add_argument("--seed", type=int, default=141230)
    args = parser.parse_args()
    sys.exit(0 if run(args.prefix, args.seed, args.duration) else 1)
