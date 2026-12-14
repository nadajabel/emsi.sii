"""Contrôle anonyme des requêtes PromQL et SQL des tableaux provisionnés dans Grafana."""
import json
import math
import os
import time
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def get(path, body=None):
    url = f"http://127.0.0.1:{int(os.getenv('HK_GRAFANA_PORT', '19300'))}" + path
    if body is not None:
        url = Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urlopen(url, timeout=15) as response:
        return json.load(response)


if __name__ == "__main__":
    print("Accueil", get("/api/dashboards/home")["dashboard"]["title"])
    end = int(time.time())
    print("Fin UTC", time.asctime(time.gmtime(end)), "fenêtre 10 min")
    # Limiter les requêtes SQL aux SELECT fournis dans les fichiers locaux.
    allowed = {t["rawSql"] for file in (Path(__file__).resolve().parents[2] / "monitoring/grafana").glob("*/*.json")
               for panel in json.loads(file.read_text(encoding="utf8")).get("panels", [])
               for t in panel.get("targets", []) if t.get("rawSql", "").startswith("SELECT ")}
    for item in get("/api/search?type=dash-db"):
        dash = get("/api/dashboards/uid/" + item["uid"])["dashboard"]
        print(dash["title"])
        for panel in dash["panels"]:
            if panel["type"] == "row":
                print(" ", panel["title"])
            for target in panel.get("targets", []):
                if "expr" not in target:
                    if target.get("rawSql") not in allowed:
                        print("  NON TESTÉ", panel["title"])
                        continue
                    query = dict(rawSql=target["rawSql"], refId="A", format="table", rawQuery=True,
                                 datasource={"type": "grafana-postgresql-datasource", "uid": "hk-hot"})
                    result = get("/api/ds/query", {"queries": [query], "from": str((end-600)*1000),
                                                   "to": str(end*1000)})["results"]["A"]
                    if "error" in result:
                        raise RuntimeError(result["error"])
                    rows = sum(any(v is not None for v in row) for frame in result["frames"]
                               for row in zip(*frame["data"]["values"]))
                    print(" ", panel["title"], "SQL", rows if rows else "VIDE")
                    continue
                params = urlencode(dict(query=target["expr"].replace("$__range", "10m"),
                                        start=end-600, end=end, step=5))
                data = get("/api/datasources/proxy/uid/hk-prometheus/api/v1/query_range?" + params)
                values = [float(v) for s in data["data"]["result"] for _, v in s["values"]
                          if math.isfinite(float(v))]
                print(" ", panel["title"], target["refId"],
                      f"{min(values):.5g} .. {max(values):.5g}" if values else "VIDE")
