"""Mesure simultanée de la fenêtre PoW, des refus et de la santé pendant un pic."""
import json
import subprocess
import sys
import time
from urllib.request import urlopen

import e2e_portier as test


def run():
    proc = subprocess.Popen([sys.executable, str(test.gen.__file__), "load", "--url",
                             test.API + "/ingest/batch", "--rate", "25000", "--duration", "10",
                             "--seed", "141227", "--report", "preuves/pic.json"])
    samples = []
    while proc.poll() is None:
        time.sleep(0.4)
        with urlopen(test.API + "/metrics", timeout=5) as response:
            metrics = dict(line.split()[:2] for line in response.read().decode().splitlines()
                           if line.startswith(("hk_pow_window_events ", "hk_pow_difficulty ")))
        window = int(float(metrics["hk_pow_window_events"]))
        if window <= 20000:
            continue
        start = time.perf_counter()
        with urlopen(test.API + "/health", timeout=5) as response:
            health = json.load(response)["status"]
        elapsed = time.perf_counter() - start
        status = test.post(test.bad_pow(test.batch()))
        print(window, metrics["hk_pow_difficulty"], health, round(elapsed, 4), status, flush=True)
        samples.append(health == "healthy" and elapsed < 1 and status == 429)
    report = json.loads((test.ROOT / "preuves/pic.json").read_text(encoding="utf-8"))
    return bool(samples) and all(samples) and proc.returncode == 0 and report["status_counts"] == {"202": 500}


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
