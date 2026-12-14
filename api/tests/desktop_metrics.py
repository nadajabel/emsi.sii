"""Configuration locale Prometheus pour cAdvisor/containerd sans labels Compose.

Exécuter depuis la racine, après démarrage, puis après toute recréation de conteneur.
Écrit le YAML dans tmp/prom-desktop.yml par défaut. Aucun accès Docker supplémentaire dans les conteneurs.
"""
import json
from pathlib import Path
import re
import subprocess
import sys


def render(config, containers):
    rules = []
    for row in containers:
        cid, project, service = row["ID"], row["Project"], row["Service"]
        if not (re.fullmatch("[0-9a-f]{64}", cid)
                and all(re.fullmatch("[a-zA-Z0-9_.-]+", value) for value in (project, service))):
            raise ValueError("Identifiant Docker ou nom de service inattendu")
        for suffix, value in (("project", project), ("service", service)):
            rules.append(f"""      - source_labels: [id]
        regex: '/docker/{cid}'
        target_label: container_label_com_docker_compose_{suffix}
        replacement: '{value}'
""")
    marker = "      - source_labels: [container_label_com_docker_compose_service]"
    if not rules or config.count(marker) != 1:
        raise ValueError("Aucun conteneur ou configuration inattendue")
    # cAdvisor/containerd n'expose que le réseau de l'hôte sur Docker Desktop.
    # Utiliser le compteur du namespace de l'API, une seule fois par interface.
    api = next(row for row in containers if row["Service"] == "api")
    selector = "      - targets: [\"api:8080\"]"
    if config.count(selector) != 1:
        raise ValueError("Cible API introuvable")
    config = config.replace(selector, selector + f"""
    metric_relabel_configs:
      - source_labels: [__name__]
        regex: hk_api_network_receive_bytes_total
        target_label: container_label_com_docker_compose_project
        replacement: '{api["Project"]}'
      - source_labels: [__name__]
        regex: hk_api_network_receive_bytes_total
        target_label: service
        replacement: api
      - source_labels: [__name__]
        regex: hk_api_network_receive_bytes_total
        target_label: __name__
        replacement: container_network_receive_bytes_total""")
    config = config.replace(marker, """      - source_labels: [__name__, container_label_com_docker_compose_service]
        regex: 'container_network_receive_bytes_total;api'
        action: drop
""" + marker)
    return config.replace(marker, "".join(rules) + marker)


if __name__ == "__main__":
    listing = subprocess.check_output(["docker", "compose", "ps", "--no-trunc", "--format", "json"],
                                      encoding="utf-8")
    rows = [json.loads(line) for line in listing.splitlines() if line.strip()]
    config = Path("monitoring/prometheus/prometheus.yml").read_text(encoding="utf-8")
    dest = Path(sys.argv[1] if len(sys.argv) > 1 else "tmp/prom-desktop.yml")
    dest.parent.mkdir(exist_ok=True)
    dest.write_text(render(config, rows), encoding="utf-8")
