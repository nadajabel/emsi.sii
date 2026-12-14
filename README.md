# Équipe emsi-si — Chronique de confiance

## Démarrer, arrêter, repartir de zéro

Depuis le dossier d’équipe, utiliser Docker Compose avec les images du kit déjà importées et le fichier local `.env` fourni pour l’environnement de test. Le jury fournit ses propres valeurs. Ne jamais archiver ce fichier. Conserver les mêmes clés tant que les volumes sont réutilisés.

```bash
docker compose build --pull=false
docker compose up -d --pull never
docker compose ps -a
curl http://localhost:19443/health
```

L’initialisation est automatique. Le service `storage-init` doit terminer avec le code 0. Attendre que `hot`, `n1`, `n2` et `n3` soient sains. Ouvrir [la Synthèse du jury](http://localhost:19300). Les ports sont configurables via `HK_PUBLIC_PORT` et `HK_GRAFANA_PORT`.

- Pour arrêter en conservant les données, lancer `docker compose down`.
- Pour supprimer **tous les volumes du projet**, lancer `docker compose down -v`, puis `docker compose up -d --pull never` pour réinitialiser.
- Pour les tests locaux avec les dépendances Python et pytest installés, lancer `python -m pytest api/tests -q`. Les scénarios et les résultats figurent dans [PREUVES.md](PREUVES.md).

## Mesures locales sous Docker Desktop

Sur notre installation, le pilote de stockage de Docker Desktop ne fournit pas le fichier `layerdb/mounts/.../mount-id` attendu par cAdvisor. Les courbes CPU et mémoire restent alors vides. Pour reproduire nos mesures sur cette configuration, après le démarrage standard, lancer ces commandes dans PowerShell avec Python 3 installé.

```powershell
python api/tests/desktop_metrics.py
docker compose -f docker-compose.yml -f monitoring/desktop.yml up -d --no-deps --pull never cadvisor prometheus
python api/tests/desktop_metrics.py
docker compose kill -s SIGHUP prometheus
```

Le premier passage prépare le fichier local. Le second actualise les identifiants des deux conteneurs recréés. Répéter les deux dernières lignes après chaque recréation. SIGHUP demande à Prometheus de relire sa configuration. Les identifiants de machine restent dans `tmp/`, exclu de la remise.

Ce profil facultatif utilise le collecteur containerd de cAdvisor et associe les mesures aux services via les identifiants exacts de `docker compose ps`. Le trafic entrant provient de la première colonne de réception de `/proc/self/net/dev` dans l’API, hors interface locale. Le profil le rend disponible sous le nom attendu par le tableau B, avec le job `api`, et écarte le doublon éventuel de cAdvisor pour ce service. Le démarrage standard conserve la collecte Docker du kit. Aucun fichier du dossier des tableaux du jury n’a été modifié.

Après les scénarios, `python api/tests/check_grafana.py` interroge les tableaux et leurs requêtes sur dix minutes. Le script signale les séries vides et compte les lignes SQL contenant au moins une valeur renseignée. Il ne vérifie pas le rendu graphique.

## Notre architecture

1. FastAPI reçoit les lots sur `/ingest/batch` et contrôle notamment la preuve de travail, le hachage, la signature, l’horloge et les rejeux.
2. Les refus alimentent `rejections` et les compteurs par cause.
3. Les processus de préparation réutilisent les octets canoniques des événements pour la signature et les feuilles de Merkle, masquent les événements et chiffrent la partie personnelle.
4. Une transaction TimescaleDB écrit les événements et relie le lot au dernier maillon de `custody`.
5. Après validation de la transaction, les tâches de réplication envoient l’objet et son manifeste aux trois MinIO. N2 et N3 conservent des versions verrouillées.
6. Le vérificateur compare les objets aux empreintes de garde, répare N1 et contrôle les chaînes de garde et d’audit. Une tâche distincte rattrape les copies manquantes.
7. Les douze services du socle suffisent. Prometheus collecte les métriques de l’API et des exportateurs. Grafana interroge Prometheus et la base chaude.

## Nos choix de vie privée

La base conserve l’identifiant du journal et du lot, l’heure, la source, le type, le statut et les références Merkle pour retrouver et vérifier un événement. IP, sujet et acteur deviennent des pseudonymes HMAC-SHA256 tronqués à 16 caractères pour permettre les rapprochements. L’action et le texte libre sont nettoyés des identifiants reconnus. Des expressions régulières remplacent les secrets reconnus (mots de passe, jetons, cookies, clés et identifiants dans les URL) avant même le chiffrement.

Dans les archives, les identifiants originaux et le texte expurgé des secrets sont chiffrés en AES-256-GCM avec une clé aléatoire par sujet. Une clé dérivée de `HK_MASTER_KEY` protège cette clé en base. Le déchiffrement exige deux approbations. L’effacement détruit la clé du sujet et vide son texte en base sans modifier les preuves Merkle ni les archives verrouillées.

La recherche exige rôle, dossier et justification. Pour limiter l’extraction, chaque page contient au plus 100 résultats, le produit numéro de page × taille est limité à 500 et le dossier à 1 000 résultats sur dix minutes.

## Nos choix techniques

- Un verrou consultatif PostgreSQL et l’unicité de `previous_hash` sérialisent l’ajout à la chaîne entre connexions. Lors de l’essai parallèle, 100 lots ont reçu un 202 sans branche observée.
- La réplication asynchrone permet de continuer à accepter des lots pendant une panne de N2. Le [test de panne](preuves/e2e-partie-4.txt) a enregistré 2 064 réponses 202, puis 44 secondes de rattrapage.
- Pour réparer N1, la référence est le SHA-256 conservé dans la garde. Un manifeste local peut être altéré avec son objet. Les identifiants de version permettent de retrouver la copie attendue malgré une nouvelle écriture sur la même clé.

## Ingestion et réplication sous charge

Les événements validés sont sérialisés avec orjson, clés triées. Les mêmes octets servent à la signature, au hachage et aux feuilles Merkle. Le chemin COPY échappe les champs libres, y compris le nom du nœud. La migration `003_ingestion.sql` retire deux index sans prédicat de recherche dans l’API (action et type). Les index des identifiants et des pseudonymes restent en place. Une base existante conserve ses index tant que cette migration n’a pas été appliquée.

La lecture des rejoués et du dernier maillon utilise une seule requête après acquisition du verrou transactionnel. Le service attend le commit durable avant d’annoncer un succès. Chaque destination a sa propre file et quatre consommateurs. Une tâche transfère l’objet puis le manifeste, contrôle les deux ETag et conserve la version de l’objet. Le rattrapage ignore les transferts déjà en cours. Le calcul du SHA-256, la rétention WORM, les contrôles d’accès et la vérification périodique indépendante de N1 restent actifs. L’inventaire détaillé est demandé par `/storage/status` et mutualisé sur dix secondes.

La VM expose 20 processeurs aux serveurs MinIO. `GOMAXPROCS=1` limite leur parallélisme interne. Le budget permanent de 4 vCPU se répartit entre API (1,40), base (0,77), N1 (0,40), N2 et N3 (0,34 chacun) et supervision (0,75). Les limites mémoire sont inchangées. Les légendes CPU du jury conservent les valeurs initiales du socle.

Pour reproduire le tir sur une pile dédiée configurée avec les clés de développement, lancer `python api/tests/bench_ingest.py essai --duration 60 --seed 141230` depuis la racine de l’équipe, avec le kit dans le dossier voisin. Sans autre envoi concurrent, le script prend la différence des compteurs serveur, vérifie les lignes par lot et calcule les délais à partir des horodatages de garde. Il retourne un code non nul si un objectif manque. Les tests C/F et G réalisent des altérations, une panne de service et un effacement sur données synthétiques. Les lancer séparément sur des volumes de test.

### Résultat sur la version retenue

Sur le [tir de 60 secondes](preuves/perf-charge.txt), la base contient les 900 000 événements attendus et les 1 800 lots ont reçu un 202. La copie la plus lente a pris 3,193 s. Le débit mesuré passe de 12 155,5 à 14 937,2 événements/s et le p99 client de 2 308 à 1 408 ms. Le p99 serveur reste entre 1 s et 2,5 s, au-delà des 50 ms demandées. Le [nouvel essai de panne](preuves/perf-integrite.txt) mesure un rattrapage de N2 en 28 s. Les performances dépendent aussi des données déjà présentes et de la charge de la machine.

## Limites connues

Le générateur date tous les lots avant leur préparation. Une préparation de plus de 60 s peut entraîner des refus d’horloge en fin de tir. Les trois files de réplication en mémoire peuvent grossir sous charge. Un arrêt brutal entre le commit et la première copie durable peut laisser un lot sans archive récupérable. La vérification complète des contenus se fait par échantillonnage à chaque passage. Les motifs de masquage peuvent manquer des formats inconnus. La latence p99 dépasse la cible de 50 ms. Un essai combinant rattrapage N2 et forte charge a dépassé le délai de deux minutes. Voir les mesures dans [PREUVES.md](PREUVES.md).

## Outils d’assistance et licences

Le socle, hklib, les tableaux de bord et les outils de validation proviennent du kit HK 2026 de l’organisation. OpenAI Codex a aidé à la documentation, aux optimisations de l’ingestion et de la réplication, aux essais et aux vérifications de remise.

Dépendances directes de [l’API](api/requirements.txt) — FastAPI (MIT), Uvicorn (BSD-3-Clause), psycopg et psycopg-pool (LGPL-3.0), client Python MinIO et prometheus-client (Apache-2.0), cryptography (Apache-2.0 ou BSD-3-Clause), orjson 3.10.18 (Apache-2.0 ou MIT, licences dans la roue Linux livrée). Tests avec pytest (MIT) et jsonschema (MIT).

La roue PyCryptodome 4.5.0 du kit a été reconditionnée sans le dossier de tests `Crypto/SelfTest/`, qui contient des clés privées d’exemple. Les entrées correspondantes ont été retirées du fichier RECORD. Les modules d’exécution et les licences sont identiques octet pour octet aux fichiers du kit.
