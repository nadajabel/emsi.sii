# Preuves — équipe emsi-si

Contrôle du 14 décembre 2026 — `python api/tests/check_grafana.py` interroge sans identifiants l’accueil, les tableaux et leurs requêtes PromQL via Grafana. Le [relevé](preuves/grafana.txt) donne les minima et maxima sur dix minutes. Le premier relevé excluait les panneaux SQL. Le script étendu les interroge également via Grafana. Le rendu visuel reste hors du contrôle automatisé.

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Optimisations du 14 décembre 2026

Les résultats ci-dessous distinguent les essais successifs sur une pile Docker dédiée (API locale 29443, Grafana 29300). Le générateur officiel vise 30 lots de 500 par seconde. Les temps de copie vont de `custody.received_at` à `storage.<nœud>.at` après écriture de l’objet et de son manifeste. Le contrôle SQL compare les événements attendus et présents pour chaque lot. Les histogrammes sont cumulatifs et donnent des bornes pour le p99 serveur.

| Essai | Lots acceptés | Événements/s réalisés | p99 client | Plus longue copie |
|---|---:|---:|---:|---:|
| [Avant optimisation](preuves/charge-seule.json) | 1 800/1 800 | 12 155,5 | 2 308 ms | 50,55 s de retard échantillonné |
| [Sérialisation, index et files séparées](preuves/optim-charge.txt) | 1 800/1 800 | 14 196,3 | 2 106 ms | 49,278 s |
| [MinIO, tir court de 20 s](preuves/optim-minio.txt) | 600/600 | 14 679,7 | 987 ms | 4,790 s |
| [MinIO, tir de 60 s sur base déjà chargée](preuves/optim-60s.txt) | 1 592/1 800 | 13 263,2 | 1 678 ms | 26,564 s |
| [Répartition CPU et inventaire à la demande](preuves/perf-charge.txt) | 1 800/1 800 | 14 937,2 | 1 408 ms | 3,193 s |

Une variante expérimentale a également regroupé plusieurs lots dans un même COPY. Le [test de rollback](preuves/groupe-runtime.txt) et les [contrôles du portier](preuves/groupe-portier.txt) ont réussi. Sur le [tir complet de cette variante](preuves/groupe-charge.txt), 1 635 lots ont été acceptés et 165 [refusés pour horloge](preuves/groupe-horloge.txt). La préparation avait déjà consommé 63 s de la fenêtre de 120 s. Son p99 client de 1 929 ms ne démontre aucun gain. La version retenue garde un COPY et un point de sauvegarde par lot dans une transaction commune. La variante et son test spécifique ne font pas partie du code livré.

Le tir à 1 592 lots acceptés a produit 208 refus 422 supplémentaires pour horloge. Le générateur a daté les lots à 18:31:06 UTC, la première réception a eu lieu à 18:32:13 et la dernière acceptation à 18:33:06. La fenêtre de 120 s reste inchangée. Les essais ont des historiques de données et des conditions de charge différents.

Le tir à 14 937,2 événements/s a enregistré 900 000 lignes sans écart. Son [relevé Prometheus](preuves/perf-mesures.txt) donne un maximum échantillonné de 2,846497 s pour les copies et 10,93 s pour l’âge du dernier contrôle. Les deux chaînes sont restées à 1. Le [test du portier](preuves/perf-portier.txt) passe 32/32, le [test C/F](preuves/perf-integrite.txt) 14/14 et le [test G](preuves/perf-confidentialite.txt) 36/36. Les limites CPU des services permanents totalisent 4 vCPU. Les commandes SQL `SHOW synchronous_commit` et `SHOW fsync` ont toutes deux répondu `on`.

## Partie 1 — Démarrer le socle

- [x] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
  > Voir le démarrage isolé en partie 6. Onze services en marche et `storage-init` terminé avec le code 0.
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  > `curl.exe http://localhost:19443/health` → `{"status":"healthy", ... "hot":{"status":"healthy"}, "n1":…, "n2":…, "n3":{"status":"healthy"}}`
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  > GET /api/dashboards/home sans authentification → HK 2026 — Synthèse du jury.
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
  > GET /api/search?type=dash-db puis lecture par UID → Synthèse, War Room, A, B, C, D, F et G.
- [x] les tests de `api/tests` passent
  > Sur l’image Linux, [quatre tests complémentaires](preuves/perf-runtime.txt) couvrent les octets canoniques, COPY, l’indépendance des files et le rejet d’un manifeste avec ETag incorrect.
  > `python -m pytest api/tests -q` → `62 passed` (vecteurs officiels hklib + portier + masquage/chiffrement + enquête)
- [x] un lot du générateur arrive sur `/ingest/batch`
  > voir partie 2 : `202` sur un lot du générateur.
- [x] chaque membre de l'équipe sait réinitialiser la plateforme
  > Confirmation de l’équipe reçue le 14 décembre 2026. Commande : `docker compose down -v` puis `docker compose up -d --pull never`

## Partie 2 — Recevoir les lots sans se faire tromper

Preuve commune : `python api/tests/e2e_portier.py` (socle démarré), sortie complète dans [preuves/e2e-parties-2-3.txt](preuves/e2e-parties-2-3.txt) → `RÉSULTAT : 32/32 OK`. Le script lit directement TimescaleDB (`psql` dans `hot`) et les 3 MinIO (compte root), jamais la seule réponse de l'API. Tests unitaires de l'ordre des contrôles : `api/tests/test_ingest.py`.

- [x] un lot valide du générateur est accepté (`202`)
  > `OK  202 (attendu 202)  lot valide`
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  > `04-invalid-signature` → 403, `07-insufficient-pow` → 429, `08-clock-skew-future` → 422 (codes lus dans `manifest.json`) ; `06-replay-copy` → 409 testé avec un lot du générateur renvoyé deux fois.
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  > `OK  429 (attendu 429)  cumul PoW + hash -> PoW d'abord` ; en unitaire : hash faux + signature fausse + horloge fausse → `hash 422`.
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  > `OK  403 (attendu 403)  autre clé, bien signé` (clé P-256 générée à la volée)
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  > `OK  409  rejeu du même lot` ; `OK  422  horloge +5 min` ; `OK  422  horloge -5 min`
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
  > 12 lots envoyés dont 11 refusés : `nouvelles lignes {'custody': 1, 'events': 20, 'rejections': 11}` ; objets MinIO `{'n1': 0, 'n2': 0, 'n3': 0} -> {'n1': 2, 'n2': 2, 'n3': 2}` (objet + manifeste du seul lot accepté). Les objets ne sont écrits qu'après le commit en base.
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  > générateur `load --rate 25000 --duration 10` : pendant le pic `hk_pow_window_events 25000`, `hk_pow_difficulty 8.0` ; 2 s après : `hk_pow_difficulty 6.0`, `hk_pow_window_events 0.0`. La difficulté est recalculée à chaque lot (fenêtre glissante de 1 000 ms) et republiée toutes les 0,25 s.
- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
  > [Relevé Grafana](preuves/retest-grafana-complet.txt) — débits reçu et accepté, latence, lots, contrôles PoW, rejets par cause, fenêtre de 0 à 24 000 événements et difficulté de 6 à 8. [Lots de contrôle](preuves/retest-D.txt) — 11 refus et un lot valide.
- [x] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple
  > [Relevé A/B/D](preuves/retest-grafana-complet.txt) avec profil Docker Desktop du README. Chaque requête de lecture simple retourne des valeurs. Le compteur HTTP 500 de l’ingestion est initialisé à zéro. La jauge SQL globale des refus est comparée au total API sans labels de source sur cette seule jauge.

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
  > 143 valeurs (IP, sujets, acteurs des lots envoyés + secrets) cherchées : `base (events, custody, rejections, subject_keys) : aucune` ; `N1, N2, N3 (toutes versions) : aucune valeur en clair []` ; `docker compose logs : aucune valeur en clair []`. Les identifiants deviennent `HMAC-SHA256(HK_HMAC_KEY)` (16 caractères), y compris quand ils apparaissent dans le texte libre.
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
  > `03-secret-leak-batch.json` (re-daté et re-signé avec la clé DEV) + 12 variantes à nous (JSON, `PASSWORD :`, URL `postgres://u:p@`, `Basic`, JWT, `access_token`, `Set-Cookie`, `x-api-key`, AWS `AKIA…`, `sk_live_…`, clé RSA multi-lignes) : aucune trouvée dans la base, N1/N2/N3 ni les logs. Exemple stocké : `PASSWORD : [REDACTED:password]`. 30 formes testées en unitaire (`api/tests/test_privacy.py`), chacune contrôlée aussi avec le détecteur du jury.
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
  > `OK  1 ligne custody + ses events + objet N1/N2/N3 pour chaque lot, en 0.36 s (< 5 s)` ; objets et manifestes relus dans les 3 MinIO. Sous 15 000 événements/s pendant 15 s : 450/450 lots dans N1, N2 et N3, `hk_replication_lag_seconds` < 3,4 s, 0 objet en attente.
  > **Version retenue** — [mesures par lot](preuves/perf-charge.txt), 1 800/1 800 lots et 900 000/900 000 événements vérifiés en base. Sur les 5 400 copies, maxima N1 2,911 s, N2 2,612 s et N3 3,193 s. Aucun délai de 5 s ou plus, aucun lot incomplet après vidage des files. Le [contrôle direct des trois MinIO](preuves/perf-portier.txt) vérifie également objets et manifestes.
  > **Avant optimisation** — [retard observé](preuves/charge-controles.txt) de 50,55 s, jusqu’à 838 copies en attente par nœud. Le succès du test court ne garantit pas les 5 s sous charge prolongée. Le relevé SQL de 17 h 49 UTC confirme que les 1 800 lots ont finalement tous leurs trois références de stockage.
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
  > `hklib.merkle_root(hklib.merkle_leaves(logs))` et `hklib.custody_hash(...)` recalculés sur 3 lots → identiques à `custody` ; feuilles du manifeste N2 = `hklib.merkle_leaves`, SHA-256 de l'objet = `custody.storage.sha256`.
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  > `100 lots en parallèle : 100 x 202` ; `chaîne de garde : 1466 maillons, parcours linéaire depuis la genèse = 1466, aucune branche` (verrou consultatif PostgreSQL + `UNIQUE(previous_hash)`).
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
  > client MinIO Python, compte root : `suppression de la version : refusé (InvalidRequest)` sur N2 et N3. **Nuance** : un `put_object` sur la même clé est accepté par S3/MinIO mais crée une *nouvelle version* ; `version d'origine intacte : True`. Les références (`custody.storage.n2.version_id`) pointent toujours la version d'origine.
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
  > schéma : `OK  /storage/status : conforme au schéma` (`jsonschema.validate` contre `contracts/storage-status.schema.json`), ex. N2 `{"healthy": true, "object_count": 2732, "object_lock_mode": "COMPLIANCE", "retention_until": "2027-12-14T…", "replication_lag_seconds": 0.461, ...}`. Métriques des zones 3/4 présentes dans Prometheus (`hk_replication_lag_seconds`, `hk_replication_writes_total`, `hk_replication_pending_objects`, `hk_storage_healthy`, `hk_secret_redactions_total`). War Room via Grafana — retard de 0,78 à 16,19 s, âge du contrôle de 1,32 à 34,50 s sous charge.
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0
  > métrique lue par la case : `max_over_time(hk_db_secret_scan_suspects[5m]) = 0` (échantillon `hk_db_secret_scan_sampled = 1000` lignes) pendant et après l'envoi de `03-secret-leak-batch.json` et de nos variantes.

## Partie 4 — Détecter et réparer

Preuve commune : `python api/tests/e2e_partie4.py` (socle démarré), sortie complète dans [preuves/e2e-partie-4.txt](preuves/e2e-partie-4.txt) → `RÉSULTAT : 14/14 OK`. Vérificateur : `api/app/integrity.py` ; le hash attendu vient **toujours** de `custody.storage.sha256`, jamais de N1 ni de son manifeste.

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  > avec le compte root : 1 octet de `batches/<id>.json` modifié dans N1 **et** `object_sha256` du manifeste N1 remplacé par le hash de l'objet modifié → `OK  incident détecté en 7.0 s (< 15 s)` ; ligne `integrity_incidents` : `n1 | attendu 2786d77b426dc316 | trouvé 320a51ebcceb3cc0 | restored`. Objet N1 supprimé (marqueur de suppression) : `détecté et recopié depuis N2 en 8.0 s`.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  > `objet N1 identique octet pour octet à N2, SHA-256 = custody : True True` (version N2 notée dans `custody`) ; réparation 0,01 s après la détection (`resolved_at - detected_at`) ; `audit : integrity_incident:failed, restore:success` ; `custody.integrity_status = restored` ; `hk_restorations_total{source="n2",target="n1"}` = 2.
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
  > `docker compose stop cold-n2` sous charge (4 envoyeurs en continu) : `2064 lots, 2064 x 202, 0 x 5xx` ; `hk_storage_healthy{node="n2"}=0` lu dans Prometheus (source de la case Grafana) en 5,8 s ; `/health` → `degraded` avec `n2: unhealthy` ; pendant la panne `hk_replication_pending_objects{n2}` = 1642, `hk_replication_lag_seconds{n2}` = 39,7. Les requêtes Grafana sont vérifiées dans le [relevé C/F](preuves/retest-grafana-complet.txt).
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  > `docker compose start cold-n2` : `tous les objets manquants recopiés en 44 s (< 2 min)` (copie depuis N3 à la version notée, SHA-256 contrôlé avant, ETag = MD5 contrôlé après) ; `nombre d'objets N1/N2/N3 : 7066 / 7066 / 7066` ; 20 derniers objets relus dans N2 : 0 écart de SHA-256 avec `custody`.
- [x] âge de la dernière vérification sous 15 s
  > `time() - hk_integrity_last_verification_timestamp = 1.45` ; un passage toutes les `HK_INTEGRITY_INTERVAL_SECONDS` (10 s) ; durée d'un passage ≈ 0,7 à 0,9 s pour ~1 470 lots (versions de tous les objets + 150 relus en entier).
- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais
  > métriques lues par ces cases présentes et non nulles dans Prometheus : `hk_integrity_incidents_total` = 2, `hk_restorations_total` = 2, `hk_chain_valid{chain="custody"}` = 1, `rate(hk_integrity_objects_verified_total[30s])` = 16/s, `hk_integrity_verification_duration_seconds`, `hk_replication_*`, `hk_storage_healthy`. Les requêtes Grafana sont vérifiées dans le [relevé C/F](preuves/retest-grafana-complet.txt).

[Nouvel essai C/F seul](preuves/retest-CF-seul.txt) — 14/14, altération détectée en 4,6 s, N2 indisponible signalé en 4,8 s, 1 276 réponses 202, retour à 9 582 objets par nœud en 54 s. Les requêtes de lecture simple incluent le temps de réparation SQL et la sonde N2 (0 puis 1). Le compteur MinIO peut refléter un écart après la fin des copies.

**Limite sous charge combinée** — lors du [premier nouvel essai](preuves/retest-CF.txt), le tir de charge a commencé pendant le rattrapage. Les 1 707 lots ont été acceptés mais la reprise a pris 173 s (13/14). Le [tir simultané](preuves/retest-charge.json) a atteint 11 230 événements/s. L’âge de vérification a atteint 15,764 s. Le planificateur a ensuite été ajusté pour tenir compte de la durée du passage. Lors du [dernier contrôle](preuves/charge-controles.txt) du 14 décembre, les échantillons toutes les 2 s entre 17:46:12 et 17:48:20 UTC atteignent 14,42 s au maximum. Le seuil de 15 s reste fragile. Dans la War Room, le calcul avant le premier passage inclut un horodatage initial nul. Le panneau C exclut ce cas.

## Partie 5 — Enquêter sans surveiller

Preuve commune : `python api/tests/e2e_partie5.py` (socle démarré), sortie complète dans [preuves/e2e-partie-5.txt](preuves/e2e-partie-5.txt) → `RÉSULTAT : 36/36 OK`. Règles d'accès testées aussi en unitaire : `api/tests/test_forensics.py`. Code : `api/app/forensics.py`, `api/app/audit.py`.

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  > sans rôle, sans dossier, sans justification, justification trop courte (< 20 caractères), aucun en-tête : 5 × `403` avec le motif (`role`, `case`, `reason`), et à chaque fois **+1 ligne** `audit_log` `forensic_denied / denied` (compté en base avant/après) ; `hk_forensic_denials_total{reason}` alimenté.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  > recherche par `log_id` : `200`, 1 résultat en 193 ms (< 2 s), réponse **conforme** à `forensic-proof.schema.json` (`jsonschema`) ; aucune IP, aucun sujet, aucun acteur en clair ; preuve Merkle recalculée avec `hklib` depuis le lot envoyé : feuille, racine et 6 frères valides ; garde : `storage_nodes [n1,n2,n3]`, `chain_valid true`, `signature_valid true`. Recherche aussi par pseudonyme de sujet, pseudonyme d'IP, `batch_id` et racine Merkle ; un identifiant en clair ne trouve rien (`404`) : seuls les pseudonymes sont indexés. Pages de 100 résultats au plus.
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  > `X-HK-Approval-A` seule : `decrypted false`, aucun champ `personal`, ligne `forensic_decrypt / denied`. A **et** B : `personal.subject_id = subject-005` déchiffré depuis l'objet N2 (version notée dans `custody`, SHA-256 contrôlé, clé du sujet AES-GCM), ligne `forensic_decrypt / allowed`.
- [x] export massif refusé
  > limite documentée : 100 résultats par page, 500 par requête (page × taille), 1 000 par dossier sur 10 min. `page_size=1000` → `403`, `page=10&page_size=100` → `403`, lignes d'audit `export / denied`, `hk_forensic_denials_total{reason="export"}`.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
  > `subject_keys` : `wrapped_key = NULL`, `destroyed_at` renseigné ; même avec les deux approbations : `personal = "effacé (clé du sujet détruite)"`, `integrity_status = erased` ; textes de la base chaude du sujet vidés (`content_masked = NULL`, 13 070 lignes) ; objets WORM N2/N3 **inchangés** (même SHA-256) et donc illisibles pour ce sujet sans sa clé ; chaîne `custody` inchangée, racine Merkle recalculée identique ; preuve Merkle toujours `valid`.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  > sans jeton jury `401`, jeton + une approbation `403` (les deux refus audités) ; jeton + A + B : `200 erased`. Preuve : ligne d'audit `erase / success` (`audit_seq 24`, `audit_hash 05aecc70…`) avec `subject_ref` (pseudonyme), `destroyed_key_ref` (empreinte de la clé détruite), sans aucune donnée personnelle (vérifié en base) ; consultable par `GET /privacy/status/{subject_id}` → `erased: true` + référence de la preuve ; un sujet inconnu → `erased: false`, rien d'autre.
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
  > `/audit/access` sans rôle → `403` (audité) ; avec rôle, filtré `action=erase` → `200`, `chain_valid: true` ; `hk_chain_valid{chain="audit"} = 1` (recalculé par le vérificateur toutes les 10 s). Zone 5 via Grafana — les séries des accès, masquages et effacements ont des valeurs numériques.
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés
  > Relevé Grafana, section G — refus 0, exports bloqués 0 sur la fenêtre, personnes effacées 1, journal intact 1.
  > métriques lues par ces cases, présentes dans Prometheus : `hk_forensic_access_total{result="denied"}`, `hk_forensic_denials_total{reason="export"}`, `hk_privacy_subjects{state="erased"} = 1`, `hk_chain_valid{chain="audit"} = 1`. Les requêtes Grafana sont vérifiées dans le [relevé C/F](preuves/retest-grafana-complet.txt).

[Nouvelle vérification sur données synthétiques isolées](preuves/retest-G.txt) — 36/36.

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
  > **Version retenue** — `python api/tests/bench_ingest.py perf-charge --duration 60 --seed 141230`. [Rapport officiel](preuves/perf-charge.json) et [histogramme serveur](preuves/perf-charge.txt). 1 800 réponses 202, aucune 500, aucun lot perdu. Débit effectif 14 937,2/s en 60,252 s. 315/1 800 lots en 50 ms au plus, 1 638 en 1 s au plus, 1 800 en 2,5 s au plus. Le p99 serveur dépasse 1 s et ne dépasse pas 2,5 s. Le p99 client est de 1 407,99 ms. Les seuils de débit et de latence ne sont pas atteints.
  > [Générateur](preuves/charge-60s.json) `load --rate 15000 --duration 60 --seed 141226` → 1 800 × 202, 14 974,2 événements/s, p99 client 1 492 ms. Tableau A pendant la charge — p99 serveur sur 1 min entre 653 et 1 682 ms, seuil dépassé.
  > [Nouvel essai seul](preuves/charge-seule.json) sur le projet temporaire, graine 141230, cible 15 000/s pendant 60 s, 74,04 s en incluant la fin des requêtes, débit réalisé 12 155,5/s, p99 client 2 308 ms. [Compteurs du serveur et SQL](preuves/charge-serveur.txt) — 1 800 réponses 202, aucune 500, 900 000 événements en base. Aucun lot sous 50 ms et 1 784 sur 1 800 sous 2,5 s. Le p99 serveur se situe donc entre 1 s et 2,5 s.
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
  > `python api/tests/e2e_pic.py` → [500 × 202 à 24 324,7 événements/s](preuves/pic.json). [Sondes](preuves/pic.txt) — fenêtre, difficulté, santé, secondes, code PoW invalide. 16 × 429, difficulté 8, santé healthy en 0,360 s au maximum.
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
  > [Validateur](preuves/validation.json) — aucune métrique manquante dans les deux groupes. [War Room](preuves/grafana.txt) — débit, PoW, vérification, réplication et confidentialité alimentés.
- [x] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
  > [Relevé final](preuves/grafana-final.txt) — aucune requête vide dans la fenêtre de dix minutes, SQL inclus. CPU de 0,35 à 2,50 vCPU et trafic API de 1,42 à 10,76 Mo/s. Résultat constaté avec le profil Docker Desktop documenté. Les bornes sont les extrêmes des valeurs disponibles sur la fenêtre, sans garantie de continuité à chaque instant.
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
  > Le précontrôle final bloque sur deux cases ouvertes, la charge et le précontrôle lui-même. Le [validateur en ligne sur la pile de contrôle](preuves/perf-validation.json) est exécuté sur le port 29443.
  > `validate.py --submission . --base-url http://127.0.0.1:19443` → 11/11 PASS. Le [validateur sur la dernière image](preuves/validation-finale.json) passe aussi les 11 contrôles via le port 29443. Le précontrôle final exige que toutes les cases soient vérifiées.
- [x] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
  > Premier essai avant optimisation sur archive extraite dans un dossier neuf. Projet hk2026-check1412, paramètres locaux externes, ports 29443/29300, image dédiée, build.network=none et deux réseaux Docker internal=true vérifiés par inspect. `docker compose build --pull=false api` puis `docker compose up -d --pull never` → GET /health depuis api à 34,08 s, healthy pour hot et N1/N2/N3. Volumes temporaires supprimés.
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive
  > Archive produite avec `KIT/scripts/remettre.py`. Contrôle des noms et des en-têtes de clés privées PEM dans les fichiers décompressés.
