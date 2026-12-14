-- HK 2026, équipe emsi-si : réglages de performance (appliqué sur une base neuve, après 001).
-- custody est mise à jour souvent (custody.storage après chaque copie, last_verified_at par le vérificateur) :
-- de la place libre dans chaque page permet des mises à jour « HOT » sans toucher aux index, et un
-- nettoyage automatique plus fréquent évite que les versions mortes ne ralentissent l'écriture des lots.
ALTER TABLE custody SET (fillfactor = 70, autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.05);
