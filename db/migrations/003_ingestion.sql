-- Aucun prédicat des recherches forensiques ne filtre par action ou type.
-- Conserver tous les index de garde, de recherche par ID et de pseudonymes.
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
