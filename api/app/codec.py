"""JSON canonique pour les structures validées (chaînes, entiers, listes, booléens et null)."""
from . import hklib

try:
    import orjson
except ImportError:  # Tests sur hôte sans la roue Linux
    import json
    loads = json.loads
    canonical = hklib.canonical_json
else:
    loads = orjson.loads

    def canonical(value):
        return orjson.dumps(value, option=orjson.OPT_SORT_KEYS)
