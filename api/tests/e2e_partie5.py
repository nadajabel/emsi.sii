"""Essai réel de la partie 5 (épreuve G) contre le socle qui tourne. Preuves pour PREUVES.md.

    python api/tests/e2e_partie5.py        (pip install jsonschema)
"""

import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_partie4 import env, wait  # noqa: E402
from e2e_portier import API, KIT, batch, check, in_api, post, prom, results, sql  # noqa: E402

from app import hklib  # noqa: E402

GOOD = {"X-HK-Role": "investigator", "X-HK-Case-ID": "DOSSIER-2026-042",
        "X-HK-Reason": "Analyse d'une fuite de secret signalée par le RSSI"}
A, B = {"X-HK-Approval-A": env("HK_APPROVAL_A")}, {"X-HK-Approval-B": env("HK_APPROVAL_B")}
JURY = {"Authorization": f"Bearer {env('HK_JURY_TOKEN')}"}


def call(method: str, path: str, headers: dict | None = None, **params) -> tuple[int, dict, float]:
    url = API + path + ("?" + urllib.parse.urlencode(params) if params else "")
    req = urllib.request.Request(url, method=method, headers=headers or {})
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read()), time.perf_counter() - start
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), time.perf_counter() - start


def audit_count(action: str, result: str) -> int:
    return int(sql(f"SELECT count(*) FROM audit_log WHERE action='{action}' AND result='{result}'"))


def main() -> int:
    b = batch(count=40)
    check(post(b) == 202, "lot de test accepté")
    wait(lambda: sql(f"SELECT storage ?& array['n1','n2','n3'] FROM custody WHERE batch_id='{b['batch_id']}'") == "t", 10)
    event = b["logs"][7]
    hmac_key = env("HK_HMAC_KEY")
    subject_ref = hklib.pseudonym(hmac_key, event["subject_id"])

    print("== Accès refusés")
    for name, headers, reason in (("sans rôle", {k: v for k, v in GOOD.items() if k != "X-HK-Role"}, "role"),
                                  ("sans dossier", {k: v for k, v in GOOD.items() if k != "X-HK-Case-ID"}, "case"),
                                  ("sans justification", {k: v for k, v in GOOD.items() if k != "X-HK-Reason"}, "reason"),
                                  ("justification trop courte", {**GOOD, "X-HK-Reason": "parce que"}, "reason"),
                                  ("aucun en-tête", {}, "role")):
        before = audit_count("forensic_denied", "denied")
        code, body, _ = call("GET", "/forensics/search", headers, q=event["log_id"])
        check(code == 403 and body.get("denial") == reason and audit_count("forensic_denied", "denied") == before + 1,
              f"{name} : {code} ({body.get('denial')}) + 1 ligne d'audit")

    print("\n== Recherche légitime : masquée, preuve Merkle, garde")
    code, body, took = call("GET", "/forensics/search", GOOD, q=event["log_id"])
    check(code == 200 and body["total"] == 1 and took < 2, f"log_id : {code}, {body.get('total')} résultat, {took * 1000:.0f} ms (< 2 s)")
    try:
        import jsonschema
        jsonschema.validate(body, json.loads((KIT / "contracts/forensic-proof.schema.json").read_text(encoding="utf-8")))
        schema = "conforme"
    except Exception as e:  # noqa: BLE001
        schema = f"NON conforme : {e}"
    check(schema == "conforme", f"réponse {schema} à forensic-proof.schema.json")
    content = body["log"]["content"]
    clear = [v for v in (event["src_ip"], event["dst_ip"], event["subject_id"], event["actor"]) if v in json.dumps(body)]
    check(not clear and not body["decrypted"], f"résultat masqué : aucune valeur personnelle en clair {clear}")
    print("    content :", content[:220])
    proof = body["merkle_proof"]
    leaves = hklib.merkle_leaves(b["logs"])
    check(proof["valid"] and proof["leaf_hash"] == leaves[7].hex() and proof["root"] == hklib.merkle_root(leaves)
          and hklib.verify_merkle_proof(proof["leaf_hash"], proof["siblings"], proof["root"]),
          f"preuve Merkle recalculée avec hklib depuis le lot envoyé : valide ({len(proof['siblings'])} frères)")
    c = body["custody"]
    check(c["batch_id"] == b["batch_id"] and c["chain_valid"] and c["signature_valid"]
          and sorted(c["storage_nodes"]) == ["n1", "n2", "n3"] and c["integrity_status"] in ("valid", "pending", "restored"),
          f"historique de garde : {json.dumps({k: c[k] for k in ('source_module', 'received_at', 'storage_nodes', 'chain_valid', 'signature_valid', 'integrity_status')})}")
    for label, q in (("pseudonyme du sujet", subject_ref), ("pseudonyme d'IP", hklib.pseudonym(hmac_key, event["src_ip"])),
                     ("batch_id", b["batch_id"]), ("racine Merkle", proof["root"])):
        code, found, _ = call("GET", "/forensics/search", GOOD, q=q)
        check(code == 200 and any(r["log"]["log_id"] == event["log_id"] for r in found["results"]),
              f"recherche par {label} : {code}, {found.get('total')} résultat(s)")
    code, _, _ = call("GET", "/forensics/search", GOOD, q=event["subject_id"])
    check(code == 404, f"recherche par identifiant en clair : {code} (seuls les pseudonymes sont indexés)")

    print("\n== Déchiffrement à deux approbations")
    before = audit_count("forensic_decrypt", "denied")
    code, one, _ = call("GET", "/forensics/search", {**GOOD, **A}, q=event["log_id"])
    check(code == 200 and not one["decrypted"] and "personal" not in one["log"]["content"]
          and audit_count("forensic_decrypt", "denied") == before + 1,
          "une seule approbation : pas de contenu déchiffré, refus audité")
    before = audit_count("forensic_decrypt", "allowed")
    code, two, _ = call("GET", "/forensics/search", {**GOOD, **A, **B}, q=event["log_id"])
    personal = json.loads(two["log"]["content"]).get("personal", {})
    check(code == 200 and two["decrypted"] and personal.get("subject_id") == event["subject_id"]
          and personal.get("src_ip") == event["src_ip"] and audit_count("forensic_decrypt", "allowed") == before + 1,
          f"deux approbations : contenu déchiffré depuis l'archive N2 ({personal.get('subject_id')}), accès audité")

    print("\n== Export massif")
    for params in ({"page_size": 1000}, {"page": 10, "page_size": 100}):
        code, body, _ = call("GET", "/forensics/search", GOOD, q=b["batch_id"], **params)
        check(code in (403, 429) and body.get("denial") == "export", f"export {params} : {code} refusé")
    check(audit_count("export", "denied") >= 2, "exports refusés audités")

    print("\n== Crypto-effacement")
    code, _, _ = call("POST", f"/privacy/erase/{event['subject_id']}", {**A, **B})
    check(code == 401, f"sans jeton jury : {code}")
    code, _, _ = call("POST", f"/privacy/erase/{event['subject_id']}", {**JURY, **A})
    check(code == 403, f"jeton jury + une seule approbation : {code}")
    obj_sha_before = sql(f"SELECT storage->>'sha256' FROM custody WHERE batch_id='{b['batch_id']}'")
    chain_before = sql("SELECT string_agg(current_hash, '' ORDER BY seq) FROM custody")
    code, erased, _ = call("POST", f"/privacy/erase/{event['subject_id']}", {**JURY, **A, **B})
    check(code == 200 and erased["status"] == "erased" and event["subject_id"] not in json.dumps(erased),
          f"jeton jury + deux approbations : {code} {erased.get('status')}, preuve sans donnée personnelle")
    print("    preuve :", json.dumps(erased.get("proof"))[:300])
    check(sql(f"SELECT wrapped_key IS NULL AND destroyed_at IS NOT NULL FROM subject_keys WHERE subject_pseudo='{subject_ref}'") == "t",
          "subject_keys : wrapped_key = NULL, destroyed_at renseigné")
    code, after, _ = call("GET", "/forensics/search", {**GOOD, **A, **B}, q=event["log_id"])
    content = json.loads(after["log"]["content"])
    check(code == 200 and content["personal"].startswith("effacé") and content["content_masked"] is None
          and after["custody"]["integrity_status"] == "erased" and after["merkle_proof"]["valid"],
          "après effacement, même avec les deux approbations : illisible ; preuve Merkle toujours valide")
    worm = in_api(f"""
import hashlib
key = 'batches/{b['batch_id']}.json'
print(json.dumps({{n: hashlib.sha256(C[n].get_object('logs', key).read()).hexdigest() for n in ('n2', 'n3')}}))""")
    check(set(json.loads(worm).values()) == {obj_sha_before}, "objets WORM N2/N3 intacts (SHA-256 inchangé)")
    check(sql("SELECT string_agg(current_hash, '' ORDER BY seq) FROM custody").startswith(chain_before)
          and sql(f"SELECT merkle_root FROM custody WHERE batch_id='{b['batch_id']}'") == hklib.merkle_root(leaves),
          "chaîne de garde inchangée, racine Merkle recalculée identique")
    check(sql(f"SELECT count(*) FROM events WHERE subject_pseudo='{subject_ref}' AND content_masked IS NOT NULL") == "0",
          "base chaude : textes du sujet effacés")
    code, status, _ = call("GET", f"/privacy/status/{event['subject_id']}")
    check(code == 200 and status["erased"] and status["proof"]["audit_hash"], f"/privacy/status : {json.dumps(status)[:200]}")
    code, other, _ = call("GET", "/privacy/status/personne-inconnue")
    check(code == 200 and other["erased"] is False and set(other) == {"subject_ref", "erased", "erased_at", "proof"},
          "/privacy/status d'un inconnu : ne révèle rien d'autre")
    check(sql(f"SELECT count(*) FROM audit_log WHERE action='erase' AND details::text LIKE '%{event['subject_id']}%'") == "0",
          "preuve d'effacement : aucune donnée personnelle en clair dans l'audit")

    print("\n== Journal d'audit")
    code, _, _ = call("GET", "/audit/access")
    check(code == 403, f"/audit/access sans rôle : {code}")
    code, log, _ = call("GET", "/audit/access", {"X-HK-Role": "investigator"}, action="erase", page_size=5)
    check(code == 200 and log["chain_valid"] and all(e["action"] == "erase" for e in log["entries"]),
          f"/audit/access filtré (action=erase) : {log.get('total')} lignes, chaîne recalculée intacte")
    time.sleep(11)
    for query in ('sum by (result) (hk_forensic_access_total)', 'sum by (reason) (hk_forensic_denials_total)',
                  'sum by (result) (hk_privacy_erasure_total)', 'hk_privacy_subjects{state="erased"}',
                  'hk_chain_valid{chain="audit"}', 'sum(hk_audit_entries_total)', 'hk_db_rows_audit_log'):
        print(f"    {query} = {prom(query)}")
    check(prom('hk_chain_valid{chain="audit"}') == "1", "hk_chain_valid{chain=audit} = 1")
    check(prom('hk_privacy_subjects{state="erased"}') not in ("0", "pas de mesure"), "personnes effacées > 0 (lu en base)")

    failed = [label for good, label in results if not good]
    print(f"\nRÉSULTAT : {len(results) - len(failed)}/{len(results)} OK" + ("" if not failed else " — échecs :"))
    for label in failed:
        print("  -", label)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
