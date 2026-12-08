"""Journal d'audit chaîné (append-only).

Chaque entrée contient le hash SHA-256 de l'entrée précédente. Si quelqu'un modifie
ou supprime une ligne directement dans la base, la chaîne est cassée et
verifier_chaine() le détecte.
Les personnes concernées apparaissent sous leur pseudonyme (minimisation).
"""
import hashlib
import json
from datetime import datetime, timezone

from ..stockage.db import connexion

GENESE = "0" * 64


def _hash(prec, ts, acteur, action, cible, resultat, details):
    contenu = json.dumps([prec, ts, acteur, action, cible, resultat, details], ensure_ascii=False)
    return hashlib.sha256(contenu.encode()).hexdigest()


def journaliser(acteur, action, resultat, cible=None, details=None):
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    details = json.dumps(details, ensure_ascii=False) if details is not None else None
    with connexion() as c:
        c.execute("BEGIN IMMEDIATE")          # évite que deux écritures prennent le même "précédent"
        row = c.execute("SELECT hash FROM journal ORDER BY id DESC LIMIT 1").fetchone()
        prec = row["hash"] if row else GENESE
        h = _hash(prec, ts, acteur, action, cible, resultat, details)
        c.execute("INSERT INTO journal (ts, acteur, action, cible, resultat, details, hash_prec, hash) "
                  "VALUES (?,?,?,?,?,?,?,?)", (ts, acteur, action, cible, resultat, details, prec, h))
        c.execute("COMMIT")


def lire(limite=200):
    with connexion() as c:
        rows = c.execute("SELECT * FROM journal ORDER BY id DESC LIMIT ?", (limite,)).fetchall()
    return [dict(r) for r in rows]


def verifier_chaine():
    prec = GENESE
    with connexion() as c:
        rows = c.execute("SELECT * FROM journal ORDER BY id").fetchall()
    for r in rows:
        attendu = _hash(prec, r["ts"], r["acteur"], r["action"], r["cible"], r["resultat"], r["details"])
        if r["hash_prec"] != prec or r["hash"] != attendu:
            return {"integre": False, "premiere_entree_alteree": r["id"], "nb_entrees": len(rows)}
        prec = r["hash"]
    return {"integre": True, "nb_entrees": len(rows)}
