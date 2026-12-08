"""Accès aux références biométriques (toujours chiffrées, rangées sous pseudonyme)."""
from datetime import datetime, timedelta, timezone

from ..securite.crypto import chiffrer_vecteur, dechiffrer_vecteur, pseudonyme
from .db import connexion

VERSION = "lbp6x6-v1/mfcc19-v1"      # version des extracteurs (utile en cas de mise à jour)
DUREE_CONSERVATION_J = 730           # 2 ans, puis ré-enrôlement obligatoire


def enregistrer(user_id, modalite, vecteur):
    pseudo = pseudonyme(user_id)
    nonce, chiffre = chiffrer_vecteur(vecteur, pseudo, modalite)
    maintenant = datetime.now(timezone.utc)
    with connexion() as c:
        c.execute("INSERT OR REPLACE INTO references_bio VALUES (?,?,?,?,?,?,?)",
                  (pseudo, modalite, nonce, chiffre, VERSION,
                   maintenant.isoformat(timespec="seconds"),
                   (maintenant + timedelta(days=DUREE_CONSERVATION_J)).isoformat(timespec="seconds")))


def charger(user_id):
    """Renvoie {modalite: vecteur} ; seules les références non expirées sont utilisées."""
    pseudo = pseudonyme(user_id)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with connexion() as c:
        rows = c.execute("SELECT * FROM references_bio WHERE pseudo = ? AND expire_le > ?",
                         (pseudo, now)).fetchall()
    return {r["modalite"]: dechiffrer_vecteur(r["nonce_aes"], r["chiffre"], pseudo, r["modalite"])
            for r in rows}


def metadonnees(user_id):
    """Consultation autorisée : on montre QUE des métadonnées, jamais le descripteur."""
    with connexion() as c:
        rows = c.execute("SELECT modalite, version, enrole_le, expire_le FROM references_bio WHERE pseudo = ?",
                         (pseudonyme(user_id),)).fetchall()
    return [dict(r) for r in rows]


def supprimer(user_id):
    with connexion() as c:
        n = c.execute("DELETE FROM references_bio WHERE pseudo = ?", (pseudonyme(user_id),)).rowcount
    return n
