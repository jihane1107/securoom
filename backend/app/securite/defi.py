"""Authentification cryptographique par défi-réponse + protection anti-rejeu.

1. Le client demande un défi : le serveur renvoie un nonce aléatoire (valable 60 s, usage unique).
2. Le terminal de l'utilisateur signe "nonce|user_id|ressource" avec sa clé privée ECDSA P-256
   (la clé privée ne quitte jamais le terminal ; le serveur ne connaît que la clé publique).
3. Le serveur vérifie la signature, puis marque le nonce comme utilisé.
Une requête rejouée réutilise un nonce déjà consommé ou expiré -> refusée.
"""
import secrets
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .. import config
from ..stockage.db import connexion


def creer_nonce(user_id: str) -> dict:
    valeur = secrets.token_urlsafe(32)
    expire = time.time() + config.NONCE_DUREE_S
    with connexion() as c:
        c.execute("DELETE FROM nonces WHERE expire_ts < ?", (time.time() - 3600,))   # ménage
        c.execute("INSERT INTO nonces (valeur, user_id, expire_ts) VALUES (?,?,?)",
                  (valeur, user_id, expire))
    return {"nonce": valeur, "expire_dans_s": config.NONCE_DUREE_S}


def consommer_nonce(valeur: str, user_id: str):
    """Renvoie None si le nonce est valable (et le consomme), sinon le motif du refus."""
    with connexion() as c:
        # UPDATE conditionnel : opération atomique, deux requêtes simultanées ne peuvent
        # pas consommer le même nonce
        cur = c.execute(
            "UPDATE nonces SET utilise = 1 WHERE valeur = ? AND user_id = ? AND utilise = 0 AND expire_ts >= ?",
            (valeur, user_id, time.time()))
        if cur.rowcount == 1:
            return None
        row = c.execute("SELECT utilise, expire_ts FROM nonces WHERE valeur = ?", (valeur,)).fetchone()
    if row is None:
        return "NONCE_INCONNU"
    if row["utilise"]:
        return "REJEU_DETECTE"
    return "NONCE_EXPIRE"


def message_a_signer(nonce: str, user_id: str, ressource: str) -> bytes:
    return f"{nonce}|{user_id}|{ressource}".encode()


def verifier_signature(cle_publique_pem: str, message: bytes, signature_hex: str) -> bool:
    try:
        cle = serialization.load_pem_public_key(cle_publique_pem.encode())
        cle.verify(bytes.fromhex(signature_hex), message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def valider_cle_publique(pem: str) -> bool:
    try:
        cle = serialization.load_pem_public_key(pem.encode())
        return isinstance(cle, ec.EllipticCurvePublicKey) and cle.curve.name == "secp256r1"
    except ValueError:
        return False
