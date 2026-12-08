"""Clés, chiffrement des références biométriques et pseudonymisation.

- Chiffrement AES-256-GCM (confidentialité + intégrité). Le pseudonyme et la modalité
  sont passés en "données associées" (AAD) : une référence copiée sur la ligne d'un
  autre utilisateur ne se déchiffre pas.
- Pseudonyme = HMAC-SHA256(poivre, id_utilisateur) : sans le poivre, on ne peut pas
  relier une référence biométrique à une personne.
- Dans un vrai déploiement, ces clés seraient dans un HSM ou un coffre (Vault, KMS).
"""
import hashlib
import hmac
import os

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import config


def _cle(nom, taille=32):
    """Lit une clé dans KEYS_DIR, ou la crée au premier lancement."""
    config.KEYS_DIR.mkdir(parents=True, exist_ok=True)
    chemin = config.KEYS_DIR / nom
    if not chemin.exists():
        chemin.write_bytes(os.urandom(taille))
        try:
            os.chmod(chemin, 0o600)       # lecture réservée au propriétaire (Linux)
        except OSError:
            pass
    return chemin.read_bytes()


def cle_jwt():
    return _cle("jwt.key")


def pseudonyme(user_id: str) -> str:
    return hmac.new(_cle("poivre.key"), user_id.encode(), hashlib.sha256).hexdigest()


def chiffrer_vecteur(v: np.ndarray, pseudo: str, modalite: str):
    nonce = os.urandom(12)
    aad = f"{pseudo}|{modalite}".encode()
    chiffre = AESGCM(_cle("maitre.key")).encrypt(nonce, v.astype(np.float32).tobytes(), aad)
    return nonce, chiffre


def dechiffrer_vecteur(nonce: bytes, chiffre: bytes, pseudo: str, modalite: str) -> np.ndarray:
    aad = f"{pseudo}|{modalite}".encode()
    clair = AESGCM(_cle("maitre.key")).decrypt(nonce, chiffre, aad)   # lève une erreur si modifié
    return np.frombuffer(clair, dtype=np.float32)


# --- Mots de passe (méthode alternative) : scrypt, intégré à Python -------------------
def hacher_mdp(mdp: str) -> str:
    sel = os.urandom(16)
    h = hashlib.scrypt(mdp.encode(), salt=sel, n=2**14, r=8, p=1)
    return sel.hex() + "$" + h.hex()


def verifier_mdp(mdp: str, stocke: str) -> bool:
    sel, h = stocke.split("$")
    calc = hashlib.scrypt(mdp.encode(), salt=bytes.fromhex(sel), n=2**14, r=8, p=1)
    return hmac.compare_digest(calc.hex(), h)
