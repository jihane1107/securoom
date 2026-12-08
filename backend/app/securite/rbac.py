"""Jetons d'accès (JWT) et contrôle d'accès par rôles (RBAC)."""
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .. import config
from ..stockage.db import connexion
from .crypto import cle_jwt

_bearer = HTTPBearer(auto_error=False)


def creer_jeton(user_id, role, niveau, methode):
    """niveau = niveau d'authentification atteint (1 = alternative, 2/3 = biométrie)."""
    maintenant = datetime.now(timezone.utc)
    charge = {"sub": user_id, "role": role, "niv": niveau, "amr": methode,
              "iat": maintenant, "exp": maintenant + timedelta(minutes=config.JWT_DUREE_MIN),
              "jti": uuid.uuid4().hex}
    return jwt.encode(charge, cle_jwt(), algorithm=config.JWT_ALGO)


def utilisateur_courant(cred: HTTPAuthorizationCredentials = Depends(_bearer)):
    if cred is None:
        raise HTTPException(401, "Jeton manquant")
    try:
        charge = jwt.decode(cred.credentials, cle_jwt(), algorithms=[config.JWT_ALGO])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Jeton expiré")
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Jeton invalide")
    # Le statut est revérifié à chaque requête : un compte suspendu perd l'accès tout de suite
    with connexion() as c:
        row = c.execute("SELECT statut, role FROM utilisateurs WHERE id = ?", (charge["sub"],)).fetchone()
    if row is None or row["statut"] != "actif":
        raise HTTPException(403, "Compte inactif")
    charge["role"] = row["role"]
    return charge


def exiger(permission):
    """Dépendance FastAPI : refuse la requête si le rôle n'a pas la permission."""
    def verif(u=Depends(utilisateur_courant)):
        if permission not in config.PERMISSIONS.get(u["role"], set()):
            raise HTTPException(403, f"Permission '{permission}' refusée pour le rôle {u['role']}")
        return u
    return verif
