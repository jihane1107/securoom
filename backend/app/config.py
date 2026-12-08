"""Configuration centrale du backend.

Les valeurs sensibles (clés) ne sont PAS ici : elles sont générées au premier
lancement dans le dossier KEYS_DIR, qui ne doit jamais être versionné (.gitignore).
"""
import json
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent          # dossier backend/
DATA_DIR = Path(os.getenv("BIO_DATA_DIR", BASE_DIR / "data"))
KEYS_DIR = Path(os.getenv("BIO_KEYS_DIR", BASE_DIR / "keys"))
DB_PATH = DATA_DIR / "securoom.db"

# --- Jetons d'accès (JWT) ---------------------------------------------------
JWT_ALGO = "HS256"
JWT_DUREE_MIN = 5                 # un jeton d'accès ne vit que 5 minutes

# --- Anti-rejeu ----------------------------------------------------------------
NONCE_DUREE_S = 60                # un défi (nonce) expire au bout de 60 s et ne sert qu'une fois

# --- Verrouillage ----------------------------------------------------------------
MAX_ECHECS = 5                    # 5 échecs biométriques consécutifs -> compte suspendu

# --- Enrôlement -------------------------------------------------------------------
NB_ECHANTILLONS_MIN = 3           # 3 photos + 3 enregistrements vocaux minimum

# --- Niveaux de sensibilité des ressources ----------------------------------------
# N1 : intranet / documentation    -> méthode alternative (mot de passe + clé) suffisante
# N2 : console de supervision      -> clé + biométrie multimodale (seuil standard)
# N3 : salle serveurs / admin root -> clé + biométrie multimodale (seuil strict)
RESSOURCES = {
    "intranet": 1,
    "supervision": 2,
    "salle_serveurs": 3,
}

# --- RBAC : rôle -> permissions ------------------------------------------------------
PERMISSIONS = {
    "admin": {"users:create", "users:read", "users:status", "users:revoke", "users:delete",
              "audit:read", "acces:intranet"},
    "enroleur": {"users:read", "users:enroll", "acces:intranet"},
    "auditeur": {"audit:read", "acces:intranet"},
    "technicien": {"acces:intranet", "acces:supervision"},
    "ingenieur": {"acces:intranet", "acces:supervision", "acces:salle_serveurs"},
}

# --- Paramètres de fusion (calibrés par evaluation/evaluate.py) -----------------------
PARAMS_FUSION_PATH = BASE_DIR / "app" / "decision" / "params_fusion.json"


def charger_params_fusion():
    with open(PARAMS_FUSION_PATH, encoding="utf-8") as f:
        return json.load(f)
