"""Crée le premier administrateur (amorçage) directement dans la base.

    python scripts/init_admin.py --nom "Admin Sécurité" --mdp "MotDePasseTresLong!"

La clé privée du terminal de l'admin est écrite dans frontend/terminal/<id>.pem.
"""
import argparse
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE / "backend"))
sys.path.insert(0, str(RACINE / "frontend"))

from app.securite import audit                     # noqa: E402
from app.securite.crypto import hacher_mdp, pseudonyme   # noqa: E402
from app.stockage import db                        # noqa: E402
from app.stockage.db import connexion              # noqa: E402
import terminal                                    # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--nom", default="Admin Sécurité")
ap.add_argument("--mdp", required=True)
ap.add_argument("--role", default="admin")
a = ap.parse_args()
if len(a.mdp) < 12:
    sys.exit("Mot de passe : 12 caractères minimum")

db.init()
uid = ("adm-" if a.role == "admin" else "u-") + uuid.uuid4().hex[:6]
cle_pub = terminal.creer_cle(uid)
with connexion() as c:
    c.execute("INSERT INTO utilisateurs (id, nom, role, statut, mdp_hash, cle_publique, cree_le) "
              "VALUES (?,?,?,?,?,?,?)",
              (uid, a.nom, a.role, "actif", hacher_mdp(a.mdp), cle_pub,
               datetime.now(timezone.utc).isoformat(timespec="seconds")))
audit.journaliser("init_admin.py", "creation_compte_amorcage", "ok", pseudonyme(uid), {"role": a.role})
print(f"Compte créé : {uid} (rôle {a.role}). Clé privée : frontend/terminal/{uid}.pem")
