"""Scénario de démonstration complet contre l'API lancée (HTTPS).

    python scripts/scenario_demo.py --admin adm-xxxx --mdp "MotDePasse..."

Déroulé : création d'un enrôleur et d'un ingénieur, enrôlement, accès légitime,
imposteur, rejeu, accès refusé par RBAC, méthode alternative, révocation, vérification du journal.
"""
import argparse
import sys
from pathlib import Path

import requests

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE / "frontend"))
import terminal  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--api", default="https://localhost:8000")
ap.add_argument("--admin", required=True)
ap.add_argument("--mdp", required=True)
a = ap.parse_args()
CERT = str(RACINE / "certs" / "serveur.crt")
DEMO = RACINE / "donnees_demo"
MDP = "Employe-Mot2Passe-2026"


def req(m, chemin, jeton=None, **kw):
    h = {"Authorization": f"Bearer {jeton}"} if jeton else {}
    r = requests.request(m, a.api + chemin, headers=h, verify=CERT, timeout=60, **kw)
    return r.status_code, r.json()


def etape(titre, code, d):
    resume = {k: v for k, v in d.items() if k != "jeton"} if isinstance(d, dict) else d
    print(f"\n[{code}] {titre}\n      -> {resume}")


def alt(uid, mdp):
    _, d = req("POST", "/auth/defi", json={"user_id": uid})
    return req("POST", "/auth/alternative", data={"user_id": uid, "nonce": d["nonce"], "mot_de_passe": mdp,
                                                  "signature": terminal.signer(uid, d["nonce"], "intranet")})


def bio(uid, personne, idx, ressource, nonce=None, sig=None):
    if nonce is None:
        _, d = req("POST", "/auth/defi", json={"user_id": uid})
        nonce = d["nonce"]
        sig = terminal.signer(uid, nonce, ressource)
    files = {"image_visage": ("v.png", (DEMO / personne / "visage" / f"{idx:02d}.png").read_bytes()),
             "audio_voix": ("a.wav", (DEMO / personne / "voix" / f"{idx:02d}.wav").read_bytes())}
    c, d = req("POST", "/auth/biometrique", files=files,
               data={"user_id": uid, "ressource": ressource, "nonce": nonce, "signature": sig})
    return c, d, nonce, sig


code, d = alt(a.admin, a.mdp); etape("Connexion admin (mot de passe + clé)", code, d)
t_admin = d["jeton"]

_, enr = req("POST", "/utilisateurs", t_admin, json={"nom": "Agent Enrolement", "role": "enroleur", "mot_de_passe": MDP})
_, ing = req("POST", "/utilisateurs", t_admin, json={"nom": "Ingenieur Infra", "role": "ingenieur", "mot_de_passe": MDP})
_, tec = req("POST", "/utilisateurs", t_admin, json={"nom": "Technicien", "role": "technicien", "mot_de_passe": MDP})
enr, ing, tec = enr["user_id"], ing["user_id"], tec["user_id"]
print(f"\nUtilisateurs créés : enrôleur={enr} ingénieur={ing} technicien={tec}")

def enroler(jeton, uid, personne):
    files = [("images_visage", (f"{i}.png", (DEMO / personne / "visage" / f"{i:02d}.png").read_bytes())) for i in (1, 2, 3)]
    files += [("audios_voix", (f"{i}.wav", (DEMO / personne / "voix" / f"{i:02d}.wav").read_bytes())) for i in (1, 2, 3)]
    return req("POST", f"/utilisateurs/{uid}/enrolement", jeton, files=files,
               data={"cle_publique": terminal.creer_cle(uid), "consentement": "true"})


code, d = req("POST", f"/utilisateurs/{enr}/terminal", t_admin, json={"cle_publique": terminal.creer_cle(enr)})
etape("Remise d'un terminal (clé) à l'agent d'enrôlement", code, d)
code, d = req("POST", f"/utilisateurs/{ing}/terminal", t_admin, json={"cle_publique": terminal.creer_cle(ing)})
etape("Refus : un ingénieur reçoit sa clé seulement à l'enrôlement biométrique", code, d)
code, d = alt(enr, MDP); etape("Connexion de l'agent d'enrôlement", code, d)
t_enr = d["jeton"]

code, d = enroler(t_enr, ing, "personne_A"); etape("Enrôlement de l'ingénieur (personne A)", code, d)
code, d = enroler(t_enr, tec, "personne_B"); etape("Enrôlement du technicien (personne B)", code, d)

code, d, _, _ = bio(ing, "personne_A", 6, "salle_serveurs"); etape("Accès légitime : A -> salle serveurs (N3)", code, d)
code, d, _, _ = bio(ing, "personne_C", 6, "supervision"); etape("Imposteur C avec le terminal de A -> supervision", code, d)
code, d, n, s = bio(tec, "personne_B", 7, "supervision"); etape("Accès légitime : B -> supervision (N2)", code, d)
code, d, _, _ = bio(tec, "personne_B", 7, "supervision", n, s); etape("Rejeu de la requête précédente", code, d)
code, d, _, _ = bio(tec, "personne_B", 7, "salle_serveurs"); etape("RBAC : technicien -> salle serveurs", code, d)

code, d = alt(tec, MDP); etape("Méthode alternative du technicien", code, d)
c2, d2 = req("GET", "/ressources/supervision", d["jeton"]); etape("Jeton niveau 1 -> supervision", c2, d2)
c2, d2 = req("GET", "/ressources/intranet", d["jeton"]); etape("Jeton niveau 1 -> intranet", c2, d2)

code, d = req("POST", f"/utilisateurs/{tec}/revocation", t_admin); etape("Révocation du technicien", code, d)
code, d, _, _ = bio(tec, "personne_B", 8, "supervision"); etape("Tentative après révocation", code, d)

_, d = alt(a.admin, a.mdp)
code, v = req("GET", "/audit/verification", d["jeton"]); etape("Vérification de la chaîne du journal", code, v)
