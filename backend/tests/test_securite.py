"""Tests fonctionnels et tests de sécurité de l'API (pytest).

    cd backend && python -m pytest -v

Chaque test correspond à une exigence (voir la matrice de conformité du rapport).
Les données biométriques viennent de donnees_demo/ (personnes A, B et C).
"""
import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

import pytest

TMP = Path(tempfile.mkdtemp())
os.environ["BIO_DATA_DIR"] = str(TMP / "data")
os.environ["BIO_KEYS_DIR"] = str(TMP / "keys")
os.environ["BIO_MODE_DEMO"] = "1"

RACINE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RACINE / "backend"))
sys.path.insert(0, str(RACINE / "frontend"))

from fastapi.testclient import TestClient   # noqa: E402

import terminal                              # noqa: E402
from app import config                       # noqa: E402
from app.main import app                     # noqa: E402
from app.securite.crypto import hacher_mdp   # noqa: E402
from app.stockage import db                  # noqa: E402

terminal.DOSSIER = TMP / "terminal"
DEMO = RACINE / "donnees_demo"
MDP = "MotDePasse-Tres-Long-2026"


def fichiers(personne, modalite, indices):
    ext = "png" if modalite == "visage" else "wav"
    return [(DEMO / personne / modalite / f"{i:02d}.{ext}").read_bytes() for i in indices]


@pytest.fixture(scope="module")
def ctx():
    with TestClient(app) as client:
        db.init()
        # amorçage : un admin, créé directement en base (comme scripts/init_admin.py)
        with db.connexion() as c:
            c.execute("INSERT INTO utilisateurs (id, nom, role, statut, mdp_hash, cle_publique, cree_le) "
                      "VALUES ('adm-1','Admin','admin','actif',?,?, '2026-01-01')",
                      (hacher_mdp(MDP), terminal.creer_cle("adm-1")))
        ctx = {"c": client}
        ctx["admin"] = connexion_alt(client, "adm-1")
        # un agent d'enrôlement, un auditeur, un technicien et un ingénieur
        for nom, role in [("enr", "enroleur"), ("aud", "auditeur"), ("tech", "technicien"), ("ing", "ingenieur")]:
            uid = client.post("/utilisateurs", json={"nom": nom, "role": role, "mot_de_passe": MDP},
                              headers=h(ctx["admin"])).json()["user_id"]
            ctx[nom] = uid
        # l'enrôleur et l'auditeur ont seulement besoin d'une clé (méthode alternative)
        for nom in ("enr", "aud"):
            r = client.post(f"/utilisateurs/{ctx[nom]}/terminal", json={"cle_publique": terminal.creer_cle(ctx[nom])},
                            headers=h(ctx["admin"]))
            assert r.status_code == 200
            ctx["jeton_" + nom] = connexion_alt(client, ctx[nom])
        # personne A = ingénieur, personne B = technicien
        assert enroler(ctx, ctx["ing"], "personne_A").status_code == 200
        assert enroler(ctx, ctx["tech"], "personne_B").status_code == 200
        yield ctx


def h(jeton):
    return {"Authorization": f"Bearer {jeton}"}


def defi(client, uid):
    return client.post("/auth/defi", json={"user_id": uid}).json()["nonce"]


def connexion_alt(client, uid):
    n = defi(client, uid)
    r = client.post("/auth/alternative", data={"user_id": uid, "nonce": n, "mot_de_passe": MDP,
                                               "signature": terminal.signer(uid, n, "intranet")})
    assert r.status_code == 200, r.text
    return r.json()["jeton"]


def enroler(ctx, uid, personne, consentement=True, jeton=None):
    files = [("images_visage", (f"{i}.png", b, "image/png")) for i, b in enumerate(fichiers(personne, "visage", [1, 2, 3]))]
    files += [("audios_voix", (f"{i}.wav", b, "audio/wav")) for i, b in enumerate(fichiers(personne, "voix", [1, 2, 3]))]
    return ctx["c"].post(f"/utilisateurs/{uid}/enrolement", files=files,
                         data={"cle_publique": terminal.creer_cle(uid), "consentement": str(consentement).lower()},
                         headers=h(jeton or ctx["jeton_enr"]))


def auth_bio(ctx, uid, personne, ressource="supervision", idx=5, nonce=None, signature=None, image=None):
    c = ctx["c"]
    nonce = nonce or defi(c, uid)
    signature = signature or terminal.signer(uid, nonce, ressource)
    img = image if image is not None else fichiers(personne, "visage", [idx])[0]
    files = {"image_visage": ("v.png", img, "image/png"),
             "audio_voix": ("a.wav", fichiers(personne, "voix", [idx])[0], "audio/wav")}
    return c.post("/auth/biometrique", files=files,
                  data={"user_id": uid, "ressource": ressource, "nonce": nonce, "signature": signature})


# --------------------------------------------------------------------------- fonctionnel
def test_sante(ctx):
    assert ctx["c"].get("/sante").json()["statut"] == "ok"


def test_utilisateur_legitime_accepte(ctx):
    r = auth_bio(ctx, ctx["ing"], "personne_A", "salle_serveurs", idx=5)
    assert r.status_code == 200, r.text
    assert r.json()["decision"] == "accord" and r.json()["niveau"] == 3
    # le jeton obtenu ouvre la ressource
    r2 = ctx["c"].get("/ressources/salle_serveurs", headers=h(r.json()["jeton"]))
    assert r2.status_code == 200


def test_imposteur_refuse(ctx):
    # la personne C se présente avec le terminal de A (vol du terminal) -> la biométrie bloque
    r = auth_bio(ctx, ctx["ing"], "personne_C", "supervision", idx=5)
    assert r.status_code == 401 and r.json()["decision"] == "refus"


def test_consentement_obligatoire(ctx):
    uid = ctx["c"].post("/utilisateurs", json={"nom": "x", "role": "technicien", "mot_de_passe": MDP},
                        headers=h(ctx["admin"])).json()["user_id"]
    assert enroler(ctx, uid, "personne_C", consentement=False).status_code == 400


def test_enroleur_ne_peut_pas_s_enroler(ctx):
    assert enroler(ctx, ctx["enr"], "personne_C").status_code == 403


# --------------------------------------------------------------------------- anti-rejeu / crypto
def test_rejeu_refuse(ctx):
    c = ctx["c"]
    n = defi(c, ctx["ing"])
    sig = terminal.signer(ctx["ing"], n, "supervision")
    assert auth_bio(ctx, ctx["ing"], "personne_A", nonce=n, signature=sig).status_code == 200
    r = auth_bio(ctx, ctx["ing"], "personne_A", nonce=n, signature=sig)       # même requête rejouée
    assert r.status_code == 401 and r.json()["detail"] == "REJEU_DETECTE"


def test_nonce_expire(ctx):
    n = defi(ctx["c"], ctx["ing"])
    with db.connexion() as c:
        c.execute("UPDATE nonces SET expire_ts = ? WHERE valeur = ?", (time.time() - 1, n))
    r = auth_bio(ctx, ctx["ing"], "personne_A", nonce=n)
    assert r.status_code == 401 and r.json()["detail"] == "NONCE_EXPIRE"


def test_nonce_d_un_autre_utilisateur(ctx):
    n = defi(ctx["c"], ctx["tech"])                    # défi demandé pour B ...
    r = auth_bio(ctx, ctx["ing"], "personne_A", nonce=n)   # ... utilisé par A
    assert r.status_code == 401


def test_signature_mauvaise_cle(ctx):
    n = defi(ctx["c"], ctx["ing"])
    fausse = terminal.signer(ctx["tech"], n, "supervision")   # signée avec la clé d'un autre
    assert auth_bio(ctx, ctx["ing"], "personne_A", nonce=n, signature=fausse).status_code == 401


def test_signature_liee_a_la_ressource(ctx):
    # signature faite pour "supervision", requête modifiée vers "salle_serveurs"
    n = defi(ctx["c"], ctx["ing"])
    sig = terminal.signer(ctx["ing"], n, "supervision")
    r = auth_bio(ctx, ctx["ing"], "personne_A", "salle_serveurs", nonce=n, signature=sig)
    assert r.status_code == 401


# --------------------------------------------------------------------------- RBAC / jetons
def test_rbac_technicien_ne_cree_pas_d_utilisateur(ctx):
    jeton = connexion_alt(ctx["c"], ctx["tech"])
    r = ctx["c"].post("/utilisateurs", json={"nom": "y", "role": "admin", "mot_de_passe": MDP}, headers=h(jeton))
    assert r.status_code == 403


def test_rbac_technicien_pas_de_salle_serveurs(ctx):
    r = auth_bio(ctx, ctx["tech"], "personne_B", "salle_serveurs")
    assert r.status_code == 403


def test_rbac_audit(ctx):
    assert ctx["c"].get("/audit", headers=h(ctx["jeton_aud"])).status_code == 200
    assert ctx["c"].get("/audit", headers=h(ctx["jeton_enr"])).status_code == 403


def test_niveau_alternatif_insuffisant(ctx):
    jeton = connexion_alt(ctx["c"], ctx["ing"])       # mot de passe + clé = niveau 1
    assert ctx["c"].get("/ressources/intranet", headers=h(jeton)).status_code == 200
    assert ctx["c"].get("/ressources/supervision", headers=h(jeton)).status_code == 403


def test_jeton_falsifie(ctx):
    jeton = ctx["admin"]
    faux = jeton[:-3] + ("aaa" if not jeton.endswith("aaa") else "bbb")
    assert ctx["c"].get("/utilisateurs", headers=h(faux)).status_code == 401
    assert ctx["c"].get("/utilisateurs").status_code == 401


# --------------------------------------------------------------------------- protection des données
def test_references_chiffrees_et_pseudonymisees(ctx):
    con = sqlite3.connect(config.DB_PATH)
    rows = con.execute("SELECT pseudo, chiffre FROM references_bio").fetchall()
    con.close()
    assert rows
    for pseudo, chiffre in rows:
        assert not pseudo.startswith("u-")          # pas d'identifiant en clair
        assert len(chiffre) in (360 * 4 + 16, 57 * 4 + 16)   # vecteur float32 + tag GCM de 16 octets


def test_reference_permutee_indechiffrable(ctx):
    """Copier la référence de B sur la ligne de A ne doit pas marcher (AAD = pseudonyme)."""
    from app.securite.crypto import pseudonyme
    from app.stockage import references
    pa, pb = pseudonyme(ctx["ing"]), pseudonyme(ctx["tech"])
    with db.connexion() as c:
        sauve = c.execute("SELECT nonce_aes, chiffre FROM references_bio WHERE pseudo=? AND modalite='visage'", (pa,)).fetchone()
        b = c.execute("SELECT nonce_aes, chiffre FROM references_bio WHERE pseudo=? AND modalite='visage'", (pb,)).fetchone()
        c.execute("UPDATE references_bio SET nonce_aes=?, chiffre=? WHERE pseudo=? AND modalite='visage'", (b[0], b[1], pa))
    with pytest.raises(Exception):
        references.charger(ctx["ing"])
    with db.connexion() as c:   # remise en état
        c.execute("UPDATE references_bio SET nonce_aes=?, chiffre=? WHERE pseudo=? AND modalite='visage'",
                  (sauve[0], sauve[1], pa))


def test_consultation_ne_montre_pas_le_descripteur(ctx):
    r = ctx["c"].get(f"/utilisateurs/{ctx['ing']}/references", headers=h(ctx["admin"]))
    assert r.status_code == 200
    assert {"modalite", "version", "enrole_le", "expire_le"} == set(r.json()[0])


# --------------------------------------------------------------------------- situations dégradées
def test_erreur_acquisition_pas_de_visage(ctx):
    import cv2
    import numpy as np
    noir = cv2.imencode(".png", np.zeros((200, 200), np.uint8))[1].tobytes()
    r = auth_bio(ctx, ctx["ing"], "personne_A", image=noir)
    assert r.status_code == 422 and r.json()["code"] == "VISAGE_NON_DETECTE"


def test_verrouillage_apres_5_echecs(ctx):
    uid = ctx["c"].post("/utilisateurs", json={"nom": "z", "role": "technicien", "mot_de_passe": MDP},
                        headers=h(ctx["admin"])).json()["user_id"]
    enroler(ctx, uid, "personne_B")
    for _ in range(config.MAX_ECHECS):
        assert auth_bio(ctx, uid, "personne_C").status_code == 401
    r = auth_bio(ctx, uid, "personne_B")          # même la vraie personne est bloquée
    assert r.status_code == 403
    # l'admin réactive le compte
    ctx["c"].patch(f"/utilisateurs/{uid}/statut", json={"statut": "actif"}, headers=h(ctx["admin"]))
    assert auth_bio(ctx, uid, "personne_B").status_code == 200


# --------------------------------------------------------------------------- cycle de vie
def test_revocation_et_suppression(ctx):
    c = ctx["c"]
    uid = c.post("/utilisateurs", json={"nom": "Depart", "role": "technicien", "mot_de_passe": MDP},
                 headers=h(ctx["admin"])).json()["user_id"]
    enroler(ctx, uid, "personne_B")
    r = c.post(f"/utilisateurs/{uid}/revocation", headers=h(ctx["admin"]))
    assert r.json()["references_supprimees"] == 2
    assert auth_bio(ctx, uid, "personne_B").status_code == 403
    assert c.patch(f"/utilisateurs/{uid}/statut", json={"statut": "actif"}, headers=h(ctx["admin"])).status_code == 409
    assert c.delete(f"/utilisateurs/{uid}", headers=h(ctx["admin"])).status_code == 200
    noms = [u["nom"] for u in c.get("/utilisateurs", headers=h(ctx["admin"])).json()]
    assert "Depart" not in noms


# --------------------------------------------------------------------------- audit
def test_journal_integre_puis_altere(ctx):
    c = ctx["c"]
    assert c.get("/audit/verification", headers=h(ctx["jeton_aud"])).json()["integre"] is True
    journal = c.get("/audit", headers=h(ctx["jeton_aud"])).json()
    texte = str(journal)
    assert "personne_A" not in texte and "Depart" not in texte      # pas de nom dans le journal
    with db.connexion() as con:                                       # un attaquant efface une trace
        con.execute("UPDATE journal SET resultat='accord' WHERE id = (SELECT MIN(id) FROM journal WHERE resultat='refus')")
    v = c.get("/audit/verification", headers=h(ctx["jeton_aud"])).json()
    assert v["integre"] is False
