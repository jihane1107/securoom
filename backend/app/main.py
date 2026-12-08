"""API REST SecuRoom : accès biométrique multimodal (visage + voix) à une salle serveurs.

Lancement (depuis le dossier backend/) :
    uvicorn app.main:app --ssl-keyfile ../certs/serveur.key --ssl-certfile ../certs/serveur.crt
"""
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import List

from fastapi import Depends, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import config
from .biometrie import visage, voix
from .biometrie.visage import ErreurAcquisition
from .decision import fusion
from .securite import audit, defi
from .securite.crypto import hacher_mdp, pseudonyme, verifier_mdp
from .securite.rbac import creer_jeton, exiger, utilisateur_courant
from .stockage import db, references
from .stockage.db import connexion

MODE_DEMO = os.getenv("BIO_MODE_DEMO", "0") == "1"   # en démo, on renvoie les scores (jamais en production)
TAILLE_MAX = 5 * 1024 * 1024                          # 5 Mo par fichier



@asynccontextmanager
async def demarrage(_app):
    db.init()
    p = fusion.params()
    voix.definir_stats(p["voix_moyenne"], p["voix_ecart_type"])
    yield


app = FastAPI(title="SecuRoom - accès biométrique multimodal", version="1.0.0", lifespan=demarrage)


@app.exception_handler(ErreurAcquisition)
def erreur_acquisition(_, e: ErreurAcquisition):
    return JSONResponse(status_code=422, content={"code": e.code, "detail": e.message})


# ----------------------------------------------------------------------------- outils
def _utilisateur(user_id):
    with connexion() as c:
        row = c.execute("SELECT * FROM utilisateurs WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Utilisateur inconnu")
    return row


async def _lire(fichier: UploadFile) -> bytes:
    contenu = await fichier.read()
    if len(contenu) > TAILLE_MAX:
        raise HTTPException(413, "Fichier trop volumineux")
    return contenu


def _echec(user_id, pseudo, motif, details=None):
    """Compte un échec ; au-delà de MAX_ECHECS le compte est suspendu."""
    with connexion() as c:
        c.execute("UPDATE utilisateurs SET echecs = echecs + 1 WHERE id = ?", (user_id,))
        row = c.execute("SELECT echecs FROM utilisateurs WHERE id = ?", (user_id,)).fetchone()
        if row and row["echecs"] >= config.MAX_ECHECS:
            c.execute("UPDATE utilisateurs SET statut = 'suspendu' WHERE id = ?", (user_id,))
            audit.journaliser("systeme", "suspension_auto", "ok", pseudo, {"echecs": row["echecs"]})
    audit.journaliser(pseudo, "authentification", "refus", pseudo, {"motif": motif, **(details or {})})


def _verifier_defi(u, nonce, signature, ressource):
    """Anti-rejeu puis preuve de possession de la clé du terminal."""
    pseudo = pseudonyme(u["id"])
    motif = defi.consommer_nonce(nonce, u["id"])
    if motif:
        audit.journaliser(pseudo, "authentification", "refus", pseudo, {"motif": motif})
        raise HTTPException(401, motif)
    if not u["cle_publique"] or not defi.verifier_signature(
            u["cle_publique"], defi.message_a_signer(nonce, u["id"], ressource), signature):
        _echec(u["id"], pseudo, "SIGNATURE_INVALIDE")
        raise HTTPException(401, "SIGNATURE_INVALIDE")


# ----------------------------------------------------------------------------- santé
@app.get("/sante")
def sante():
    return {"statut": "ok", "version": app.version}


# ----------------------------------------------------------------------------- authentification
class DemandeDefi(BaseModel):
    user_id: str


@app.post("/auth/defi")
def demander_defi(d: DemandeDefi):
    # On répond même si l'utilisateur n'existe pas : pas d'énumération des comptes
    return defi.creer_nonce(d.user_id)


@app.post("/auth/biometrique")
async def auth_biometrique(user_id: str = Form(...), ressource: str = Form(...),
                           nonce: str = Form(...), signature: str = Form(...),
                           image_visage: UploadFile = File(...), audio_voix: UploadFile = File(...)):
    u = _utilisateur(user_id)
    pseudo = pseudonyme(user_id)
    if ressource not in config.RESSOURCES:
        raise HTTPException(400, "Ressource inconnue")
    if u["statut"] != "actif":
        audit.journaliser(pseudo, "authentification", "refus", pseudo, {"motif": "COMPTE_" + u["statut"].upper()})
        raise HTTPException(403, f"Compte {u['statut']}")

    _verifier_defi(u, nonce, signature, ressource)

    # Le rôle a-t-il le droit d'accéder à cette ressource ? (vérifié AVANT tout traitement biométrique)
    if f"acces:{ressource}" not in config.PERMISSIONS[u["role"]]:
        audit.journaliser(pseudo, "decision_acces", "refus", pseudo, {"ressource": ressource, "motif": "RBAC"})
        raise HTTPException(403, "Votre rôle ne donne pas accès à cette ressource")

    refs = references.charger(user_id)
    if set(refs) != {"visage", "voix"}:
        raise HTTPException(409, "Références absentes ou expirées : ré-enrôlement nécessaire")

    # Acquisition : les octets restent en mémoire et sont oubliés après extraction
    try:
        v_visage = visage.extraire(visage.decoder_image(await _lire(image_visage)))
        v_voix = voix.extraire(voix.decoder_audio(await _lire(audio_voix)))
    except ErreurAcquisition as e:
        # Une erreur d'acquisition n'est pas comptée comme une tentative frauduleuse
        audit.journaliser(pseudo, "authentification", "erreur_acquisition", pseudo, {"code": e.code})
        raise

    s_visage = fusion.comparer(v_visage, refs["visage"])
    s_voix = fusion.comparer(v_voix, refs["voix"])
    s_fusion = fusion.fusionner(s_visage, s_voix)
    niveau = max(2, config.RESSOURCES[ressource])
    accepte, seuil = fusion.decider(s_fusion, niveau)
    scores = {"visage": round(s_visage, 4), "voix": round(s_voix, 4),
              "fusion": round(s_fusion, 4), "seuil": seuil}

    if not accepte:
        _echec(user_id, pseudo, "BIOMETRIE_NON_CONCORDANTE", {"ressource": ressource, **scores})
        corps = {"decision": "refus", "detail": "Biométrie non concordante"}
        if MODE_DEMO:
            corps["scores"] = scores
        return JSONResponse(status_code=401, content=corps)

    with connexion() as c:
        c.execute("UPDATE utilisateurs SET echecs = 0 WHERE id = ?", (user_id,))
    audit.journaliser(pseudo, "decision_acces", "accord", pseudo, {"ressource": ressource, **scores})
    corps = {"decision": "accord", "ressource": ressource, "niveau": niveau,
             "jeton": creer_jeton(user_id, u["role"], niveau, ["bio-visage", "bio-voix", "cle-ecdsa"])}
    if MODE_DEMO:
        corps["scores"] = scores
    return corps


@app.post("/auth/alternative")
def auth_alternative(user_id: str = Form(...), nonce: str = Form(...), signature: str = Form(...),
                     mot_de_passe: str = Form(...)):
    """Méthode non biométrique : mot de passe + clé du terminal. Donne le niveau 1 seulement."""
    u = _utilisateur(user_id)
    pseudo = pseudonyme(user_id)
    if u["statut"] not in ("actif", "cree"):
        audit.journaliser(pseudo, "authentification_alt", "refus", pseudo, {"motif": "COMPTE_" + u["statut"].upper()})
        raise HTTPException(403, f"Compte {u['statut']}")
    _verifier_defi(u, nonce, signature, "intranet")
    if not verifier_mdp(mot_de_passe, u["mdp_hash"]):
        _echec(user_id, pseudo, "MOT_DE_PASSE_INVALIDE")
        raise HTTPException(401, "Identifiants invalides")
    with connexion() as c:
        c.execute("UPDATE utilisateurs SET echecs = 0 WHERE id = ?", (user_id,))
    audit.journaliser(pseudo, "authentification_alt", "accord", pseudo, {"niveau": 1})
    return {"decision": "accord", "niveau": 1,
            "jeton": creer_jeton(user_id, u["role"], 1, ["mdp", "cle-ecdsa"])}


@app.get("/ressources/{nom}")
def acceder_ressource(nom: str, u=Depends(utilisateur_courant)):
    if nom not in config.RESSOURCES:
        raise HTTPException(404, "Ressource inconnue")
    autorise = f"acces:{nom}" in config.PERMISSIONS[u["role"]] and u["niv"] >= config.RESSOURCES[nom]
    audit.journaliser(pseudonyme(u["sub"]), "acces_ressource", "accord" if autorise else "refus",
                      details={"ressource": nom, "niveau_jeton": u["niv"]})
    if not autorise:
        raise HTTPException(403, f"Accès refusé : niveau {config.RESSOURCES[nom]} et permission requis")
    return {"ressource": nom, "message": f"Accès accordé à {nom}"}


# ----------------------------------------------------------------------------- gestion des identités
class NouvelUtilisateur(BaseModel):
    nom: str
    role: str
    mot_de_passe: str


@app.post("/utilisateurs", status_code=201)
def creer_utilisateur(d: NouvelUtilisateur, admin=Depends(exiger("users:create"))):
    if d.role not in config.PERMISSIONS:
        raise HTTPException(400, "Rôle inconnu")
    if len(d.mot_de_passe) < 12:
        raise HTTPException(400, "Mot de passe : 12 caractères minimum")
    user_id = "u-" + uuid.uuid4().hex[:8]
    with connexion() as c:
        c.execute("INSERT INTO utilisateurs (id, nom, role, mdp_hash, cree_le) VALUES (?,?,?,?,?)",
                  (user_id, d.nom, d.role, hacher_mdp(d.mot_de_passe),
                   datetime.now(timezone.utc).isoformat(timespec="seconds")))
    audit.journaliser(admin["sub"], "creation_utilisateur", "ok", pseudonyme(user_id), {"role": d.role})
    return {"user_id": user_id, "statut": "cree"}


class CleTerminal(BaseModel):
    cle_publique: str


@app.post("/utilisateurs/{user_id}/terminal")
def associer_terminal(user_id: str, d: CleTerminal, admin=Depends(exiger("users:create"))):
    """Remise d'un terminal (clé) à un compte de gestion (admin, enrôleur, auditeur).
    Ces comptes n'accèdent qu'au niveau 1 : pas besoin de biométrie (minimisation)."""
    u = _utilisateur(user_id)
    if u["role"] not in ("admin", "enroleur", "auditeur"):
        raise HTTPException(400, "Pour ce rôle, la clé est enregistrée lors de l'enrôlement biométrique")
    if not defi.valider_cle_publique(d.cle_publique):
        raise HTTPException(400, "Clé publique invalide (ECDSA P-256 attendue)")
    with connexion() as c:
        c.execute("UPDATE utilisateurs SET cle_publique = ?, statut = 'actif' WHERE id = ?", (d.cle_publique, user_id))
    audit.journaliser(admin["sub"], "remise_terminal", "ok", pseudonyme(user_id))
    return {"user_id": user_id, "statut": "actif"}


@app.get("/utilisateurs")
def lister(admin=Depends(exiger("users:read"))):
    with connexion() as c:
        rows = c.execute("SELECT id, nom, role, statut, echecs, cree_le FROM utilisateurs").fetchall()
    return [dict(r) for r in rows]


@app.post("/utilisateurs/{user_id}/enrolement")
async def enroler(user_id: str, cle_publique: str = Form(...), consentement: bool = Form(...),
                  images_visage: List[UploadFile] = File(...), audios_voix: List[UploadFile] = File(...),
                  agent=Depends(exiger("users:enroll"))):
    u = _utilisateur(user_id)
    pseudo = pseudonyme(user_id)
    if agent["sub"] == user_id:
        raise HTTPException(403, "Un agent ne peut pas s'enrôler lui-même (séparation des tâches)")
    if not consentement:
        raise HTTPException(400, "Le consentement explicite de la personne est obligatoire (loi 09-08)")
    if u["statut"] == "revoque":
        raise HTTPException(409, "Compte révoqué")
    if len(images_visage) < config.NB_ECHANTILLONS_MIN or len(audios_voix) < config.NB_ECHANTILLONS_MIN:
        raise HTTPException(400, f"Il faut au moins {config.NB_ECHANTILLONS_MIN} échantillons par modalité")
    if not defi.valider_cle_publique(cle_publique):
        raise HTTPException(400, "Clé publique invalide (ECDSA P-256 attendue)")

    # Extraction : un échantillon raté fait échouer l'enrôlement (qualité de la référence)
    try:
        vis = [visage.extraire(visage.decoder_image(await _lire(f))) for f in images_visage]
        vx = [voix.extraire(voix.decoder_audio(await _lire(f))) for f in audios_voix]
    except ErreurAcquisition as e:
        audit.journaliser(agent["sub"], "enrolement", "erreur_acquisition", pseudo, {"code": e.code})
        raise

    references.enregistrer(user_id, "visage", fusion.construire_reference(vis))
    references.enregistrer(user_id, "voix", fusion.construire_reference(vx))
    with connexion() as c:
        c.execute("UPDATE utilisateurs SET cle_publique = ?, statut = 'actif', echecs = 0, consentement = ? WHERE id = ?",
                  (cle_publique, datetime.now(timezone.utc).isoformat(timespec="seconds"), user_id))
    audit.journaliser(agent["sub"], "enrolement", "ok", pseudo,
                      {"nb_visage": len(vis), "nb_voix": len(vx), "version": references.VERSION})
    return {"user_id": user_id, "statut": "actif", "references": references.metadonnees(user_id)}


@app.get("/utilisateurs/{user_id}/references")
def consulter_references(user_id: str, agent=Depends(exiger("users:read"))):
    _utilisateur(user_id)
    audit.journaliser(agent["sub"], "consultation_reference", "ok", pseudonyme(user_id))
    return references.metadonnees(user_id)


class ChangementStatut(BaseModel):
    statut: str


@app.patch("/utilisateurs/{user_id}/statut")
def changer_statut(user_id: str, d: ChangementStatut, admin=Depends(exiger("users:status"))):
    u = _utilisateur(user_id)
    if d.statut not in ("actif", "suspendu"):
        raise HTTPException(400, "Statut autorisé : actif ou suspendu")
    if u["statut"] == "revoque":
        raise HTTPException(409, "Un compte révoqué ne peut pas être réactivé : nouvel enrôlement requis")
    with connexion() as c:
        c.execute("UPDATE utilisateurs SET statut = ?, echecs = 0 WHERE id = ?", (d.statut, user_id))
    audit.journaliser(admin["sub"], "changement_statut", "ok", pseudonyme(user_id), {"statut": d.statut})
    return {"user_id": user_id, "statut": d.statut}


@app.post("/utilisateurs/{user_id}/revocation")
def revoquer(user_id: str, admin=Depends(exiger("users:revoke"))):
    _utilisateur(user_id)
    n = references.supprimer(user_id)
    with connexion() as c:
        c.execute("UPDATE utilisateurs SET statut = 'revoque', cle_publique = NULL WHERE id = ?", (user_id,))
    audit.journaliser(admin["sub"], "revocation", "ok", pseudonyme(user_id), {"references_supprimees": n})
    return {"user_id": user_id, "statut": "revoque", "references_supprimees": n}


@app.delete("/utilisateurs/{user_id}")
def supprimer(user_id: str, admin=Depends(exiger("users:delete"))):
    """Droit à l'effacement : identité + références. Le journal ne garde que le pseudonyme."""
    _utilisateur(user_id)
    if admin["sub"] == user_id:
        raise HTTPException(400, "Impossible de supprimer son propre compte")
    n = references.supprimer(user_id)
    with connexion() as c:
        c.execute("DELETE FROM utilisateurs WHERE id = ?", (user_id,))
        c.execute("DELETE FROM nonces WHERE user_id = ?", (user_id,))
    audit.journaliser(admin["sub"], "suppression", "ok", pseudonyme(user_id), {"references_supprimees": n})
    return {"user_id": user_id, "supprime": True}


# ----------------------------------------------------------------------------- audit
@app.get("/audit")
def lire_journal(limite: int = 100, u=Depends(exiger("audit:read"))):
    audit.journaliser(u["sub"], "lecture_journal", "ok")
    return audit.lire(limite)


@app.get("/audit/verification")
def verifier_journal(u=Depends(exiger("audit:read"))):
    return audit.verifier_chaine()
