"""Frontend Streamlit (fonctionnel, pas design) pour l'API SecuRoom.

    streamlit run frontend/interface.py
"""
from pathlib import Path

import pandas as pd
import requests
import streamlit as st

import terminal

RACINE = Path(__file__).resolve().parent.parent
st.set_page_config(page_title="SecuRoom", page_icon="🔐", layout="wide")

with st.sidebar:
    st.title("🔐 SecuRoom")
    API = st.text_input("URL de l'API", "https://localhost:8000")
    cert = RACINE / "certs" / "serveur.crt"
    VERIFY = str(cert) if cert.exists() else True
    page = st.radio("Menu", ["Connexion (mot de passe + clé)", "Accès biométrique", "Gestion des utilisateurs",
                             "Enrôlement", "Journal d'audit"])
    if "jeton" in st.session_state:
        st.success(f"Connecté : {st.session_state['qui']}")
        if st.button("Se déconnecter"):
            st.session_state.clear()
            st.rerun()


def appel(methode, chemin, jeton=None, **kw):
    entetes = {"Authorization": f"Bearer {jeton}"} if jeton else {}
    try:
        r = requests.request(methode, API + chemin, headers=entetes, verify=VERIFY, timeout=60, **kw)
    except requests.RequestException as e:
        st.error(f"API injoignable : {e}")
        st.stop()
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, {"detail": r.text}


def defi_signe(user_id, ressource):
    """Demande un défi au serveur et le signe avec la clé du terminal."""
    if not terminal.a_une_cle(user_id):
        st.error("Ce terminal ne possède pas la clé de cet utilisateur.")
        st.stop()
    _, d = appel("POST", "/auth/defi", json={"user_id": user_id})
    return d["nonce"], terminal.signer(user_id, d["nonce"], ressource)


def jeton():
    if "jeton" not in st.session_state:
        st.warning("Connectez-vous d'abord (menu « Connexion »).")
        st.stop()
    return st.session_state["jeton"]


# ----------------------------------------------------------------------------------------------
if page.startswith("Connexion"):
    st.header("Méthode alternative (non biométrique)")
    st.caption("Mot de passe + signature du défi par la clé du terminal. Donne le niveau 1 (intranet, "
               "comptes d'administration). Utile aussi quand la biométrie est impossible (blessure, micro en panne).")
    uid = st.text_input("Identifiant")
    mdp = st.text_input("Mot de passe", type="password")
    if st.button("Se connecter") and uid and mdp:
        nonce, sig = defi_signe(uid, "intranet")
        code, d = appel("POST", "/auth/alternative",
                        data={"user_id": uid, "nonce": nonce, "signature": sig, "mot_de_passe": mdp})
        if code == 200:
            st.session_state["jeton"], st.session_state["qui"] = d["jeton"], uid
            st.success("Connexion réussie (niveau 1)")
            st.rerun()
        else:
            st.error(f"{code} : {d.get('detail')}")

# ----------------------------------------------------------------------------------------------
elif page == "Accès biométrique":
    st.header("Demande d'accès biométrique")
    uid = st.text_input("Identifiant (lu sur le badge / terminal)")
    ressource = st.selectbox("Ressource", ["supervision", "salle_serveurs", "intranet"])
    c1, c2 = st.columns(2)
    with c1:
        img = st.camera_input("Visage") or st.file_uploader("…ou une photo", type=["png", "jpg", "jpeg", "pgm"])
    with c2:
        st.caption("Prononcez votre code de 5 chiffres")
        son = st.audio_input("Voix") or st.file_uploader("…ou un fichier WAV", type=["wav"])
    if st.button("Demander l'accès", type="primary") and uid and img and son:
        nonce, sig = defi_signe(uid, ressource)
        code, d = appel("POST", "/auth/biometrique",
                        data={"user_id": uid, "ressource": ressource, "nonce": nonce, "signature": sig},
                        files={"image_visage": ("visage.png", img.getvalue()),
                               "audio_voix": ("voix.wav", son.getvalue())})
        if code == 200:
            st.success(f"✅ Accès accordé à « {ressource} » (niveau {d['niveau']})")
            c, r = appel("GET", f"/ressources/{ressource}", jeton=d["jeton"])
            st.info(r.get("message", r.get("detail")))
        elif code == 422:
            st.warning(f"Acquisition à refaire : {d['detail']} ({d['code']})")
        else:
            st.error(f"⛔ Accès refusé ({code}) : {d.get('detail')}")
        if "scores" in d:
            st.write("Scores (mode démo uniquement) :", d["scores"])

# ----------------------------------------------------------------------------------------------
elif page == "Gestion des utilisateurs":
    st.header("Gestion des identités (admin)")
    t = jeton()
    with st.form("creer"):
        st.subheader("Créer un utilisateur")
        nom = st.text_input("Nom")
        role = st.selectbox("Rôle", ["technicien", "ingenieur", "enroleur", "auditeur", "admin"])
        mdp = st.text_input("Mot de passe initial (12 caractères min.)", type="password")
        if st.form_submit_button("Créer"):
            code, d = appel("POST", "/utilisateurs", jeton=t, json={"nom": nom, "role": role, "mot_de_passe": mdp})
            (st.success if code == 201 else st.error)(d)
    code, d = appel("GET", "/utilisateurs", jeton=t)
    if code == 200:
        st.dataframe(pd.DataFrame(d), use_container_width=True)
        cible = st.selectbox("Utilisateur", [u["id"] for u in d])
        c1, c2, c3, c4 = st.columns(4)
        if c1.button("Suspendre"):
            st.write(appel("PATCH", f"/utilisateurs/{cible}/statut", jeton=t, json={"statut": "suspendu"}))
        if c2.button("Réactiver"):
            st.write(appel("PATCH", f"/utilisateurs/{cible}/statut", jeton=t, json={"statut": "actif"}))
        if c3.button("Révoquer"):
            st.write(appel("POST", f"/utilisateurs/{cible}/revocation", jeton=t))
        if c4.button("Supprimer"):
            st.write(appel("DELETE", f"/utilisateurs/{cible}", jeton=t))
        if st.button("Voir les références (métadonnées)"):
            st.write(appel("GET", f"/utilisateurs/{cible}/references", jeton=t))
    else:
        st.error(d.get("detail"))

# ----------------------------------------------------------------------------------------------
elif page == "Enrôlement":
    st.header("Enrôlement biométrique (agent d'enrôlement)")
    t = jeton()
    uid = st.text_input("Identifiant de la personne à enrôler")
    st.info("Information de la personne (loi 09-08) : finalité = contrôle d'accès à la salle serveurs et à la "
            "console ; seuls des descripteurs chiffrés sont conservés (2 ans max ou jusqu'au départ) ; "
            "les photos et sons ne sont pas stockés ; droits d'accès, de rectification et d'opposition "
            "auprès du responsable sécurité ; alternative non biométrique disponible.")
    ok = st.checkbox("La personne a lu l'information et donne son consentement explicite")
    imgs = st.file_uploader("Photos du visage (3 minimum)", type=["png", "jpg", "jpeg", "pgm"], accept_multiple_files=True)
    sons = st.file_uploader("Enregistrements du code vocal (3 minimum, WAV)", type=["wav"], accept_multiple_files=True)
    if st.button("Enrôler", type="primary") and uid:
        cle_pub = terminal.creer_cle(uid)      # la clé privée reste sur ce terminal
        files = [("images_visage", (f.name, f.getvalue())) for f in imgs]
        files += [("audios_voix", (f.name, f.getvalue())) for f in sons]
        code, d = appel("POST", f"/utilisateurs/{uid}/enrolement", jeton=t, files=files,
                        data={"cle_publique": cle_pub, "consentement": str(ok).lower()})
        (st.success if code == 200 else st.error)(d)

# ----------------------------------------------------------------------------------------------
elif page == "Journal d'audit":
    st.header("Journal d'audit")
    t = jeton()
    code, v = appel("GET", "/audit/verification", jeton=t)
    if code == 200:
        (st.success if v["integre"] else st.error)(
            f"Chaîne de hachage {'intègre' if v['integre'] else 'ALTÉRÉE'} ({v['nb_entrees']} entrées)")
        _, d = appel("GET", "/audit?limite=200", jeton=t)
        df = pd.DataFrame(d)[["id", "ts", "acteur", "action", "cible", "resultat", "details"]]
        for col in ("acteur", "cible"):      # les pseudonymes (64 caractères) sont raccourcis à l'affichage
            df[col] = df[col].fillna("").map(lambda x: x[:10] + "…" if len(x) == 64 else x)
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.error(v.get("detail"))
