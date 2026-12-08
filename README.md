# SecuRoom – Système d'accès biométrique multimodal (visage + voix)

Projet final du module **Confiance numérique et accès biométrique** – Master SDIA, ENSET Mohammedia.
Réalisé individuellement par **Jihane Afoukal**.

**Cas d'usage :** contrôle de l'accès à la salle serveurs et à la console de supervision d'un petit
centre de données. L'accès combine **3 facteurs** : la clé ECDSA du terminal de l'employé (ce qu'il possède),
son visage et sa voix (ce qu'il est). Une méthode alternative non biométrique (mot de passe + clé)
donne accès aux ressources peu sensibles.

## Arborescence

```
projet_final/
├── backend/
│   ├── app/
│   │   ├── main.py            API REST (FastAPI) : routes et orchestration
│   │   ├── config.py          paramètres, ressources et niveaux, rôles (RBAC)
│   │   ├── biometrie/         visage.py (Haar + LBP), voix.py (MFCC)
│   │   ├── decision/          fusion.py (scores, normalisation, fusion, seuils) + params_fusion.json
│   │   ├── securite/          crypto.py (AES-GCM, pseudonymes, mots de passe), defi.py (défi-réponse,
│   │   │                      anti-rejeu), rbac.py (JWT + rôles), audit.py (journal chaîné)
│   │   └── stockage/          db.py (SQLite), references.py (références chiffrées)
│   └── tests/test_securite.py 22 tests fonctionnels et de sécurité
├── frontend/
│   ├── interface.py           interface Streamlit
│   └── terminal.py            « terminal » de l'utilisateur : clé privée ECDSA et signature
├── evaluation/
│   ├── evaluate.py            FAR / FRR / EER, seuils, fusion, robustesse, identification 1:N
│   └── resultats/             figures, resultats.json, scenario_demo.txt
├── scripts/                   gen_cert.py, init_admin.py, preparer_demo.py, scenario_demo.py
├── donnees_demo/              3 personnes de démonstration (A, B, C) : 10 photos + 10 audios chacune
└── docs/                      rapport, présentation, captures d'écran
```

## Installation (Windows, Python 3.11)

```bat
cd C:\TP\projet_final
py -3.11 -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```
(Linux / macOS : `python3.11 -m venv venv` puis `source venv/bin/activate`.)

## Lancement

**1. Certificat TLS et premier administrateur** (une seule fois)
```bat
python scripts/gen_cert.py
python scripts/init_admin.py --mdp "Admin-SecuRoom-2026!"
```
Le script affiche l'identifiant de l'admin (ex. `adm-0d700f`) : le noter.

**2. Backend (HTTPS)** – dans un premier terminal :
```bat
cd backend
set BIO_MODE_DEMO=1
uvicorn app.main:app --port 8000 --ssl-keyfile ../certs/serveur.key --ssl-certfile ../certs/serveur.crt
```
`BIO_MODE_DEMO=1` renvoie les scores dans les réponses (pour la démo seulement).
Documentation interactive de l'API : https://localhost:8000/docs

**3. Frontend** – dans un second terminal (venv activé) :
```bat
streamlit run frontend/interface.py
```

**4. Scénario automatique** (optionnel, montre tous les cas en 10 s) :
```bat
python scripts/scenario_demo.py --admin adm-xxxxxx --mdp "Admin-SecuRoom-2026!"
```

## Démo manuelle dans l'interface

1. *Connexion* : admin + mot de passe.
2. *Gestion des utilisateurs* : créer un `enroleur` et un `ingenieur`. Pour l'enrôleur, la clé du terminal
   est remise par l'API `POST /utilisateurs/{id}/terminal` (fait par `scenario_demo.py`).
3. Se reconnecter comme enrôleur → *Enrôlement* : cocher le consentement, déposer
   `donnees_demo/personne_A/visage/01-03.png` et `voix/01-03.wav`.
4. *Accès biométrique* : identifiant de l'ingénieur, `salle_serveurs`, photo `07.png` + `07.wav` de A → accordé ;
   avec les fichiers de la personne C → refusé.

## Tests

```bat
cd backend
python -m pytest -v
```

## Évaluation biométrique (optionnel, ~1 min)

Les bases publiques ne sont pas dans le zip (taille). Pour les récupérer :
```bat
git clone --depth 1 https://github.com/harveyslash/Facial-Similarity-with-Siamese-Networks-in-Pytorch.git orl
git clone --depth 1 --filter=blob:none --sparse https://github.com/soerenab/AudioMNIST.git
cd AudioMNIST && git sparse-checkout set --no-cone "/data/*/[0-9]_*_[0-4].wav" && cd ..
python evaluation/evaluate.py --orl orl/data/faces --audiomnist AudioMNIST/data
```
Le script recalcule les paramètres de fusion et les écrit dans `backend/app/decision/params_fusion.json`.

## Points de sécurité principaux

| Exigence | Où dans le code |
|---|---|
| Descripteurs chiffrés au repos (AES-256-GCM, AAD = pseudonyme) | `securite/crypto.py`, `stockage/references.py` |
| Pas de stockage des images / sons bruts | `main.py` (traitement en mémoire) |
| Pseudonymisation (HMAC-SHA256) | `securite/crypto.py` |
| Défi-réponse ECDSA P-256 + anti-rejeu (nonce 60 s, usage unique) | `securite/defi.py` |
| RBAC + jetons JWT de 5 min | `securite/rbac.py`, `config.py` |
| Journal d'audit chaîné (détection d'altération) | `securite/audit.py` |
| HTTPS | `scripts/gen_cert.py` |
| Verrouillage après 5 échecs | `main.py` (`_echec`) |
| Cycle de vie : création, enrôlement, suspension, révocation, suppression | `main.py` |

Les clés (`backend/keys/`), la base (`backend/data/`), les clés des terminaux (`frontend/terminal/`) et le
certificat (`certs/`) sont générés au premier lancement et ne doivent pas être versionnés.

## Données utilisées

- Visages : *The Database of Faces* (ORL), AT&T Laboratories Cambridge, 40 personnes × 10 images.
- Voix : *AudioMNIST* (Becker et al., licence MIT), sous-ensemble de 40 locuteurs × 50 fichiers.
- Les « utilisateurs » sont des **personnes chimériques** (visage du sujet i + voix du locuteur i) :
  aucune base publique ne contient à la fois le visage et la voix des mêmes personnes.
