"""Stockage SQLite.

Séparation des données :
- table `utilisateurs` : identité administrative (nom, rôle, statut, clé publique, mot de passe haché)
- table `references_bio` : descripteurs CHIFFRÉS, rangés sous un pseudonyme (pas d'identifiant en clair)
- table `nonces` : défis anti-rejeu
- table `journal` : journal d'audit chaîné
Les images et les sons bruts ne sont jamais écrits sur le disque.
"""
import sqlite3
from contextlib import contextmanager

from .. import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS utilisateurs (
    id            TEXT PRIMARY KEY,
    nom           TEXT NOT NULL,
    role          TEXT NOT NULL,
    statut        TEXT NOT NULL DEFAULT 'cree',      -- cree | actif | suspendu | revoque
    mdp_hash      TEXT NOT NULL,
    cle_publique  TEXT,                               -- PEM de la clé ECDSA du terminal
    echecs        INTEGER NOT NULL DEFAULT 0,
    consentement  TEXT,                               -- date du consentement à l'enrôlement
    cree_le       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS references_bio (
    pseudo        TEXT NOT NULL,
    modalite      TEXT NOT NULL,                      -- visage | voix
    nonce_aes     BLOB NOT NULL,
    chiffre       BLOB NOT NULL,                      -- descripteur chiffré AES-256-GCM
    version       TEXT NOT NULL,
    enrole_le     TEXT NOT NULL,
    expire_le     TEXT NOT NULL,
    PRIMARY KEY (pseudo, modalite)
);
CREATE TABLE IF NOT EXISTS nonces (
    valeur        TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL,
    expire_ts     REAL NOT NULL,
    utilise       INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS journal (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            TEXT NOT NULL,
    acteur        TEXT NOT NULL,
    action        TEXT NOT NULL,
    cible         TEXT,
    resultat      TEXT NOT NULL,
    details       TEXT,
    hash_prec     TEXT NOT NULL,
    hash          TEXT NOT NULL
);
"""


def init():
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    with connexion() as c:
        c.executescript(SCHEMA)


@contextmanager
def connexion():
    c = sqlite3.connect(config.DB_PATH, isolation_level=None)   # autocommit
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA secure_delete = ON")    # les lignes supprimées sont écrasées par des zéros
    try:
        yield c
    finally:
        c.close()
