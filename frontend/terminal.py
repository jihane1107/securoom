"""Simule le « terminal de confiance » de l'utilisateur (badge, smartphone, poste).

La clé privée ECDSA P-256 est créée ici et ne part jamais vers le serveur.
Dans le prototype elle est rangée dans frontend/terminal/<user_id>.pem ; en réel elle
serait dans une carte à puce, un TPM ou l'enclave sécurisée d'un téléphone.
"""
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

DOSSIER = Path(__file__).resolve().parent / "terminal"


def creer_cle(user_id: str) -> str:
    """Crée la paire de clés et renvoie la clé PUBLIQUE (PEM) à envoyer au serveur."""
    DOSSIER.mkdir(exist_ok=True)
    cle = ec.generate_private_key(ec.SECP256R1())
    (DOSSIER / f"{user_id}.pem").write_bytes(cle.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cle.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def a_une_cle(user_id: str) -> bool:
    return (DOSSIER / f"{user_id}.pem").exists()


def signer(user_id: str, nonce: str, ressource: str) -> str:
    cle = serialization.load_pem_private_key((DOSSIER / f"{user_id}.pem").read_bytes(), password=None)
    message = f"{nonce}|{user_id}|{ressource}".encode()
    return cle.sign(message, ec.ECDSA(hashes.SHA256())).hex()
