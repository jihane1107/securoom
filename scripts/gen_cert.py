"""Génère un certificat TLS auto-signé pour localhost (prototype uniquement).

    python scripts/gen_cert.py

En production : certificat délivré par une AC (interne ou publique), TLS 1.2 minimum.
"""
import datetime
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

DOSSIER = Path(__file__).resolve().parent.parent / "certs"
DOSSIER.mkdir(exist_ok=True)

cle = ec.generate_private_key(ec.SECP256R1())
nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
                 x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecuRoom (prototype ENSET)")])
maintenant = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder()
        .subject_name(nom).issuer_name(nom)
        .public_key(cle.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(maintenant)
        .not_valid_after(maintenant + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                    x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                       critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(cle, hashes.SHA256()))

(DOSSIER / "serveur.key").write_bytes(cle.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
(DOSSIER / "serveur.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
print("Certificat créé dans", DOSSIER)
