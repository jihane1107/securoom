"""Modalité visage : détection (Haar) + descripteur LBP par blocs.

Choix : le LBP (Local Binary Patterns) est une méthode classique et explicable
(Ahonen et al., 2006). Elle est moins performante qu'un réseau de neurones mais
elle ne demande aucun modèle pré-entraîné et elle reste légère.
"""
import cv2
import numpy as np
from skimage.feature import local_binary_pattern

TAILLE = 96          # le visage est redimensionné en 96x96
GRILLE = 6           # découpé en 6x6 blocs de 16x16 pixels
P, R = 8, 1          # LBP uniforme : 8 voisins sur un rayon de 1 -> 10 valeurs possibles

_detecteur = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")


class ErreurAcquisition(Exception):
    """Levée quand l'échantillon est inexploitable (pas de visage, son vide...)."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def decoder_image(contenu: bytes) -> np.ndarray:
    """Octets reçus par l'API -> image en niveaux de gris (en mémoire uniquement)."""
    img = cv2.imdecode(np.frombuffer(contenu, np.uint8), cv2.IMREAD_GRAYSCALE)
    if img is None:
        raise ErreurAcquisition("IMAGE_INVALIDE", "Fichier image illisible")
    return img


def detecter_visage(gris: np.ndarray) -> np.ndarray:
    # Les images trop grandes sont réduites pour accélérer la détection
    if max(gris.shape) > 640:
        k = 640 / max(gris.shape)
        gris = cv2.resize(gris, None, fx=k, fy=k)
    boites = _detecteur.detectMultiScale(gris, scaleFactor=1.05, minNeighbors=4, minSize=(40, 40))
    if len(boites) == 0:
        raise ErreurAcquisition("VISAGE_NON_DETECTE", "Aucun visage détecté, recommencez face à la caméra")
    if len(boites) > 1:
        # plusieurs visages : on garde le plus grand (la personne devant la borne)
        boites = sorted(boites, key=lambda b: b[2] * b[3], reverse=True)
    x, y, w, h = boites[0]
    return gris[y:y + h, x:x + w]


def extraire(gris: np.ndarray) -> np.ndarray:
    """Image -> vecteur de 360 valeurs (36 blocs x 10 bins), normalisé (norme 1)."""
    visage = detecter_visage(gris)
    visage = cv2.resize(visage, (TAILLE, TAILLE))
    visage = cv2.equalizeHist(visage)           # atténue les différences d'éclairage
    if visage.std() < 10:
        raise ErreurAcquisition("IMAGE_TROP_UNIFORME", "Image trop sombre ou floue")

    lbp = local_binary_pattern(visage, P, R, method="uniform")
    pas = TAILLE // GRILLE
    histos = []
    for i in range(GRILLE):
        for j in range(GRILLE):
            bloc = lbp[i * pas:(i + 1) * pas, j * pas:(j + 1) * pas]
            h, _ = np.histogram(bloc, bins=P + 2, range=(0, P + 2))
            histos.append(h / h.sum())
    v = np.sqrt(np.concatenate(histos))         # racine carrée (noyau de Hellinger)
    return (v / np.linalg.norm(v)).astype(np.float32)
