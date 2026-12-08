"""Modalité voix : MFCC (comme dans le TP sur la voix), statistiques par fichier.

L'utilisateur prononce un code de quelques chiffres. On résume l'enregistrement par
la moyenne et l'écart-type des MFCC et l'écart-type des delta-MFCC (57 valeurs).
"""
import io

import librosa
import numpy as np
import soundfile as sf

from .visage import ErreurAcquisition

SR = 16000            # fréquence d'échantillonnage commune
N_MFCC = 20           # c0 est retiré ensuite (il dépend surtout du volume)
DUREE_MIN_S = 0.8     # moins de 0,8 s de parole -> trop court

# Statistiques de standardisation (moyenne / écart-type de chaque coefficient),
# calculées sur la population de développement par evaluation/evaluate.py
_stats = None


def definir_stats(moyenne, ecart_type):
    global _stats
    _stats = (np.asarray(moyenne, dtype=np.float32), np.asarray(ecart_type, dtype=np.float32))


def decoder_audio(contenu: bytes) -> np.ndarray:
    try:
        y, sr = sf.read(io.BytesIO(contenu), dtype="float32", always_2d=False)
    except Exception:
        raise ErreurAcquisition("AUDIO_INVALIDE", "Fichier audio illisible (WAV attendu)")
    if y.ndim > 1:
        y = y.mean(axis=1)                      # stéréo -> mono
    if sr != SR:
        y = librosa.resample(y, orig_sr=sr, target_sr=SR)
    return y


def nettoyer(y: np.ndarray) -> np.ndarray:
    """Supprime les silences (début, fin et pauses entre les chiffres)."""
    y = y - y.mean()
    if np.abs(y).max() < 1e-3:
        raise ErreurAcquisition("AUDIO_SILENCIEUX", "Aucun son détecté, vérifiez le micro")
    morceaux = librosa.effects.split(y, top_db=30)
    parole = np.concatenate([y[a:b] for a, b in morceaux])
    if len(parole) / SR < DUREE_MIN_S:
        raise ErreurAcquisition("AUDIO_TROP_COURT", "Enregistrement trop court, prononcez tout le code")
    return parole / (np.abs(parole).max() + 1e-9)


def vecteur_brut(y: np.ndarray) -> np.ndarray:
    parole = nettoyer(y)
    m = librosa.feature.mfcc(y=parole, sr=SR, n_mfcc=N_MFCC, n_fft=400, hop_length=160)[1:]
    d = librosa.feature.delta(m)
    return np.concatenate([m.mean(1), m.std(1), d.std(1)]).astype(np.float32)


def extraire(y: np.ndarray) -> np.ndarray:
    v = vecteur_brut(y)
    if _stats is not None:
        v = (v - _stats[0]) / _stats[1]
    return (v / np.linalg.norm(v)).astype(np.float32)
