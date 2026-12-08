"""Comparaison, normalisation des scores, fusion et décision.

- Score de chaque modalité : similarité cosinus entre l'échantillon et la référence.
- Normalisation min-max (bornes apprises sur la population de développement).
- Fusion par somme pondérée : s = w * s_visage + (1 - w) * s_voix.
- Décision : s >= seuil du niveau de sensibilité de la ressource.
"""
import numpy as np

from ..config import charger_params_fusion

_p = None


def params():
    global _p
    if _p is None:
        _p = charger_params_fusion()
    return _p


def construire_reference(vecteurs):
    """Plusieurs échantillons d'enrôlement -> une référence (moyenne normalisée)."""
    ref = np.mean(np.stack(vecteurs), axis=0)
    return (ref / np.linalg.norm(ref)).astype(np.float32)


def comparer(v, ref) -> float:
    return float(np.dot(v, ref))      # les deux vecteurs sont de norme 1 -> cosinus


def normaliser(score, modalite):
    lo, hi = params()["minmax"][modalite]
    return float(np.clip((score - lo) / (hi - lo), 0.0, 1.0))


def fusionner(s_visage, s_voix):
    w = params()["poids_visage"]
    return w * normaliser(s_visage, "visage") + (1 - w) * normaliser(s_voix, "voix")


def decider(score_fusion, niveau):
    seuil = params()["seuils"][f"N{niveau}"]
    return score_fusion >= seuil, seuil
