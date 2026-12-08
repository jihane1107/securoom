"""Construit le dossier donnees_demo/ (3 personnes chimériques) à partir des bases publiques.

    python scripts/preparer_demo.py --orl chemin/orl --audiomnist chemin/AudioMNIST/data

Personnes choisies parmi les utilisateurs de TEST (jamais utilisés pour régler les seuils).
"""
import argparse
import glob
import random
from pathlib import Path

import cv2
import librosa
import numpy as np
import soundfile as sf

SORTIE = Path(__file__).resolve().parent.parent / "donnees_demo"
PERSONNES = {"personne_A": 21, "personne_B": 22, "personne_C": 30}

ap = argparse.ArgumentParser()
ap.add_argument("--orl", required=True)
ap.add_argument("--audiomnist", required=True)
a = ap.parse_args()

for nom, s in PERSONNES.items():
    dv, da = SORTIE / nom / "visage", SORTIE / nom / "voix"
    dv.mkdir(parents=True, exist_ok=True); da.mkdir(parents=True, exist_ok=True)
    imgs = sorted(glob.glob(f"{a.orl}/**/s{s}/*.pgm", recursive=True), key=lambda p: int(Path(p).stem))
    for k, p in enumerate(imgs, 1):
        cv2.imwrite(str(dv / f"{k:02d}.png"), cv2.imread(p, cv2.IMREAD_GRAYSCALE))
    fichiers = sorted(glob.glob(f"{a.audiomnist}/{s:02d}/*.wav"))
    random.Random(s).shuffle(fichiers)            # même tirage que evaluate.py
    for k in range(10):
        y = np.concatenate([librosa.load(f, sr=16000)[0] for f in fichiers[k * 5:(k + 1) * 5]])
        sf.write(da / f"{k + 1:02d}.wav", y, 16000, subtype="PCM_16")
    print(nom, "->", len(imgs), "images, 10 audios")
