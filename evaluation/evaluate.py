"""Évaluation biométrique : FAR, FRR, EER, seuils, fusion, robustesse, identification 1:N.

Protocole (base « chimérique », voir rapport) :
- 40 utilisateurs virtuels = sujet i de la base visages ORL + locuteur i de AudioMNIST.
- Visage : 10 images / personne. Voix : 10 échantillons / personne, chacun = 5 chiffres
  prononcés à la suite (comme un code oral).
- Enrôlement : 3 premiers échantillons ; test : les 7 suivants.
- Utilisateurs 1-20 = développement (calibration : normalisation, poids, seuils).
  Utilisateurs 21-40 = test (résultats rapportés). Les seuils ne sont jamais réglés sur le test.

Utilisation (depuis la racine du projet) :
    python evaluation/evaluate.py --orl chemin/orl --audiomnist chemin/AudioMNIST/data
"""
import argparse
import glob
import json
import random
import sys
from pathlib import Path

import cv2
import librosa
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE / "backend"))
from app.biometrie import visage, voix                        # mêmes extracteurs que l'API
from app.biometrie.visage import ErreurAcquisition

SORTIE = RACINE / "evaluation" / "resultats"
SORTIE.mkdir(parents=True, exist_ok=True)
N_USERS, N_ENROL = 40, 3
DEV, TEST = range(1, 21), range(21, 41)


# ----------------------------------------------------------------------------- chargement
def chercher_images(orl, s):
    return sorted(glob.glob(f"{orl}/**/s{s}/*.pgm", recursive=True), key=lambda p: int(Path(p).stem))


def signaux_voix(amnist, s):
    fichiers = sorted(glob.glob(f"{amnist}/{s:02d}/*.wav"))
    random.Random(s).shuffle(fichiers)
    signaux = []
    for k in range(10):
        morceaux = [librosa.load(f, sr=voix.SR)[0] for f in fichiers[k * 5:(k + 1) * 5]]
        signaux.append(np.concatenate(morceaux))
    return signaux


def degrader_visage(g, mode):
    if mode == "flou":
        return cv2.GaussianBlur(g, (7, 7), 2)
    if mode == "sombre":
        return np.clip(g * 0.4, 0, 255).astype(np.uint8)
    return g


def degrader_voix(y, snr_db, rng):
    if snr_db is None:
        return y
    p = np.mean(y ** 2)
    return y + rng.normal(0, np.sqrt(p / 10 ** (snr_db / 10)), len(y)).astype(np.float32)


def extraire_tout(orl, amnist, mode_visage=None, snr=None):
    """Renvoie {user: {"visage": [vec|None]*10, "voix": [vec|None]*10}} et les vecteurs voix bruts."""
    rng = np.random.default_rng(0)
    data, bruts = {}, {}
    for s in range(1, N_USERS + 1):
        fv, bv = [], []
        for p in chercher_images(orl, s):
            g = degrader_visage(cv2.imread(p, cv2.IMREAD_GRAYSCALE), mode_visage)
            try:
                fv.append(visage.extraire(g))
            except ErreurAcquisition:
                fv.append(None)                       # échec d'acquisition (FTA)
        for y in signaux_voix(amnist, s):
            try:
                bv.append(voix.vecteur_brut(degrader_voix(y, snr, rng)))
            except ErreurAcquisition:
                bv.append(None)
        data[s] = {"visage": fv}
        bruts[s] = bv
    return data, bruts


def standardiser_voix(data, bruts, stats):
    m, e = stats
    for s in data:
        data[s]["voix"] = [None if b is None else ((b - m) / e) / np.linalg.norm((b - m) / e) for b in bruts[s]]


# ----------------------------------------------------------------------------- scores
def reference(vecs):
    ok = [v for v in vecs[:N_ENROL] if v is not None]
    if not ok:
        return None
    r = np.mean(ok, axis=0)
    return r / np.linalg.norm(r)


def scores(data, users):
    """Scores visage / voix pour chaque paire (échantillon test, référence)."""
    refs = {s: {m: reference(data[s][m]) for m in ("visage", "voix")} for s in users}
    lignes = []   # (vrai_user, user_reference, s_visage, s_voix)
    for s in users:
        for k in range(N_ENROL, 10):
            fv, vv = data[s]["visage"][k], data[s]["voix"][k]
            if fv is None or vv is None:
                continue
            for t in users:
                if refs[t]["visage"] is None or refs[t]["voix"] is None:
                    continue
                lignes.append((s, t, float(fv @ refs[t]["visage"]), float(vv @ refs[t]["voix"])))
    return np.array(lignes)


def taux(gen, imp, seuil):
    return float(np.mean(imp >= seuil)), float(np.mean(gen < seuil))   # FAR, FRR


def eer(gen, imp):
    seuils = np.unique(np.concatenate([gen, imp]))
    far = np.array([np.mean(imp >= t) for t in seuils])
    frr = np.array([np.mean(gen < t) for t in seuils])
    i = np.argmin(np.abs(far - frr))
    return float((far[i] + frr[i]) / 2), float(seuils[i])


def seuil_pour_far(imp, far_cible):
    """Plus petit seuil tel que FAR <= far_cible."""
    imp = np.sort(imp)
    k = int(np.floor(far_cible * len(imp)))
    return float(imp[len(imp) - k - 1] + 1e-9) if k < len(imp) else float(imp.min())


# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--orl", required=True)
    ap.add_argument("--audiomnist", required=True)
    a = ap.parse_args()

    print("Extraction des descripteurs (conditions normales)...")
    data, bruts = extraire_tout(a.orl, a.audiomnist)

    # Statistiques de standardisation voix : calculées sur DEV uniquement
    dev_bruts = np.array([b for s in DEV for b in bruts[s] if b is not None])
    stats = (dev_bruts.mean(0), dev_bruts.std(0) + 1e-6)
    standardiser_voix(data, bruts, stats)

    fta_v = np.mean([v is None for s in data for v in data[s]["visage"]])
    fta_a = np.mean([v is None for s in bruts for v in bruts[s]])
    print(f"FTA visage = {fta_v:.1%}  FTA voix = {fta_a:.1%}")

    # --- calibration sur DEV
    sd = scores(data, DEV)
    gd, idd = sd[:, 0] == sd[:, 1], sd[:, 0] != sd[:, 1]
    minmax = {"visage": [float(np.percentile(sd[:, 2], 1)), float(np.percentile(sd[:, 2], 99))],
              "voix": [float(np.percentile(sd[:, 3], 1)), float(np.percentile(sd[:, 3], 99))]}

    def norm(x, m):
        lo, hi = minmax[m]
        return np.clip((x - lo) / (hi - lo), 0, 1)

    def fus(S, w):
        return w * norm(S[:, 2], "visage") + (1 - w) * norm(S[:, 3], "voix")

    poids = np.round(np.arange(0, 1.01, 0.05), 2)
    eer_w = [eer(fus(sd, w)[gd], fus(sd, w)[idd])[0] for w in poids]
    w_opt = float(poids[int(np.argmin(eer_w))])
    fd = fus(sd, w_opt)
    seuil_n2 = seuil_pour_far(fd[idd], 0.01)       # N2 : FAR cible 1 %
    seuil_n3 = seuil_pour_far(fd[idd], 0.001)      # N3 : FAR cible 0,1 %
    print(f"Poids visage optimal (dev) = {w_opt}  seuils N2={seuil_n2:.3f} N3={seuil_n3:.3f}")

    params = {"minmax": minmax, "poids_visage": w_opt,
              "seuils": {"N2": round(seuil_n2, 4), "N3": round(seuil_n3, 4)},
              "voix_moyenne": stats[0].round(5).tolist(), "voix_ecart_type": stats[1].round(5).tolist(),
              "calibration": "evaluation/evaluate.py, utilisateurs 1-20 (dev)"}
    (SORTIE / "params_fusion.json").write_text(json.dumps(params, indent=1))
    (RACINE / "backend/app/decision/params_fusion.json").write_text(json.dumps(params, indent=1))

    # --- résultats sur TEST
    st = scores(data, TEST)
    g, im = st[:, 0] == st[:, 1], st[:, 0] != st[:, 1]
    sv, sa, sf = st[:, 2], st[:, 3], fus(st, w_opt)
    res = {"n_genuine": int(g.sum()), "n_imposteurs": int(im.sum()),
           "FTA_visage": round(float(fta_v), 4), "FTA_voix": round(float(fta_a), 4),
           "poids_visage": w_opt, "seuils": params["seuils"]}
    for nom, s in [("visage", sv), ("voix", sa), ("fusion", sf)]:
        e, t = eer(s[g], s[im])
        res[f"EER_{nom}"] = round(e, 4)
    # Seuils mono-modaux calibrés aussi sur dev (FAR 1 %) pour comparer à fusion N2
    for nom, col in [("visage", 2), ("voix", 3)]:
        t = seuil_pour_far(sd[idd, col], 0.01)
        res[f"{nom}_FAR1pct_dev"] = {"seuil": round(t, 4), "FAR_test": round(taux(st[g, col], st[im, col], t)[0], 4),
                                     "FRR_test": round(taux(st[g, col], st[im, col], t)[1], 4)}
    for n, t in [("N2", seuil_n2), ("N3", seuil_n3)]:
        far, frr = taux(sf[g], sf[im], t)
        res[f"fusion_{n}"] = {"seuil": round(t, 4), "FAR_test": round(far, 4), "FRR_test": round(frr, 4)}

    # --- identification 1:N (expérimentation hors API) : rang 1
    corrects = {"visage": 0, "voix": 0, "fusion": 0}
    essais = 0
    # regroupement par échantillon : 20 lignes consécutives = 1 échantillon contre 20 références
    n_ref = len(TEST)
    for i in range(0, len(st), n_ref):
        bloc = st[i:i + n_ref]
        vrai = bloc[0, 0]
        essais += 1
        corrects["visage"] += bloc[np.argmax(bloc[:, 2]), 1] == vrai
        corrects["voix"] += bloc[np.argmax(bloc[:, 3]), 1] == vrai
        corrects["fusion"] += bloc[np.argmax(fus(bloc, w_opt)), 1] == vrai
    res["identification_rang1"] = {k: round(v / essais, 4) for k, v in corrects.items()}
    res["identification_nb_essais"] = essais

    # --- FRR par utilisateur (analyse des "utilisateurs difficiles")
    par_user = {}
    for s in TEST:
        m = (st[:, 0] == s) & g
        if m.any():
            par_user[s] = round(float(np.mean(sf[m] < seuil_n2)), 3)
    res["FRR_par_utilisateur_N2"] = par_user

    # --- robustesse : on dégrade les échantillons de TEST (pas les références)
    rob = {}
    for nom, mv, snr in [("visage_flou", "flou", None), ("visage_sombre", "sombre", None),
                         ("voix_bruit_20dB", None, 20), ("voix_bruit_10dB", None, 10)]:
        d2, b2 = extraire_tout(a.orl, a.audiomnist, mv, snr)
        standardiser_voix(d2, b2, stats)
        for s in TEST:                                # références propres, tests dégradés
            for m in ("visage", "voix"):
                d2[s][m] = data[s][m][:N_ENROL] + d2[s][m][N_ENROL:]
        s2 = scores(d2, TEST)
        g2, i2 = s2[:, 0] == s2[:, 1], s2[:, 0] != s2[:, 1]
        f2 = fus(s2, w_opt)
        fta = np.mean([v is None for s in TEST for v in d2[s]["visage" if mv else "voix"][N_ENROL:]])
        rob[nom] = {"FTA": round(float(fta), 4),
                    "EER_visage": round(eer(s2[g2, 2], s2[i2, 2])[0], 4),
                    "EER_voix": round(eer(s2[g2, 3], s2[i2, 3])[0], 4),
                    "EER_fusion": round(eer(f2[g2], f2[i2])[0], 4),
                    "FRR_fusion_N2": round(taux(f2[g2], f2[i2], seuil_n2)[1], 4),
                    "FAR_fusion_N2": round(taux(f2[g2], f2[i2], seuil_n2)[0], 4)}
        print(nom, rob[nom])
    res["robustesse"] = rob
    (SORTIE / "resultats.json").write_text(json.dumps(res, indent=1, ensure_ascii=False))
    print(json.dumps({k: v for k, v in res.items() if k != "FRR_par_utilisateur_N2"}, indent=1, ensure_ascii=False))

    # ------------------------------------------------------------------------- figures
    plt.rcParams.update({"font.size": 10})
    fig, ax = plt.subplots(1, 3, figsize=(13, 3.6))
    for k, (nom, s) in enumerate([("Visage (LBP)", sv), ("Voix (MFCC)", sa), ("Fusion", sf)]):
        ax[k].hist(s[im], bins=50, density=True, alpha=.6, label="imposteurs", color="#c0504d")
        ax[k].hist(s[g], bins=30, density=True, alpha=.6, label="légitimes", color="#4f81bd")
        ax[k].set_title(nom); ax[k].set_xlabel("score")
    for t, n in [(seuil_n2, "N2"), (seuil_n3, "N3")]:
        ax[2].axvline(t, color="k", ls="--" if n == "N2" else ":", lw=1); ax[2].text(t, ax[2].get_ylim()[1] * (.92 if n == "N2" else .8), " " + n)
    ax[0].legend()
    plt.tight_layout(); plt.savefig(SORTIE / "distributions_scores.png", dpi=150); plt.close()

    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    for nom, s, c in [("Visage", sv, "#9bbb59"), ("Voix", sa, "#4f81bd"), ("Fusion", sf, "#c0504d")]:
        seuils = np.unique(np.concatenate([s[g], s[im]]))
        far = np.array([np.mean(s[im] >= t) for t in seuils]); frr = np.array([np.mean(s[g] < t) for t in seuils])
        ok = (far > 0) & (frr > 0)                    # échelle log : on retire les points à 0
        ax.plot(far[ok] * 100, frr[ok] * 100, label=f"{nom} (EER {eer(s[g], s[im])[0]:.1%})", color=c)
    ax.plot([0.01, 100], [0.01, 100], "k:", lw=.8)
    ax.set_xscale("log"); ax.set_yscale("log"); ax.set_xlabel("FAR (%)"); ax.set_ylabel("FRR (%)")
    ax.set_title("Courbes DET (utilisateurs de test)"); ax.legend(); ax.grid(alpha=.3, which="both")
    plt.tight_layout(); plt.savefig(SORTIE / "courbes_det.png", dpi=150); plt.close()

    fig, ax = plt.subplots(figsize=(6, 4))
    ts = np.linspace(0, 1, 401)
    ax.plot(ts, [np.mean(sf[im] >= t) * 100 for t in ts], label="FAR", color="#c0504d")
    ax.plot(ts, [np.mean(sf[g] < t) * 100 for t in ts], label="FRR", color="#4f81bd")
    for t, n in [(seuil_n2, "seuil N2"), (seuil_n3, "seuil N3")]:
        ax.axvline(t, color="k", ls="--", lw=.8); ax.text(t + .01, 60, n, rotation=90)
    ax.set_xlabel("seuil sur le score fusionné"); ax.set_ylabel("taux (%)"); ax.set_title("FAR / FRR selon le seuil (fusion)")
    ax.legend(); ax.grid(alpha=.3)
    plt.tight_layout(); plt.savefig(SORTIE / "analyse_seuils.png", dpi=150); plt.close()

    fig, ax = plt.subplots(figsize=(5, 3.5))
    ax.plot(poids, np.array(eer_w) * 100, "o-")
    ax.axvline(w_opt, color="k", ls="--", lw=.8)
    ax.set_xlabel("poids du visage w"); ax.set_ylabel("EER dev (%)"); ax.set_title("Choix du poids de fusion (dev)")
    ax.grid(alpha=.3); plt.tight_layout(); plt.savefig(SORTIE / "choix_poids.png", dpi=150); plt.close()


if __name__ == "__main__":
    main()
