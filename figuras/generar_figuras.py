#!/usr/local/bin/python3
"""Figuras del whitepaper 03. Ejecutar desde 03-kev-epss/:
    /usr/local/bin/python3 figuras/generar_figuras.py
Todas las cifras de la figura 2 se leen de lab/resultados/resultados.json."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "herramientas"))
from estilo_figuras import aplicar, guardar, PALETA, TRAMAS, MARCADORES, GRIS  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch  # noqa: E402

aplicar()
RES = "lab/resultados/resultados.json"
r = json.load(open(RES))


def caja(ax, x, y, w, h, texto, color, borde=None, estilo="-", fs=9.5):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.025",
                                fc=color, ec=borde or GRIS, lw=1.1, ls=estilo))
    ax.text(x + w / 2, y + h / 2, texto, ha="center", va="center", fontsize=fs)


def flecha(ax, a, b):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle="-|>", mutation_scale=11, lw=1.1, color=GRIS))


# Figura 1: modelo de priorización por capas propuesto
fig, ax = plt.subplots(figsize=(6.9, 3.0))
ax.set_xlim(-0.01, 1.01); ax.set_ylim(0, 0.82); ax.axis("off")
W, H, Y = 0.21, 0.24, 0.55
X = [0.0, 0.263, 0.526, 0.789]
caja(ax, X[0], Y, W, H, "CVE nuevo\no inventario", "#F2F2F2")
caja(ax, X[1], Y, W, H, "1. ¿Está en\nKEV?", "#FBE3D6", PALETA[3])
caja(ax, X[2], Y, W, H, "2. Percentil\nEPSS en el día", "#D6E9F8", PALETA[0])
caja(ax, X[3], Y, W, H, "3. Exposición\ny ruta de ataque\ndel activo", "#D3F0E6", PALETA[2], fs=9)
caja(ax, X[1], 0.04, W, H, "Remediar en el\nplazo BOD 26-04\nsegún exposición\ne impacto", "#FBE3D6", PALETA[3], fs=9)
caja(ax, X[2] + 0.06, 0.04, 0.41, H, "4. Vigilancia de CVE sin\npuntuación todavía\n(revisión diaria)", "#FCE9C8", PALETA[1], "--", fs=9)
yc = Y + H / 2
for a, b in ((0, 1), (1, 2), (2, 3)):
    flecha(ax, (X[a] + W + 0.005, yc), (X[b] - 0.005, yc))
ax.text((X[1] + W + X[2]) / 2, yc + 0.035, "no", ha="center", fontsize=9.5, color=GRIS)
flecha(ax, (X[1] + W / 2, Y - 0.005), (X[1] + W / 2, 0.04 + H + 0.005))
ax.text(X[1] + W / 2 + 0.012, 0.42, "sí", fontsize=9.5, color=PALETA[3])
flecha(ax, (X[2] + W / 2 + 0.03, Y - 0.005), (X[2] + W / 2 + 0.03, 0.04 + H + 0.005))
ax.text(X[2] + W / 2 + 0.045, 0.42, "sin puntuación", fontsize=9.5, color=GRIS)
guardar(fig, "figuras/fig01_modelo_capas",
        alt="Diagrama de flujo del modelo propuesto: un CVE se comprueba primero contra KEV, y si está se remedia en el "
            "plazo de la BOD 26-04 según exposición e impacto; si no, se mira su percentil EPSS del día y después la exposición y ruta de ataque del activo; los "
            "CVE que aún no tienen puntuación EPSS pasan a una vigilancia diaria.")

# Figura 2: (a) qué pasó con las entradas de KEV de la ventana; (b) cobertura frente a carga
fig, (a1, a2) = plt.subplots(1, 2, figsize=(6.9, 3.2), gridspec_kw={"width_ratios": [1, 1.35]})
n_sin = r["ventana_sin_puntuacion_d0"]
n_pos = r["positivos_puntuados_en_d0"]
n_088 = r["politicas"]["epss>=0.088"]["verdaderos_positivos"]
partes = [("Sin puntuación\nEPSS en D0", n_sin, PALETA[1], TRAMAS[1]),
          ("Puntuadas, EPSS\n< 0,088", n_pos - n_088, PALETA[4], TRAMAS[2]),
          ("Puntuadas, EPSS\n≥ 0,088", n_088, PALETA[0], TRAMAS[0])]
base = 0
for nombre, v, c, t in partes:
    a1.bar([0], [v], bottom=base, color=c, hatch=t, edgecolor="white", width=0.55)
    a1.text(0.34, base + v / 2, f"{nombre}: {v}", va="center", fontsize=9)
    base += v
a1.set_xlim(-0.4, 1.6); a1.set_xticks([]); a1.set_ylabel("Entradas en KEV en la ventana")
a1.grid(axis="x", visible=False); a1.set_title("(a)", loc="left", fontsize=9.5)
etq = [k for k in r["politicas"]]
# los tres umbrales con cobertura y carga casi iguales se separan con líneas guía
DESPL = {"epss>=0.088": (16, -30), "epss>=0.1": (8, 16), "percentil>=0.95": (-74, -20), "epss>=0.5": (8, 10), "percentil>=0.99": (8, -16)}
for i, k in enumerate(etq):
    p = r["politicas"][k]
    es_pct = k.startswith("percentil")
    a2.scatter(p["carga"] * 100, p["cobertura"] * 100, marker=MARCADORES[1 if es_pct else 0],
               color=PALETA[2 if es_pct else 0], s=34, zorder=3, alpha=0.75, edgecolors="white", linewidths=0.8)
    txt = k.replace("epss>=", "p≥").replace("percentil>=", "pct≥").replace(".", ",")
    dx, dy = DESPL.get(k, (5, -3))
    a2.annotate(txt, (p["carga"] * 100, p["cobertura"] * 100), xytext=(dx, dy), textcoords="offset points", fontsize=9,
                arrowprops=dict(arrowstyle="-", lw=0.5, color=GRIS) if k in DESPL else None)
a2.set_xscale("log"); from matplotlib.ticker import FuncFormatter; a2.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}".replace(".", ","))); a2.set_xlabel("Carga: % de CVE marcados (escala log)")
a2.set_ylabel("Cobertura de las puntuadas (%)"); a2.set_ylim(0, 65)
a2.set_title("(b)", loc="left", fontsize=9.5)
guardar(fig, "figuras/fig02_cobertura_carga", fuentes=[RES],
        alt="Panel a: barra apilada de las entradas en KEV de la ventana; la mayoría no tenía puntuación EPSS en D0, "
            "y de las puntuadas solo una parte superaba 0,088. Panel b: dispersión de cobertura frente a carga "
            "para cada umbral de probabilidad y de percentil, con la carga en escala logarítmica.")
