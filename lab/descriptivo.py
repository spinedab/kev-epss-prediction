#!/usr/local/bin/python3
"""Comprobaciones descriptivas POSTERIORES al preregistro (adendas 1, 1b, 1c y 1d de PREREGISTRO.md), pedidas por
las rondas 1, 2, 3 y 5 de verificación. No cambian evaluar.py ni sus cifras: añaden recuentos exactos y porcentajes
calculados desde los recuentos (sin doble redondeo). Escribe resultados/descriptivo.json."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluar as E  # noqa: E402

kev = json.loads((E.DATOS / "known_exploited_vulnerabilities.json").read_text())
fecha_cat = kev["dateReleased"][:10]
ent = {v["cveID"]: v["dateAdded"] for v in kev["vulnerabilities"]}
en_d0 = {c for c, d in ent.items() if d <= E.D0}
ventana = {c for c, d in ent.items() if E.D0 < d <= fecha_cat}
_, e0 = E.leer_epss(f"epss_scores-{E.D0}.csv.gz")
_, e1 = E.leer_epss("epss_scores-current.csv.gz")
pob = set(e0) - en_d0
pos = ventana & pob
sin = ventana - set(e0)
marc = lambda f: {c for c in pob if f(e0[c])}
p088, p01, pc95, pc90 = marc(lambda x: x[0] >= 0.088), marc(lambda x: x[0] >= 0.1), marc(lambda x: x[1] >= 0.95), marc(lambda x: x[1] >= 0.90)
pct = lambda a, b: round(100 * a / b, 1)


def wilson(k, n, z=1.959964):
    c = (k + z * z / 2) / (n + z * z)
    m = z * (k * (n - k) / n + z * z / 4) ** 0.5 / (n + z * z)
    return [round(100 * (c - m), 1), round(100 * (c + m), 1)]


politicas = {"epss>=0.01": lambda x: x[0] >= 0.01, "epss>=0.088": lambda x: x[0] >= 0.088, "epss>=0.1": lambda x: x[0] >= 0.1,
             "epss>=0.5": lambda x: x[0] >= 0.5, "percentil>=0.9": lambda x: x[1] >= 0.90,
             "percentil>=0.95": lambda x: x[1] >= 0.95, "percentil>=0.99": lambda x: x[1] >= 0.99}
por_politica = {}
for k, f in politicas.items():
    m = marc(f)
    vp = len(m & pos)
    por_politica[k] = {"ic95_cobertura_wilson_pct": wilson(vp, len(pos)),
                       "cobertura_pct": pct(vp, len(pos)), "carga_pct": pct(len(m), len(pob)),
                       "eficiencia_pct": round(100 * vp / len(m), 2),
                       "mejora_sobre_azar": round((vp / len(pos)) / (len(m) / len(pob)), 1)}
res = {
    "por_politica": por_politica,
    "positivos_bajo_percentil_090_en_d0": sum(e0[c][1] < 0.90 for c in pos),
    "positivos_total": len(pos),
    "indice_cuartil_inferior_1_based": len(pos) // 4 + 1,
    "ventana_sin_puntuacion_tampoco_hoy": len([c for c in sin if c not in e1]),
    "sin_puntuacion_con_id_2021": sum(c.split("-")[1] == "2021" for c in sin),
    "positivos_p088_sobre_ventana": len(p088 & pos),
    "diferencia_marcados_p088_menos_p01": len(p088) - len(p01),
    "cve_2026_puntuados_en_d0": sum(c.split("-")[1] == "2026" for c in e0),
    "sin_puntuacion_con_id_2026": sum(c.split("-")[1] == "2026" for c in sin),
    "sin_puntuacion_total": len(sin),
    "entradas_con_dateAdded_igual_a_D0": sum(d == E.D0 for d in ent.values()),
    "ventana_con_puntuacion_actual": len([c for c in ventana if c in e1]),
    "pct095_subconjunto_de_p088": pc95 <= p088,
    "p01_subconjunto_de_pct095": p01 <= pc95,
    "mismos_positivos_p088_p01_pct095": (p088 & pos) == (p01 & pos) == (pc95 & pos),
    "porcentajes_desde_recuentos": {
        "sin_puntuacion_pct": pct(len(sin), len(ventana)),
        "p088_cobertura_pct": pct(len(p088 & pos), len(pos)), "p088_carga_pct": pct(len(p088), len(pob)),
        "pct090_cobertura_pct": pct(len(pc90 & pos), len(pos)), "pct090_carga_pct": pct(len(pc90), len(pob)),
        "pct095_carga_pct": pct(len(pc95), len(pob)), "p01_carga_pct": pct(len(p01), len(pob)),
    },
}
(E.RES / "descriptivo.json").write_text(json.dumps(res, ensure_ascii=False, indent=1))
print(json.dumps(res, ensure_ascii=False, indent=1))
