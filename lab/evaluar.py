#!/usr/local/bin/python3
"""Valor predictivo de EPSS v5 para las entradas futuras en CISA KEV (whitepaper 03).

Diseño preregistrado (PREREGISTRO.md): se congela EPSS en D0 = 2026-07-01 y se observa qué CVE
entran en KEV después de D0 (dateAdded > D0, hasta la fecha del catálogo descargado).
Solo se usan ficheros públicos de lab/datos/ con huella en SHA256SUMS.

Población evaluada: CVE con puntuación EPSS en D0 que NO estaban ya en KEV en D0.
Positivo: CVE que entra en KEV en la ventana (D0, fecha_catalogo].

Políticas (todas sobre la puntuación de D0):
  - umbral de probabilidad EPSS >= 0.088 (umbral usado por un estudio publicado; ver manuscrito)
  - umbrales de probabilidad 0.01, 0.1, 0.5
  - percentil >= 0.90, 0.95, 0.99
Métricas por política: marcadas, verdaderos positivos, cobertura (recall),
eficiencia (precision) y carga (marcadas / población).
Además: cuántas entradas de la ventana no tenían puntuación en D0 (CVE posteriores o no puntuados)
y distribución del año del identificador CVE (aproximación; no es la fecha de publicación).
"""
import csv
import gzip
import hashlib
import io
import json
import statistics
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATOS = BASE / "datos"
RES = BASE / "resultados"
D0 = "2026-07-01"
UMBRALES_P = [0.01, 0.088, 0.1, 0.5]
UMBRALES_PCT = [0.90, 0.95, 0.99]


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def comprobar_huellas():
    for linea in (DATOS / "SHA256SUMS").read_text().splitlines():
        h, nombre = linea.split(maxsplit=1)
        if sha(DATOS / nombre) != h:
            sys.exit(f"Huella distinta: {nombre}")


def leer_epss(nombre):
    with gzip.open(DATOS / nombre, "rt") as f:
        cab = f.readline().strip().lstrip("#")
        meta = dict(x.split(":", 1) for x in cab.split(","))
        filas = {r["cve"]: (float(r["epss"]), float(r["percentile"])) for r in csv.DictReader(f)}
    return meta, filas


def metricas(marcadas, positivos, poblacion):
    vp = len(marcadas & positivos)
    return {"marcadas": len(marcadas), "verdaderos_positivos": vp,
            "cobertura": round(vp / len(positivos), 4) if positivos else None,
            "eficiencia": round(vp / len(marcadas), 4) if marcadas else None,
            "carga": round(len(marcadas) / poblacion, 4)}


def main():
    comprobar_huellas()
    kev = json.loads((DATOS / "known_exploited_vulnerabilities.json").read_text())
    fecha_cat = kev["dateReleased"][:10]
    entradas = {v["cveID"]: v["dateAdded"] for v in kev["vulnerabilities"]}
    en_kev_d0 = {c for c, d in entradas.items() if d <= D0}
    ventana = {c for c, d in entradas.items() if D0 < d <= fecha_cat}

    meta0, e0 = leer_epss(f"epss_scores-{D0}.csv.gz")
    meta1, e1 = leer_epss("epss_scores-current.csv.gz")
    if meta0["model_version"] != meta1["model_version"]:
        sys.exit("Las dos instantáneas EPSS usan modelos distintos")

    poblacion = set(e0) - en_kev_d0
    positivos = ventana & poblacion
    sin_puntuacion_d0 = ventana - set(e0)

    politicas = {}
    for u in UMBRALES_P:
        politicas[f"epss>={u}"] = metricas({c for c in poblacion if e0[c][0] >= u}, positivos, len(poblacion))
    for u in UMBRALES_PCT:
        politicas[f"percentil>={u}"] = metricas({c for c in poblacion if e0[c][1] >= u}, positivos, len(poblacion))

    pct_pos = sorted(e0[c][1] for c in positivos)
    p_pos = sorted(e0[c][0] for c in positivos)
    anio = {}
    for c in ventana:
        a = c.split("-")[1]
        anio[a] = anio.get(a, 0) + 1
    ahora = [e1[c][1] for c in ventana if c in e1]

    res = {
        "d0": D0, "fecha_catalogo_kev": fecha_cat, "kev_catalog_version": kev["catalogVersion"],
        "epss_modelo": meta0["model_version"], "epss_fecha_d0": meta0["score_date"],
        "epss_fecha_actual": meta1["score_date"],
        "kev_total": len(entradas), "kev_en_d0": len(en_kev_d0), "kev_ventana": len(ventana),
        "poblacion_puntuada_no_kev": len(poblacion), "positivos_puntuados_en_d0": len(positivos),
        "ventana_sin_puntuacion_d0": len(sin_puntuacion_d0),
        "tasa_base": round(len(positivos) / len(poblacion), 6),
        "politicas": politicas,
        "positivos_percentil_d0": {"mediana": round(statistics.median(pct_pos), 4),
                                    "p25": round(pct_pos[len(pct_pos) // 4], 4),
                                    "min": round(pct_pos[0], 4)} if pct_pos else None,
        "positivos_epss_d0_mediana": round(statistics.median(p_pos), 5) if p_pos else None,
        "ventana_por_anio_id_cve": dict(sorted(anio.items())),
        "ventana_percentil_actual_mediana_descriptivo": round(statistics.median(ahora), 4) if ahora else None,
        "huellas": {"evaluar.py": sha(__file__),
                    **{l.split(maxsplit=1)[1]: l.split()[0] for l in (DATOS / "SHA256SUMS").read_text().splitlines()}},
    }
    RES.mkdir(exist_ok=True)
    (RES / "resultados.json").write_text(json.dumps(res, ensure_ascii=False, indent=1))
    print(json.dumps(res, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
