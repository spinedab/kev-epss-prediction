# Vulnerability prioritization with CISA KEV and EPSS v5

**ES:** Laboratorio y whitepaper. Se congela EPSS v5 el 2026-07-01 y se mide qué parte de lo que CISA añadió a KEV en los cinco meses siguientes ya estaba marcado, y con qué carga de trabajo. Solo usa datos públicos y corre en local.

**EN:** Lab and whitepaper. EPSS v5 is frozen on 2026-07-01 to measure how much of what CISA later added to KEV was already flagged, and at what workload. It uses public data only and runs locally.

> Status: **preprint v1.0.0, not peer reviewed** · DOI [10.5281/zenodo.24794701](https://doi.org/10.5281/zenodo.24794701).

| Path | What it is |
|---|---|
| `lab/evaluar.py` | Reproduces every number in the paper (hash registered in `lab/PREREGISTRO.md`). Writes `lab/resultados/resultados.json`. |
| `lab/datos/` | KEV catalogue 2026.11.27 and EPSS snapshots 2026-07-01 / 2026-11-29 (model v2026.06.15), with `SHA256SUMS`. |
| `figuras/generar_figuras.py` | Builds both figures from the results file. |
| `manuscrito/` | The paper: body in Spanish, abstract in English. |
| `FUENTES-VERIFICADAS.md` | Third-party claims checked against primary sources. |

```bash
python3 lab/evaluar.py && python3 figuras/generar_figuras.py
```

## Data sources

- **CISA KEV:** feeds from cisa.gov.
- **EPSS:** FIRST / Empirical Security, free data; FIRST requests attribution when EPSS data is used. EPSS data: FIRST, https://www.first.org/epss/.

## Licence

Code is MIT and text is CC BY 4.0 (see `LICENSE`). Third-party data keeps its original terms.
