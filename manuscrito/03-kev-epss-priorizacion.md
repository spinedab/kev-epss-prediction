---
title: "Lo que una instantánea de EPSS no ve venir: valor predictivo de EPSS v5 para las entradas futuras en CISA KEV, medido con datos públicos, y un modelo de priorización por capas"
author: "Santiago Pineda Botero"
orcid: "0009-0008-6116-3723"
version: "1.0.0"
date: "2026-12-03"
license: "Texto CC BY 4.0; código MIT; los datos de CISA y FIRST conservan sus condiciones"
lang: es
doi: "10.5281/zenodo.24794701"
repositorio: "https://github.com/spinedab/kev-epss-prediction"
---

**Estado:** preprint v1.0.0, no revisado por pares. Mismo contenido que el borrador v0.1.1. Las cifras del documento salen de dos scripts y se reproducen con un comando a partir de los ficheros públicos de `lab/datos/`:
- `lab/evaluar.py`, preregistrado antes de ejecutarlo (`lab/PREREGISTRO.md`);
- `lab/descriptivo.py`, con los análisis posteriores, declarados como no preregistrados (adenda 1).

## Abstract

Vulnerability teams increasingly combine the CISA Known Exploited Vulnerabilities (KEV) catalogue with the Exploit Prediction Scoring System (EPSS). CISA's Binding Operational Directive 26-04 (June 2026) ties the remediation deadlines of federal civilian agencies, from 180 days after issuance, to KEV status, exposure, automatability and technical impact. A published study reports 85.6 % coverage when filtering by KEV or EPSS ≥ 0.088 before CVSS. That study used EPSS v3.0, 90 exploited vulnerabilities and KEV inside the filter, so its design is not comparable with the forward-looking question asked here. Of the CVEs that CISA will add to KEV in the coming months, how many does an EPSS snapshot taken today already flag, and at what workload? We froze the public EPSS v5 scores of 1 July 2026 and observed the 177 CVEs added to KEV up to 27 November 2026, with a preregistered analysis of public files; the confidence intervals and the comparison with random selection below are post hoc. 131 of the 177 additions (74.0 %) had no EPSS score on 1 July; 130 of them carry a 2026 identifier, although publication dates were not checked. Among the 46 scored additions, the 0.088 threshold flagged 14 (30.4 %; 95 % CI 19.1–44.8 %) while marking 5.1 % of the 343,221 scored CVEs not yet in KEV, about 5.9 times what random selection of the same size would catch. A 90th-percentile cut flagged 19 (41.3 %) at 9.6 % workload. All evaluated cut-offs except EPSS ≥ 0.01 flag more additions than random selection of the same size beyond the 95 % CI (for 0.01 the difference is indistinguishable from chance), with wide uncertainty, but most of what entered KEV had no score when the snapshot was frozen. We therefore propose a layered model: KEV first, the EPSS percentile of the day second, asset exposure third, and a daily watch for CVEs without a score. The daily EPSS score on the eve of each KEV addition was not evaluated.

## Resumen ejecutivo

- **Pregunta.** Si un equipo prioriza con una instantánea de EPSS, ¿qué parte de lo que CISA añadirá a KEV en los meses siguientes ya tiene marcado?
- **Cómo se midió.** Se congeló EPSS v5 el 1 de julio de 2026 y se observaron las 177 entradas en KEV hasta el 27 de noviembre. El análisis principal estaba preregistrado y solo usa datos públicos. Los intervalos de confianza y la comparación con el azar son posteriores.
- **Resultado principal.** 131 de las 177 entradas (74,0 %) no tenían puntuación EPSS el 1 de julio. 130 de ellas llevan un identificador de 2026, pero no se comprobaron sus fechas de publicación.
- **Entre las 46 que sí estaban puntuadas:**
  - con el umbral 0,088, EPSS marcó 14 (30,4 %; IC 95 %: 19,1–44,8 %) y obligaba a revisar el 5,1 % de los CVE, unas 5,9 veces más de lo que marcaría el azar;
  - con el percentil 90, marcó 19 (41,3 %) con una carga del 9,6 %.
- **Lectura.** Los umbrales evaluados, salvo 0,01, marcan más entradas que el azar con la misma carga, también según el intervalo de confianza (con 0,01 la diferencia no se distingue del azar), con incertidumbre amplia (46 positivos). Pero una instantánea de hace meses no puede marcar la mayor parte de lo que entra en KEV, porque esas entradas no tenían puntuación en la fecha de corte. Este trabajo no mide el EPSS del día anterior a cada entrada.
- **Propuesta.** Un modelo por capas: KEV, percentil EPSS del día, exposición y ruta de ataque del activo, y una vigilancia diaria de los CVE sin puntuación.

## 1. Planteamiento del problema

Se publican muchos más CVE de los que un equipo puede parchear. La puntuación de gravedad CVSS mide el impacto técnico, no la probabilidad de explotación. Por eso los equipos combinan dos señales públicas:

- **KEV.** El catálogo de CISA de vulnerabilidades con explotación confirmada [1].
- **EPSS.** La probabilidad estimada de que se observe actividad de explotación de un CVE en los 30 días siguientes [4].

La urgencia ha crecido. M-Trends 2026 informa de un tiempo medio de explotación de −7 días: en promedio, la explotación precede al parche. El texto consultado no define el indicador ni la muestra [8]. Microsoft, al analizar el tiempo entre la publicación de un CVE y su entrada en KEV, informa de que para los CVE de 2026 hasta septiembre ese tiempo baja a 20 días de media, con una mediana de 3 días desde la publicación [7]. Es un tiempo hasta la entrada en el catálogo, no hasta la explotación.

En junio de 2026, la Binding Operational Directive 26-04 de CISA sustituyó los plazos fijos de la BOD 22-01 por una tabla basada en riesgo [2], [3]. Los casos más graves deben remediarse en 3 días naturales. La directiva obliga a las agencias civiles federales del poder ejecutivo de EE. UU., y la tabla se aplica a los 180 días de su emisión [3].

Un operador que prioriza hoy no conoce el futuro. Necesita saber cuánto de lo que va a entrar en KEV le señala ya su señal predictiva.

## 2. Estado del arte

**KEV.**
- CISA publica el catálogo en JSON (`/sites/default/files/feeds/`) y CSV (`/sites/default/files/csv/`), con un esquema JSON [1].
- Cada entrada lleva su fecha de inclusión (`dateAdded`) y su plazo (`dueDate`). De forma opcional indica si se usó en campañas de ransomware (`knownRansomwareCampaignUse`) y si requiere triaje forense según la BOD 26-04 (`forensicTriage`).
- La BOD 22-01 creó el catálogo en noviembre de 2021. Fijaba dos semanas de plazo, o seis meses para CVE anteriores a 2021 [2].

**BOD 26-04.**
- La BOD 26-04 (10 de junio de 2026) revoca las BOD 19-02 y 22-01. CISA sigue manteniendo el catálogo [3].
- La tabla de la directiva combina cuatro factores: exposición del activo, presencia en KEV, automatizabilidad del exploit e impacto técnico.
- El resultado es un plazo de 3 días (con triaje forense en los casos más graves), de 14 o 60 días, o «hasta la siguiente actualización del sistema».
- Según la propia directiva, la tabla se inspira en el marco SSVC de CISA [3], [10]. SSVC tiene cuatro resultados: Track, Track*, Attend y Act. Los Act se remedian lo antes posible.

**EPSS.**
- FIRST publica cada día una probabilidad entre 0 y 1 y un percentil para cada CVE [4], [5].
- El percentil sitúa cada puntuación respecto de todos los CVE puntuados [5].
- Los datos son gratuitos y no exigen registro; FIRST pide atribución [5].
- La v4 (v2025.03.14) se publica desde el 17-03-2025 y la v5 (v2026.06.15) desde el 15-06-2026 [4]. En la lectura de este trabajo, es esperable que cada versión del modelo cambie la escala de las puntuaciones; este trabajo no lo mide.

**Combinaciones evaluadas.** Shimizu y Hashimoto proponen filtrar primero por KEV o EPSS ≥ 0,088 y después por CVSS ≥ 7,0 [6]. Su diseño:

- 28.377 CVE publicados entre abril de 2022 y abril de 2023;
- EPSS v3.0, con la instantánea del 30-abr-2023;
- 90 vulnerabilidades explotadas, tomadas de informes de fabricantes.

Sus resultados: la eficiencia pasa del 0,5 % (solo CVSS) al 9,1 %, con una cobertura del 85,6 % y una carga urgente aproximadamente un 95 % menor. El resumen de la versión publicada en IEEE atribuye al umbral EPSS ≥ 0,088 por sí solo una reducción de carga del 96,9 %, con una tasa de verdaderos positivos del 48,89 %, y mantiene una reducción de aproximadamente el 95 % para el marco completo. Las cifras se usan con las definiciones de cobertura y eficiencia del propio artículo.

En [6], la puntuación EPSS y el estado KEV se toman en la misma fecha final del periodo. Además, el umbral se fijó sobre los mismos datos. Por eso no mide anticipación. Estos datos proceden del preprint v3 de [6], salvo el 96,9 % y el 48,89 %, que son del resumen de IEEE.

**Contexto del activo.** Microsoft Defender for Cloud ofrece análisis de rutas de ataque y priorización de recomendaciones por riesgo [9]. Ambas funciones requieren el plan de pago Defender CSPM; el plan gratuito, Foundational CSPM, no las incluye [11].

## 3. Metodología

### 3.1 Datos

Todos los datos son públicos. Están en `lab/datos/` con sus huellas SHA-256 (`SHA256SUMS`):

- **Catálogo KEV:** versión 2026.11.27, con 1.808 entradas, descargado del feed oficial de CISA [1].
- **Dos instantáneas EPSS de FIRST [4]**, descargadas de https://epss.empiricalsecurity.com/, el alojamiento que indica [4]:
  - la del 2026-07-01 (D0);
  - la del 2026-11-29.

  Ambas declaran el modelo `v2026.06.15` (v5). El script se detiene si las versiones no coinciden.

### 3.2 Diseño

El diseño es una validación hacia delante. Se congela EPSS en D0 = 2026-07-01 y se observan las entradas en KEV entre el 2 de julio y el 27 de noviembre de 2026, la fecha del catálogo.

- **Población:** los CVE con puntuación en D0 que no estaban ya en KEV en D0. Una entrada con `dateAdded` igual a D0 cuenta como ya presente en KEV; hay un caso así.
- **Positivo:** un CVE de la población que entra en KEV en la ventana.
- **Entradas sin puntuación:** las entradas de la ventana que no tenían puntuación en D0 se cuentan aparte. Ninguna política basada en EPSS puede marcarlas.

### 3.3 Políticas y medidas

Se evaluaron siete políticas, todas sobre la puntuación de D0:

- **Umbrales de probabilidad:** 0,01, 0,088, 0,1 y 0,5. El 0,088 es el umbral de [6], calibrado con EPSS v3.0. Aquí se aplica a la probabilidad de v5 solo como referencia; este trabajo no comprueba si conserva su significado en v5.
- **Umbrales de percentil:** 0,90, 0,95 y 0,99.

Para cada política se calcula:

- **Cobertura:** positivos marcados / positivos.
- **Eficiencia:** positivos marcados / marcados.
- **Carga:** marcados / población.

**Análisis posteriores, no preregistrados** (`lab/descriptivo.py`):
- intervalos de Wilson al 95 % de la cobertura;
- la mejora sobre el azar (cobertura / carga);
- el anidamiento de las políticas;
- el cruce de las entradas sin puntuación por año del identificador CVE. El año del identificador no es la fecha de publicación;
- recuentos pedidos por la ronda 3 (adenda 1b): la diferencia de tamaño entre los conjuntos anidados, la entrada sin puntuación de 2021 y los positivos marcados sobre el total de la ventana;
- recálculo desde los recuentos de la cobertura, la carga y la eficiencia de cada política, y el índice del cuartil (adenda 1c).

### 3.4 Preregistro

El script `lab/evaluar.py` quedó fijado con su huella SHA-256 en `lab/PREREGISTRO.md` antes de ejecutarlo. Hasta entonces solo se habían mirado tres cosas: el número de entradas KEV por año, las cabeceras de los ficheros EPSS y la versión del modelo. Los análisis de las adendas 1, 1b y 1c los pidieron los verificadores después de ver los resultados.

## 4. Modelo de priorización por capas

La Figura 1 resume el modelo que se propone a partir de los resultados. Tiene cuatro capas:

1. **KEV primero.** Un CVE en KEV tiene explotación confirmada. La BOD 26-04 fija su plazo según la exposición y el impacto [3].
2. **Percentil EPSS del día.** Ordena el resto del inventario. En la lectura de este trabajo, el percentil debería verse menos afectado que la probabilidad por los cambios de escala entre versiones, porque es un rango relativo sobre todos los CVE puntuados [5]. Este trabajo no lo comprueba, porque usa una sola versión.
3. **Exposición y ruta de ataque del activo.** Distingue entre lo expuesto a Internet y lo interno, y entre lo que da control total y lo que no; son los mismos factores que la BOD 26-04 [3]. En Azure, esta capa puede apoyarse en Defender CSPM [9]. Sin ese plan, sale del inventario propio.
4. **Vigilancia de los CVE sin puntuación.** En la lectura de este trabajo, un CVE reciente podría entrar en KEV antes de tener una puntuación útil; este trabajo no lo mide. Por eso se propone una revisión diaria propia, con avisos del fabricante, cambios del catálogo KEV e inventario propio.

![Diagrama de flujo del modelo propuesto: un CVE se comprueba primero contra KEV, y si está se remedia en el plazo de la BOD 26-04 según exposición e impacto; si no, se mira su percentil EPSS del día y después la exposición y ruta de ataque del activo; los CVE que aún no tienen puntuación EPSS pasan a una vigilancia diaria.](../figuras/fig01_modelo_capas.png)
**Figura 1.** Modelo de priorización por capas propuesto. Las capas 1 a 3 ordenan el inventario conocido; la capa 4 cubre lo que todavía no tiene puntuación. Fuente: elaboración propia a partir de los resultados de §5.

## 5. Resultados

### 5.1 Qué entró en KEV en la ventana

Entre el 2 de julio y el 27 de noviembre de 2026, CISA añadió 177 CVE al catálogo:

- **Sin puntuación en D0:** 131 de las 177 entradas en KEV (74,0 %).
  - 130 de ellas llevan un identificador de 2026, y 1 es de 2021.
  - 2 de las 131 seguían sin puntuación el 29 de noviembre.
  - Este trabajo no dispone de la fecha de publicación de cada CVE. En su lectura, la explicación más probable es que la mayoría se publicó después de D0, pero no se ha comprobado. Por eso no se afirma.
- **Puntuadas en D0:** 46. Son los positivos sobre los que se mide el valor predictivo.

La población puntuada y no incluida en KEV en D0 suma 343.221 CVE. La tasa base de entrada en KEV en la ventana es del 0,0134 %.

### 5.2 Cobertura y carga de cada política

**Tabla 1.** Resultados de cada política sobre los 46 positivos puntuados y los 343.221 CVE de la población. «Mejora» es la cobertura dividida por la carga: cuántas veces más positivos recoge la política que una selección al azar del mismo tamaño. El IC 95 % de Wilson y la mejora son análisis posteriores. Fuentes: `lab/resultados/resultados.json` y `lab/resultados/descriptivo.json`.

<!-- anchos: 22,13,10,11,14,10,9,11 -->
| Política (D0) | Marcados | Positivos marcados | Cobertura | IC 95 % | Eficiencia | Carga | Mejora |
|---|---|---|---|---|---|---|---|
| EPSS ≥ 0,01 | 141.559 | 25 | 54,3 % | 40,2–67,8 | 0,02 % | 41,2 % | 1,3 |
| EPSS ≥ 0,088 | 17.584 | 14 | 30,4 % | 19,1–44,8 | 0,08 % | 5,1 % | 5,9 |
| EPSS ≥ 0,1 | 15.902 | 14 | 30,4 % | 19,1–44,8 | 0,09 % | 4,6 % | 6,6 |
| EPSS ≥ 0,5 | 3.429 | 5 | 10,9 % | 4,7–23,0 | 0,15 % | 1,0 % | 10,9 |
| Percentil ≥ 0,90 | 33.105 | 19 | 41,3 % | 28,3–55,7 | 0,06 % | 9,6 % | 4,3 |
| Percentil ≥ 0,95 | 16.013 | 14 | 30,4 % | 19,1–44,8 | 0,09 % | 4,7 % | 6,5 |
| Percentil ≥ 0,99 | 2.668 | 4 | 8,7 % | 3,4–20,3 | 0,15 % | 0,8 % | 11,2 |

Seis de las siete políticas recogen más positivos que el azar, y lo siguen haciendo al tener en cuenta el intervalo de confianza: el límite inferior de su cobertura supera la carga. Con EPSS ≥ 0,01, la mejora (1,3) no se distingue del azar, porque el intervalo de su cobertura incluye la carga del 41,2 %. Con 46 positivos, los intervalos son amplios.

Las tres políticas centrales están anidadas: el conjunto de EPSS ≥ 0,1 está contenido en el del percentil ≥ 0,95, y este en el de EPSS ≥ 0,088. Las tres recogen exactamente los mismos 14 positivos. Contando también las 131 entradas sin puntuación, son 14 de las 177 entradas de la ventana.

La Figura 2 muestra las dos caras del resultado.

![Panel a: barra apilada de las entradas en KEV de la ventana; la mayoría no tenía puntuación EPSS en D0, y de las puntuadas solo una parte superaba 0,088. Panel b: dispersión de cobertura frente a carga para cada umbral de probabilidad y de percentil, con la carga en escala logarítmica.](../figuras/fig02_cobertura_carga.png)
**Figura 2.** (a) Destino de las 177 entradas en KEV de la ventana según su puntuación EPSS en D0. (b) Cobertura de los 46 positivos puntuados frente a la carga de cada política, con la carga en escala logarítmica. Los puntos de EPSS ≥ 0,088, EPSS ≥ 0,1 y percentil ≥ 0,95 casi coinciden. Fuente: `lab/resultados/resultados.json`.

### 5.3 Dónde estaban los positivos

En D0, la mediana del percentil EPSS de los 46 positivos puntuados fue 0,6636, y su mediana de probabilidad, 0,01292. El cuartil inferior fue 0,3811; es el 12.º de los 46 valores ordenados, no un cuantil interpolado. La mayoría de los positivos puntuados (27 de 46) estaban por debajo del percentil 90 en D0.

Como dato descriptivo, la mediana del percentil actual (29 de noviembre) es 0,9339. Se calcula sobre las 175 entradas de la ventana que ya tienen puntuación. Ese valor no demuestra capacidad predictiva: es posterior a la entrada en KEV. En la lectura de este trabajo, puede reflejar señales de explotación conocidas después de D0.

## 6. Discusión

**Dos preguntas distintas.** El resultado no contradice a [6]; responde a otra pregunta. Allí, KEV forma parte del filtro, EPSS es la v3.0 y la puntuación se toma en la misma fecha que la explotación. Aquí se pregunta qué anticipaba una instantánea anterior, sin KEV en el filtro.

En la lectura de este trabajo, las dos cifras son compatibles: los umbrales evaluados, salvo 0,01 (indistinguible del azar), ayudan a ordenar el inventario existente. Pero tres de cada cuatro entradas en KEV de la ventana no tenían puntuación en la fecha de corte, y ninguna política basada en esa instantánea podía marcarlas.

**Consecuencia operativa, como interpretación.** Una instantánea antigua no basta. Con una mediana de 3 días entre la publicación y la entrada en KEV para los CVE de 2026 que llegaron al catálogo [7], el cuello de botella se desplaza: lo decisivo es detectar en el mismo día los CVE nuevos que afectan al inventario propio y recalcular la priorización cada día.

Este trabajo no mide si el EPSS del día anterior a cada entrada en KEV la habría marcado. Esa medición es la que validaría la capa 2 del modelo.

**Percentil frente a probabilidad.** Los tres conjuntos anidados de §5.2 recogen los mismos 14 positivos y difieren, como mucho, en 1.682 CVE marcados (comprobación posterior). En opinión del autor, para fijar una política ante la dirección, el percentil es más fácil de explicar («revisamos el 5 % superior»).

**Eficiencia absoluta baja.** Incluso las políticas más estrictas tienen una eficiencia del 0,15 %, algo esperable con una tasa base del 0,0134 %. EPSS solo no puede decidir qué parchear en una flota real; hace falta la tercera capa, la exposición del activo.

## 7. Limitaciones

**Sobre los datos:**
- **KEV es una cota inferior de la explotación real** y tiene sesgo hacia los productos que usa la administración federal de EE. UU. Un CVE explotado que no llega a KEV cuenta aquí como negativo.
- **Una sola ventana de cinco meses y una sola versión del modelo (v5).** D0 cae 16 días después del inicio de la v5 [4]. No se mide la variabilidad entre ventanas ni entre versiones.
- **El percentil se calcula sobre todos los CVE puntuados,** incluidos los 1.631 que ya estaban en KEV y que este análisis excluye. Por eso la carga del percentil 95 es del 4,7 % y no del 5 %.
- **El año del identificador CVE es una aproximación;** no se dispone de las fechas de publicación.

**Sobre el diseño:**
- **No se evalúa la puntuación EPSS diaria** en la víspera de cada entrada en KEV, que es la política recomendada en §8.
- **El umbral 0,088 procede de EPSS v3.0** y se aplica sin recalibrar a la v5.
- **No se usan CVSS ni el contexto del activo.** La BOD 26-04 y Defender CSPM se describen, pero no se miden.
- **46 positivos:** los intervalos de confianza de la cobertura son amplios (Tabla 1).

**Sobre las fuentes:** las cifras de [6] proceden de su preprint v3, salvo el 96,9 % y el 48,89 %, que son del resumen de IEEE. El sentido de la mediana de [7] lo confirmaron dos verificaciones externas independientes, aunque se apoya en el contexto de la frase (ver `FUENTES-VERIFICADAS.md`).

## 8. Recomendaciones

1. **Tratar KEV como la primera capa** y aplicar los plazos de la tabla de la BOD 26-04 según exposición e impacto, aunque la organización no esté obligada por la directiva.
2. **Usar el percentil EPSS del día**, no una puntuación antigua. Al citar EPSS, fijar la versión del modelo.
3. **Añadir una vigilancia diaria de los CVE sin puntuación** que afecten al inventario propio: avisos del fabricante, cambios del catálogo KEV e inventario propio. Según estos datos, la mayor parte de lo que entró en KEV no tenía puntuación en una instantánea tomada meses antes. Este trabajo no mide cuántas entradas seguían sin puntuación el día de su entrada.
4. **Cruzar siempre con la exposición y la ruta de ataque del activo.** En Azure, Defender CSPM la calcula, pero es de pago. Sin ese plan, hace falta un inventario propio con la exposición a Internet.
5. **Medir la política propia con datos públicos.** Este laboratorio se reproduce en minutos y se puede repetir cada trimestre con otra fecha de corte, o con la víspera de cada entrada en KEV.

## Declaración de uso de IA

Este documento, el código del laboratorio y el análisis se elaboraron con asistencia sustancial de un sistema de IA (Claude, de Anthropic), bajo la dirección del autor. Agentes de IA independientes verificaron las fuentes contra su texto original y reprodujeron las cifras el 29-nov-2026. Todas las cifras propias del documento proceden de la ejecución de `lab/evaluar.py` y `lab/descriptivo.py` sobre los ficheros públicos de `lab/datos/`.

## Conflictos de interés y financiación

El autor declara no tener conflictos de interés. Este trabajo no recibió financiación.

## Referencias

[1] CISA, «Known Exploited Vulnerabilities Catalog», feeds JSON y CSV y esquema JSON (esquema actualizado el 9 feb. 2026; catálogo 2026.11.27, consultado el 29 nov. 2026). https://www.cisa.gov/known-exploited-vulnerabilities-catalog

[2] CISA, «BOD 22-01: Reducing the Significant Risk of Known Exploited Vulnerabilities», 3 nov. 2021, revocada por la BOD 26-04 (consultado el 29 nov. 2026). https://www.cisa.gov/news-events/directives/bod-22-01-reducing-significant-risk-known-exploited-vulnerabilities

[3] CISA, «BOD 26-04: Prioritizing Security Updates Based on Risk», 10 jun. 2026 (consultado el 29 nov. 2026). https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk

[4] FIRST, «EPSS Data and Statistics», versiones del modelo y ficheros diarios (consultado el 29 nov. 2026). https://www.first.org/epss/data

[5] FIRST, «EPSS FAQ» (consultado el 29 nov. 2026). https://www.first.org/epss/faq

[6] N. Shimizu y M. Hashimoto, «Vulnerability Management Chaining: An Integrated Framework for Efficient Cybersecurity Risk Prioritization», IEEE Access, vol. 14, pp. 31407-31424, 2026. https://doi.org/10.1109/ACCESS.2026.3665768. Cifras tomadas del preprint arXiv:2506.01220v3 (10 jul. 2025, https://arxiv.org/abs/2506.01220v3), salvo el 96,9 % y el 48,89 %, que son del resumen de IEEE

[7] Y. Tsarfaty y O. Begam (Microsoft Security Research), «What exploited vulnerabilities have in common: A data-driven analysis of real-world attacks», Microsoft Security Blog, 2 nov. 2026 (consultado el 29 nov. 2026). https://www.microsoft.com/en-us/security/blog/2026/11/02/exploited-vulnerabilities-common-data-driven-analysis-real-world-attacks/

[8] J. Kutscher, «M-Trends 2026», Google Cloud Threat Intelligence, 23 mar. 2026 (consultado el 29 nov. 2026). https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026

[9] Microsoft Learn, documentación de Microsoft Defender for Cloud sobre el análisis de rutas de ataque, ms.date 19 may. 2026 (consultado el 29 nov. 2026). https://learn.microsoft.com/azure/defender-for-cloud/concept-attack-path

[10] CISA, «Stakeholder-Specific Vulnerability Categorization Guide», nov. 2022 (consultado el 29 nov. 2026). https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf

[11] Microsoft Learn, documentación de Microsoft Defender for Cloud sobre los planes de gestión de la postura de seguridad (CSPM), ms.date 11 sep. 2026 (consultado el 29 nov. 2026). https://learn.microsoft.com/azure/defender-for-cloud/concept-cloud-security-posture-management
