# Preregistro: whitepaper 03 (priorización con KEV y EPSS)

Fecha: 2026-11-29, antes de ejecutar el análisis.

Hasta este momento solo se ha mirado lo siguiente: número de entradas KEV por año, cabeceras EPSS y modelo v2026.06.15 en ambas instantáneas.

**Instrumento:** `lab/evaluar.py`, SHA-256 `c1fd18946c571cf5dc9b1d05da91dc857d273fb9655ea86f3c1f7c97d7b65be5`.

**Datos:** `lab/datos/SHA256SUMS`. Proceden de:
- feeds oficiales de CISA (catálogo 2026.11.27);
- epss.empiricalsecurity.com, instantáneas del 2026-07-01 y del 2026-11-29.

**Pregunta:** ¿Cuánto de lo que entró en KEV entre el 2026-07-02 y el 2026-11-27 ya marcaba EPSS v5 el 2026-07-01, y a qué carga de trabajo?

**Políticas y métricas:** fijadas en el docstring de `evaluar.py`.
- Políticas: umbrales de probabilidad 0.01, 0.088, 0.1 y 0.5; percentiles 0.90, 0.95 y 0.99.
- Métricas: cobertura, eficiencia y carga.

**Análisis secundarios, solo descriptivos:**
- entradas de la ventana sin puntuación en D0;
- año del identificador CVE;
- percentil actual. Está contaminado: EPSS se reentrena con señales de explotación posteriores, así que no se usa como evidencia predictiva.

**Limitaciones previstas:**
- KEV es una cota inferior de la explotación real y tiene sesgo hacia productos usados por el gobierno de EE. UU.
- Hay una sola ventana temporal.
- No se usan CVSS ni el contexto del activo; la BOD 26-04 y Defender CSPM solo se describen.

**Cambios:** cualquier cambio en el instrumento después de ver los resultados se declara aquí, como adenda, con su motivo.

## Adenda 1 (2026-11-29): análisis descriptivos posteriores

Estos análisis los pidieron las rondas 1 y 2 de verificación, después de ver los resultados. **No están preregistrados.** El manuscrito los presenta como tales.

**Instrumento:** `lab/descriptivo.py`, SHA-256 `74065e6530ba502facc1069fe675d123c7b8d1a7866e231f1a7e48a6824b5719`. Importa `evaluar.py` sin modificarlo.

**Qué añade:**
- intervalos de Wilson al 95 % para la cobertura;
- mejora sobre el azar (cobertura / carga);
- porcentajes calculados desde los recuentos, para evitar el doble redondeo;
- anidamiento de las políticas;
- cruce por año del identificador de las entradas sin puntuación;
- recuento de la frontera D0;
- positivos bajo el percentil 90.

## Adenda 1b (2026-11-29)

La ronda 3 pidió tres recuentos más, y `lab/descriptivo.py` los añade:
- entradas sin puntuación con identificador de 2021;
- positivos marcados con EPSS ≥ 0,088;
- diferencia de tamaño entre los conjuntos anidados.

**Nueva huella de `lab/descriptivo.py`:** `17afda1fffa0f1b1bfc8fc2e678fbf4b36b3e0c6cb793fe30a4962b4458b1114`. Sustituye a la anterior.

Los valores ya publicados no cambian.

## Adenda 1c (2026-11-29)

A petición de la ronda 5, `lab/descriptivo.py` añade dos cosas: la cobertura, la carga y la eficiencia de cada política, calculadas desde los recuentos, y el índice del cuartil.

**Nueva huella:** `f426bd99a4c205cb93a29280af40ce0155803d35edbda54c172ce9fe4df214f7`. Sustituye a la de la adenda 1b.

Los valores publicados no cambian.

## Adenda 1d (2026-11-29)

El docstring de `lab/descriptivo.py` se corrige para que cite las adendas y las rondas que corresponden. El cálculo no cambia.

**Nueva huella:** `07376bd08cc86f72364316df1857be480c1d5fd2d4b827adb9c0761aed5e2034`. Sustituye a la de la adenda 1c.
