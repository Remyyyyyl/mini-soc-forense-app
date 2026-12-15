---
version: 1
slug: "src-minisoc-web-app-py"
primary_target: "src/minisoc/web/app.py"
related_targets: []
---

# Superficie: aplicación web Mini-SOC Forense

## Scope

Aplicación Operate completa: login, lista de casos, panel del caso, evidencia, explorador de eventos, hallazgos con triage y notas, copiloto IA local y reportes.

## Mode

Operate.

## Audience & job

Analista forense local que debe verificar integridad, entender cadenas de eventos, revisar hallazgos con su línea fuente, anotar y exportar un informe defendible. El lector solo consulta; el admin gestiona usuarios por CLI.

## Proof

Datos reales del caso: sellos de verificación, hashes truncados, líneas de log con offset, reglas versionadas y citas validadas. Los fixtures son sintéticos y se etiquetan como tales en la demo.

## Constraints

Español; sin CDNs; cookie HttpOnly; sin emojis; escapar todo contenido de logs; foco visible; contraste AA; responsive hasta 390px; funciona sin IA.

## Direction contract

**THESIS:** Un expediente forense se lee como una columna estratigráfica: cada hallazgo es un estrato con profundidad, tiempo y origen, y la interfaz rechaza el panel oscuro genérico de tarjetas de métricas con neón.

**OWN-WORLD:** Paleta mineral fría: pizarra profunda #172420 en rail y cabecera, papel calcáreo frío #e8ebe4 de fondo, tinta #13201c; estratos semánticos óxido #a33a22 (crítico), ocre #b36d18 (alto), verde azulado #2c6b63 (medio), musgo #5c7a58 (bajo) y azul de referencia #245b82 para enlaces y selección. Tipografía Bitter para títulos y cifras, Atkinson Hyperlegible para UI y texto, mono del sistema solo en logs y hashes. Retícula y filetes finos visibles; controles web estándar (botones, inputs, selects, tabs, tablas) sin disfraz de terminal.

**STORY:** El analista entiende en un vistazo qué evidencia existe, si la integridad se verificó, qué cadenas de eventos son sospechosas y qué línea exacta las respalda; luego triagea, anota, pregunta al copiloto y exporta con confianza.

**FIRST VIEWPORT:** Shell con rail lateral oscuro (marca, casos, navegación del caso, usuario y cerrar sesión). Cabecera del caso con título, sello de integridad y acciones (Verificar, Exportar). El cuerpo abre con el perfil estratigráfico del caso: franja horizontal de eventos por fuente con bandas de óxido para hallazgos críticos; a la derecha, el registro de hallazgos priorizado en tabla densa; debajo, evidencia y línea temporal. En caso vacío, la carga de evidencia es la acción central.

**FORM:** Código (Operate, code-led), posición 4 de mi lista propia; seed:25cf3f9e4cafc5e3.

**FINISH:** "unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance"

## Challenger verdicts

- Split-flap concourse: declined (lost both axes as a screen model; borrowed its crisp row-state change discipline as a sober highlight).
- Yellow wayfinding: declined (wayfinding metaphor would fight dense data).
- Labanotation: declined (too abstract for rapid triage; borrowed vertical time reading into the strata strip).
- Streaming catalog wall: declined (poster-wall salience is wrong for evidence).
- Wouw Crouwel grid specimen: declined (poster typography would fight readability; raised the visible structural grid for data and tabular numerals).
- Emigre bitmap specimen: declined (low-res aesthetic hurts log legibility).
