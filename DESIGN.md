---
name: Mini-SOC Forense
description: Expediente forense local para logs Linux con evidencia verificable y citas hasta la línea exacta.
colors:
  slate-rail: "#172420"
  slate-rail-raised: "#21332c"
  stone-paper: "#e8ebe4"
  stone-surface: "#f5f6f1"
  stone-inset: "#ecefe7"
  ink: "#13201c"
  ink-soft: "#2d3d36"
  ink-muted: "#4d5c55"
  line: "#c4cbc0"
  line-strong: "#99a49a"
  stratum-critical: "#a33a22"
  stratum-high: "#b36d18"
  stratum-medium: "#2c6b63"
  stratum-low: "#5c7a58"
  reference-blue: "#1d587a"
  reference-blue-strong: "#14445f"
  critical-tint: "#f0d8d0"
  high-tint: "#f2e2c7"
  medium-tint: "#d6e5e1"
  low-tint: "#dde7d9"
typography:
  display:
    fontFamily: "Bitter, Georgia, serif"
    fontSize: "clamp(1.65rem, 2.6vw, 2.25rem)"
    fontWeight: 700
    lineHeight: 1.15
    letterSpacing: "-0.012em"
  section:
    fontFamily: "Bitter, Georgia, serif"
    fontSize: "1.12rem"
    fontWeight: 700
    lineHeight: 1.15
    letterSpacing: "-0.012em"
  body:
    fontFamily: "Atkinson Hyperlegible, Segoe UI, system-ui, sans-serif"
    fontSize: "16px"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "Atkinson Hyperlegible, Segoe UI, system-ui, sans-serif"
    fontSize: "0.86rem"
    fontWeight: 700
    lineHeight: 1.3
  data:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "0.78rem"
    fontWeight: 400
    lineHeight: 1.5
rounded:
  sm: "3px"
  md: "4px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "14px"
  lg: "20px"
  xl: "32px"
components:
  button-primary:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.stone-surface}"
    rounded: "{rounded.sm}"
    padding: "8px 13px"
  button-primary-hover:
    backgroundColor: "#23352e"
    textColor: "#ffffff"
  button-secondary:
    backgroundColor: "{colors.stone-surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.sm}"
    padding: "8px 13px"
  sheet:
    backgroundColor: "{colors.stone-surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "16px"
  input:
    backgroundColor: "#fbfbf8"
    textColor: "{colors.ink}"
    rounded: "{rounded.sm}"
    padding: "8px 10px"
---

# Design System: Mini-SOC Forense

## Overview

**Creative North Star: "El perfil estratigráfico"**

La interfaz trata un expediente forense como una columna de terreno: los eventos son capas, los hallazgos son estratos con profundidad temporal y origen, y cada afirmación se ancla a una línea y un hash. El analista lee primero el perfil del caso y desciende hasta la evidencia cruda sin cambiar de lenguaje visual.

Se rechaza el panel oscuro genérico con tarjetas de métricas y neón, el disfraz de terminal y las grillas de tarjetas iguales. El mundo aporta paleta mineral fría, tipografía de boletín técnico, densidad de registro y un gesto propio —el perfil estratigráfico—; la navegación, los controles y las tablas siguen siendo los estándar de una aplicación web operativa.

**Key Characteristics:**
- Rail lateral de pizarra profunda; papel calcáreo frío como superficie de trabajo.
- Estratos semánticos de severidad: óxido, ocre, verde azulado, musgo y gris piedra.
- Bitter para títulos y cifras; Atkinson Hyperlegible para la interfaz; mono solo para logs, hashes y offsets.
- Filetes finos, sombras bajas y densidad de tabla; sin adornos decorativos.

## Colors

Paleta mineral fría con acentos semánticos de severidad; el color siempre indica estado, procedencia o selección.

### Primary / Secondary
- **Pizarra de rail** (#172420) y **pizarra elevada** (#21332C): shell de navegación y panel de marca en login.
- **Tinta** (#13201C): texto principal, botón primario y numeración de pasos.
- **Azul de referencia** (#1D587A): enlaces, foco y citas validadas.

### Neutral
- **Papel calcáreo** (#E8EBE4): fondo de la aplicación.
- **Superficie hoja** (#F5F6F1) y **hueco** (#ECEFE7): paneles, inputs y bloques de código.
- **Línea** (#C4CBC0) y **línea fuerte** (#99A49A): bordes y separadores.
- **Tinta suave** (#2D3D36) y **tinta apagada** (#4D5C55): texto secundario con contraste AA.

### Semánticos
- **Óxido crítico** (#A33A22) con tinte #F0D8D0.
- **Ocre alto** (#B36D18) con tinte #F2E2C7.
- **Verde azulado medio** (#2C6B63) con tinte #D6E5E1.
- **Musgo bajo** (#5C7A58) con tinte #DDE7D9.
- **Gris piedra neutro** (#B9C2B8): eventos sin hallazgo o estados base.

**La Regla del Estrato.** El color de severidad se usa para capas del perfil, chips, bandas de cadena y estados; nunca como decoración de fondo.

## Typography

**Display / Section:** Bitter (variable, 600–700) — slab serif de informe técnico para títulos y cifras tabulares.
**Body:** Atkinson Hyperlegible (400/700) — claridad de lectura y legibilidad en pantalla.
**Data:** monoespaciada del sistema (`ui-monospace`, `SFMono-Regular`, `Menlo`, `Consolas`) solo para líneas de log, hashes, offsets, timestamps y valores de atributos.

### Hierarchy
- **Display** (Bitter 700, clamp 1.65–2.25rem, 1.15, -0.012em): título de página y del caso.
- **Section** (Bitter 700, 1.12rem, 1.15): encabezados de hoja y tarjetas de hallazgo.
- **Title** (Atkinson 700, 0.92–0.98rem): filas, ítems de hallazgo y etiquetas de campo.
- **Body** (Atkinson 400, 1rem, 1.5, máx. 78ch en textos introductorios): prosa y descripciones.
- **Data** (mono 0.71–0.82rem, 1.5): logs, hashes, tiempos y atributos.

## Layout

- Shell de dos columnas en escritorio: rail fijo de 246px + contenido fluido con máximo 1420px y padding 26–32px.
- En ≤980px el rail se convierte en barra superior pegajosa con navegación del caso en fila desplazable; el contenido pasa a una columna y las rejillas de dos columnas se apilan.
- En ≤680px todo pasa a una columna, los formularios se apilan y las tablas anchas se desplazan horizontalmente dentro de `.table-wrap`.
- Rejillas recurrentes: panel principal + lateral (`1.42fr / 0.78fr`) en panel de caso, detalle, IA e informe; casos y evidencia usan `1.55fr / 0.65fr`.
- Ritmo de separación: 14–16px dentro de hojas, 20px entre columnas, 26px de cabecera. Filas de tabla 10×14px. Radios de 3–4px.

## Elevation & Depth

Sombra baja y estructural: `0 1px 2px rgba(19,32,28,0.06), 0 14px 30px -26px rgba(19,32,28,0.45)` en hojas y bloques abiertos. El rail y el sello de integridad usan capas tonales, no sombra. Los bloques de cadena y las notas usan borde completo y tinte de fondo; nunca una barra lateral decorativa.

## Shapes

Radios pequeños (3px controles/citas/etiquetas, 4px hojas y tarjetas). Bordes de 1px en línea o línea fuerte. Sin píldoras salvo avatar circular; sin recortes geométricos decorativos. Los chips de severidad son rectángulos de esquinas suaves tipo sello, no píldoras.

## Components

- **Botones**: primario tinta sobre superficie; secundario superficie con borde línea fuerte; fantasma sin borde; foco visible azul de 2px con offset 2px; deshabilitado al 50%.
- **Hojas**: superficie clara, borde línea, radio 4px, cabecera con título Bitter y meta a la derecha; variante `sheet-accent` con degradado verde muy suave.
- **Sello de integridad**: banda completa con icono escudo, fondo verde o rojo tinte según `verify`, detalle de evidencias/ledger/cabeza y enlace a evidencia.
- **Chips**: severidad (fondo sólido óxido para crítico; tintes con texto oscuro para el resto), triage (tintes neutros/azul/musgo/malva) y etiquetas de fuente mono con borde.
- **Perfil estratigráfico**: SVG de 132px de alto (104px en móvil) con columnas por tramo de eventos, altura proporcional a densidad y color por severidad máxima del hallazgo que cita el evento; retícula vertical sutil; revelado con clip-path de 0.75s y `prefers-reduced-motion` respetado.
- **Cadena de evidencia**: pasos numerados con banda tintada de severidad, línea cruda en mono dentro de bloque, procedencia (evidencia, línea, offset, sha256) y enlace al explorador.
- **Citas de IA**: chip de dos celdas (`hallazgo`/`evento` + id mono), enlace a la entidad; estado «Sin cita válida» en tinte crítico. Panel de borrador con etiqueta «Borrador IA» y pie de procedencia.
- **Formularios**: campos con etiqueta semibold, input blanco roto con borde línea fuerte, foco azul; ayudas en tinta apagada.
- **Navegación**: rail oscuro con ítem activo en papel; en móvil barra superior compacta + fila de secciones desplazable horizontalmente.

## Do's and Don'ts

### Do:
- **Do** usar el perfil estratigráfico y la cadena de evidencia como gestos propios de la aplicación.
- **Do** mantener el color semántico atado a severidad, estado, procedencia o selección.
- **Do** mostrar siempre la línea cruda, el hash y el offset junto a cualquier hallazgo.
- **Do** etiquetar toda salida de IA como borrador y validar sus citas contra el índice.
- **Do** respetar `prefers-reduced-motion` y mantener foco visible en todos los controles.

### Don't:
- **Don't** usar emojis como iconos ni glifos Unicode en lugar de SVG.
- **Don't** introducir CDNs, fuentes remotas ni scripts inline en la interfaz.
- **Don't** usar degradados de texto, glassmorphism decorativo, sombras duras desplazadas ni barras laterales decorativas.
- **Don't** convertir el rail o las tablas en una estética de terminal (prompts, teclas de función, líneas de comando).
- **Don't** mostrar contenido de logs o notas sin escapar; todo pasa por autoescape de Jinja2.
