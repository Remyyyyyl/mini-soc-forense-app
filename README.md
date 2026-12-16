# Mini-SOC Forense

[![CI](https://github.com/Remyyyyyl/mini-soc-forense-app/actions/workflows/ci.yml/badge.svg)](https://github.com/Remyyyyyl/mini-soc-forense-app/actions/workflows/ci.yml)

**Expediente forense local para logs Linux.** Conserva la evidencia con integridad verificable y normaliza cada evento con trazabilidad hasta la línea y el byte originales. Aplica reglas deterministas para señalar posibles indicios de exfiltración y añade un copiloto de IA local, opcional, que redacta borradores con citas validadas sin decidir hallazgos.

> Herramienta de apoyo al análisis. No es un SOC en tiempo real, no sustituye al perito y no se presenta como certificación ISO: el mapeo de prácticas está en [`docs/ISO_27037_ALIGNMENT.md`](docs/ISO_27037_ALIGNMENT.md).

**Contenido:** [Capturas](#capturas) · [Qué hace](#qué-hace) · [Inicio rápido](#inicio-rápido) · [CLI](#cli) · [Arquitectura](#arquitectura-en-dos-capas) · [Reglas](#reglas-deterministas) · [Copiloto IA](#copiloto-ia-local) · [Configuración](#configuración) · [Tests](#tests-y-calidad) · [Estructura](#estructura) · [Limitaciones](#limitaciones-conocidas) · [Licencia](#licencia)

---

## Capturas

Interfaz web con los datos sintéticos de demostración:

| Panel del caso | Eventos normalizados |
|---|---|
| ![Panel del caso](docs/screenshots/dashboard.png) | ![Eventos normalizados](docs/screenshots/events.png) |

| Hallazgos | Copiloto IA local |
|---|---|
| ![Hallazgos](docs/screenshots/findings.png) | ![Copiloto IA local](docs/screenshots/copiloto.png) |

## Qué hace

Cada archivo ingerido se guarda como blob content-addressed por `sha256`, en solo lectura. Todas las acciones quedan en un `ledger.jsonl` append-only encadenado por hash. `verify` recalcula desde cero el hash de cada blob, su tamaño y toda la cadena del ledger, y detecta manipulación de la evidencia, de `case.json` o de las entradas del ledger.

Los logs Linux se normalizan línea por línea conservando la línea cruda, `line_no`, `offset` en bytes y `sha256` de la línea; las líneas no reconocidas se guardan como eventos sin parsear. Sobre esos eventos trabajan reglas YAML versionadas y deterministas que generan hallazgos con severidad, explicación, eventos citados e ID estable. El camino crítico no usa LLM.

Los hallazgos se revisan con estados (`Nuevo`, `En revisión`, `Confirmado`, `Falso positivo`) y notas append-only que guardan autor y timestamp en el ledger. Los informes se exportan en JSON, Markdown y HTML autocontenidos, y cada exportación se registra en el ledger con el `sha256` del archivo.

El copiloto de IA local es opcional: resume el análisis, responde preguntas y propone próximos pasos. Las citas se validan contra eventos y hallazgos reales; las inventadas se descartan y la salida siempre se marca como borrador.

La web y la CLI comparten la misma capa de servicio. La autenticación es local, con sesión por cookie `HttpOnly` y roles `admin`, `analyst` y `viewer`.

## Fuentes soportadas

| Fuente | Detección por nombre | Qué extrae |
|---|---|---|
| `auth.log` | `auth.log` | Envoltura syslog + eventos `sshd`, `su`, `sudo`, PAM |
| `sudo.log` | `sudo.log` | Formato `sudo: user : TTY=… ; PWD=… ; USER=… ; COMMAND=…` y `user[pid]: comando` |
| `audit.log` | `audit.log` | Registros auditd agrupados por `msg=audit(epoch:serial)` (`SYSCALL`, `NAME`/`PATH`, `EXECVE`, `PROCTITLE`, `CWD`) |
| `syslog` | cualquier otro nombre | RFC 3164 y RFC 5424; clasifica mensajes sshd/su/sudo si aplica |
| `journald` | `.json` / `.jsonl` | NDJSON de `journalctl -o json`; reutiliza el clasificador de mensajes |

El tipo se puede forzar al ingerir con `--kind auth|sudo|audit|journald|syslog`.

## Inicio rápido

Requisitos: Python 3.11+ (probado en 3.15; CI sobre 3.11 y 3.12) y SQLite con FTS5 (incluido en Python). Todo el flujo funciona **sin IA**; el copiloto con Ollama es opcional (ver [Copiloto IA local](#copiloto-ia-local)).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Crea el primer usuario (no hay usuarios ni contraseñas por defecto)
minisoc user create admin --role admin

# 2. Crea un caso e ingiere los logs de ejemplo
minisoc case new "Incidente web01" -d "Movimiento sospechoso de datos desde web01"
minisoc case list
# Copia el ID (case-xxxxxxxx) y úsalo en los siguientes comandos:
CID=case-xxxxxxxx
for f in auth.log sudo.log audit.log journald.jsonl syslog.log; do
  minisoc ingest "$CID" "fixtures/logs/$f" --notes "Fixture sintético de demostración"
done

# 3. Revisa hallazgos, verifica y exporta
minisoc findings "$CID"
minisoc verify "$CID" --record
minisoc report "$CID" --format html -o informe.html

# 4. Abre la aplicación web
minisoc web
# http://127.0.0.1:8000
```

Los archivos de `fixtures/logs/` son **sintéticos** y sirven para demo y tests. `injection.log` contiene una línea con instrucciones maliciosas para probar la resistencia del copiloto.

Si `minisoc` no se encuentra, activa el entorno (`source .venv/bin/activate`). El puerto de la web se cambia con `minisoc web --port 8080`, y los datos se guardan en `var/` (configurable con `MINISOC_DATA_DIR`). Si el copiloto aparece como no disponible, el resto de la aplicación sigue funcionando; revisa `minisoc ai status` y la sección siguiente.

### Flujo web

- Casos: listado y creación de casos.
- Panel del caso: perfil estratigráfico de eventos, sello de integridad, hallazgos prioritarios, evidencia y actividad reciente.
- Evidencia: subida de logs, hashes, estado por blob y verificación global.
- Eventos: búsqueda FTS5 y filtros por usuario, fuente, acción, evidencia o línea; cada evento muestra su línea cruda, procedencia y campos extraídos.
- Hallazgos: filtros por severidad y triage; detalle con la evidencia que lo sustenta, notas y cambio de estado.
- Copiloto IA: resumen, preguntas y próximos pasos; historial de ejecuciones y estado del proveedor local.
- Informe: vista previa, descarga JSON/Markdown/HTML e historial de exportaciones.

## CLI

```text
minisoc case new "Título" [-d "descripción"]
minisoc case list [--json]
minisoc ingest <case_id> <archivo> [--kind auto|auth|sudo|audit|journald|syslog] [--notes "..."]
minisoc reindex [case_id]
minisoc verify [case_id] [--record] [--json]
minisoc events <case_id> [--q texto] [--user U] [--source S] [--action A] [--evidence ID] [--limit N]
minisoc findings <case_id> [--severity critical|high|medium|low] [--status ...]
minisoc show <case_id> <finding_id> [--json]
minisoc triage <case_id> <finding_id> <new|reviewing|confirmed|false_positive>
minisoc note <case_id> "texto" [--finding <finding_id>]
minisoc report <case_id> --format json|md|html [-o salida]
minisoc ai status|summary|next <case_id> [--model ...] [--base-url ...]
minisoc ai ask <case_id> "pregunta"
minisoc user create <usuario> --role admin|analyst|viewer
minisoc user list|passwd|role|delete ...
minisoc web [--host 127.0.0.1] [--port 8000]
```

`--password-stdin` permite pasar la contraseña por stdin en automatizaciones. Los comandos CLI actúan como el usuario del sistema o `MINISOC_ACTOR`.

## Arquitectura en dos capas

**Los datos de custodia están en disco** (`var/cases/<case_id>/`):

```text
case.json          metadatos del caso (contrastados con CASE_CREATED en verify)
ledger.jsonl       registro append-only de custodia, hash encadenado
evidence/blobs/    archivos originales por sha256, permisos 0444
ai_runs.jsonl      historial de consultas al copiloto (no es evidencia)
exports/           informes exportados
```

Cada entrada del ledger es `{seq, ts, actor, action, payload, prev_hash, hash}`; `hash = sha256(json_canónico)` y `prev_hash` enlaza con la anterior (`0…0` en la primera). Acciones: `CASE_CREATED`, `EVIDENCE_INGESTED`, `NOTE_ADDED`, `TRIAGE_SET`, `VERIFY_RUN`, `REPORT_EXPORTED`, `AI_RUN`.

**SQLite + FTS5 es un índice derivado y reconstruible** (`var/index.sqlite`): casos, evidencia, eventos, hallazgos, notas y estados de triage. Se puede borrar y reconstruir con `minisoc reindex`. Los usuarios viven aparte en `var/auth.sqlite`.

Detalles en [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

### Verificación: qué detecta y qué no

`verify` recalcula hashes de blobs y tamaños, recorre la cadena del ledger, comprueba `case.json` contra `CASE_CREATED` y avisa de blobs huérfanos. Detecta edición parcial de evidencia, de `case.json`, de notas/triage o del ledger. **No** puede impedir que un atacante con control total del disco reescriba todo el caso y recalcule la cadena: para una garantía fuerte habría que anclar la cabeza del ledger o los hashes de los informes fuera del equipo (timestamping externo, firma con clave en otro medio). Ver el modelo de amenazas en `docs/ARCHITECTURE.md`.

Alterar el contenido de un blob modifica su hash, por lo que deja de coincidir con la evidencia registrada y la ingesta posterior lo trataría como contenido distinto.

## Reglas deterministas

El paquete [`src/minisoc/rules/pack.yaml`](src/minisoc/rules/pack.yaml) incluye 10 reglas versionadas:

| Regla | Severidad | Tipo | Qué señala |
|---|---|---|---|
| `credential-access` | Crítico | evento | Acceso a `shadow`, `gshadow`, `sudoers`, claves SSH privadas |
| `sensitive-data-access` | Medio | evento | Acceso a `passwd`, `/home`, `/var/www`, MySQL, respaldos |
| `archive-staging` | Alto | evento | Uso de `tar`, `zip`, `gzip`, `7z`… |
| `network-exfil-tool` | Alto | evento | `scp`, `rsync`, `nc`, `curl`, `wget`, conexión marcada como exfiltración |
| `exfil-chain` | Crítico | secuencia | Acceso sensible → empaquetado → transferencia en ≤ 30 min entre pasos |
| `ssh-bruteforce` | Alto | umbral | ≥ 3 fallos SSH desde la misma IP en 120 s |
| `ssh-success-after-failures` | Crítico | secuencia | Dos fallos y luego acceso aceptado desde la misma IP en 10 min |
| `destructive-command` | Alto | evento | `rm -rf`, `mkfs`, `dd` sobre dispositivo, `shred`, `wipefs` |
| `mass-deletion` | Alto | umbral | ≥ 3 `unlink` del mismo usuario en 120 s |
| `permission-weakening` | Alto | evento | `chmod 777/666/a+rwx/o+w` o clave de cambio de permisos |

Los hallazgos son **indicios para revisar**, no veredictos. Cada regla tiene `version`; cambiar su lógica exige subirla. El ID del hallazgo se deriva del caso, regla, versión y eventos naturales (`evidence_id:línea:secuencia`), por lo que es estable al reindexar. Guía para escribir reglas nuevas en [`docs/RULES.md`](docs/RULES.md).

## Copiloto IA local

El copiloto no parsea logs, no calcula riesgo ni crea hallazgos, y tampoco escribe en el ledger de custodia. Recibe una proyección acotada del expediente y devuelve JSON con tres tareas posibles:

1. **Resumen ejecutivo** con afirmaciones citadas (`finding:…`, `event:<evidence_id>:<line_no>`).
2. **Preguntas sobre el caso** con recuperación determinista previa (búsqueda FTS5 + eventos ligados a hallazgos) y citas.
3. **Próximos pasos** sugeridos como checklist asesor.

Cada cita se valida contra el índice: las inexistentes se descartan y se listan, y las afirmaciones sin cita válida se marcan como «Sin cita válida». Cada ejecución guarda modelo, huella del prompt, hash del contexto, respuesta cruda, duración y citas en `ai_runs.jsonl`, y deja una entrada `AI_RUN` en el ledger. El texto de los logs se trata como **dato no confiable** frente a prompt injection. La salida es siempre un borrador editable, nunca evidencia.

La app funciona con el copiloto desactivado o sin conexión. Cualquier servidor compatible con `/v1/chat/completions` y `response_format: {"type": "json_object"}` sirve; el probado es **Ollama**:

1. Instala Ollama desde <https://ollama.com/download> (Linux, macOS o Windows). En Arch/Omarchy puedes usar el paquete con backend Vulkan: `sudo pacman -S ollama-vulkan` (recomendado para GPUs AMD que no están en ROCm oficial).
2. Arranca el servidor si no está ya activo (`ollama serve`) y descarga un modelo:
   ```bash
   ollama pull qwen2.5:7b   # ~4,7 GB; pensado para GPU con ~6 GB de VRAM
   # sin GPU dedicada o con poca VRAM: ollama pull qwen2.5:3b  (~1,9 GB)
   ```
3. Configura `.env` (copia `.env.example`) o exporta las variables:
   ```bash
   MINISOC_AI_ENABLED=1
   MINISOC_AI_BASE_URL=http://127.0.0.1:11434
   MINISOC_AI_MODEL=qwen2.5:7b
   MINISOC_AI_TIMEOUT=120
   ```
4. Compruébalo:
   ```bash
   minisoc ai status
   minisoc ai summary "$CID"
   minisoc ai ask "$CID" "¿Qué hizo alice entre las 10:20 y las 10:30?"
   ```

`qwen2.5:7b` es la opción recomendada en el equipo de referencia; `qwen2.5:3b` es más rápido (~5,6 s de media frente a ~11,2 s) y, como modelos pequeños, puede inventar alguna cita ocasional que el validador descarta. El mismo Ollama sirve para uso general en terminal (`ollama run qwen2.5:7b "pregunta"`) y expone una API OpenAI-compatible en `http://127.0.0.1:11434/v1` para cualquier cliente. Si usas otro servidor que requiera clave, define `MINISOC_AI_API_KEY`.

La selección de modelo se hizo con un banco reproducible sobre el equipo de referencia (Ryzen 5 5500, 31 GB RAM, GPU AMD Radeon RX 6600 8 GB vía Vulkan): ver [`docs/AI_BENCHMARK.md`](docs/AI_BENCHMARK.md) y [`docs/AI_COPILOT.md`](docs/AI_COPILOT.md). Para reevaluar:

```bash
python tools/ai_eval.py --models qwen2.5:7b,qwen2.5:3b,gemma3:4b,llama3.2:3b --json /tmp/eval.json
```

## Configuración

Copia `.env.example` a `.env`. Variables principales:

| Variable | Definición | Por defecto |
|---|---|---|
| `MINISOC_DATA_DIR` | Directorio de datos | `var/` |
| `MINISOC_SECRET_KEY` | Clave HMAC de sesiones | se genera en `var/secret.key` |
| `MINISOC_SESSION_HOURS` | Duración de sesión web | `12` |
| `MINISOC_AI_ENABLED` | Activa el copiloto | `1` |
| `MINISOC_AI_BASE_URL` | Endpoint OpenAI-compatible | `http://127.0.0.1:11434` |
| `MINISOC_AI_MODEL` | Modelo local | ver `.env.example` |
| `MINISOC_AI_TIMEOUT` | Timeout por consulta (s) | `120` |
| `MINISOC_AI_API_KEY` | Clave opcional para proveedores OpenAI-compatible | vacía |
| `MINISOC_RULES_FILE` | Paquete de reglas alternativo | incluido |
| `MINISOC_ACTOR` | Actor para CLI | usuario del sistema |

## Tests y calidad

```bash
pytest -q          # 38 tests: store, ledger, parsers, reglas, auth, reportes, IA, web
ruff check src tests
```

El repositorio incluye CI con GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) que ejecuta `ruff` y `pytest` en Python 3.11 y 3.12.

- **Unitarios**: hashing de contraseñas, sesiones, parsers por fuente, deduplicación, validación de citas de IA.
- **Integridad**: tests que manipulan blobs, ledger y `case.json` y comprueban que `verify` falla.
- **Web**: flujo completo con `TestClient` (login, subida, filtros, triage, notas, exportación, permisos por rol, IA con proveedor falso).
- **IA**: `tools/ai_eval.py` con proveedor real local; no es dependencia de CI.

## Estructura

```text
src/minisoc/
├── config.py, util.py, errors.py
├── store.py            # casos, blobs, ledger, verificación
├── parsers/            # auth/syslog, sudo, audit, journald
├── rules/              # motor de reglas + pack.yaml
├── index.py            # índice SQLite/FTS5 reconstruible
├── auth.py             # usuarios, scrypt, sesiones firmadas
├── reports.py          # JSON / Markdown / HTML
├── ai.py               # proveedor local, contexto, validación, ai_runs
├── cli.py              # interfaz de línea de comandos
└── web/                # FastAPI, plantillas Jinja2, estáticos, HTMX
fixtures/logs/          # logs sintéticos (incluye injection.log)
tools/ai_eval.py        # banco de evaluación de modelos locales
tests/                  # pytest
docs/                   # arquitectura, reglas, IA, benchmark, ISO, capturas
.github/workflows/      # CI (ruff + pytest en Python 3.11 y 3.12)
PRODUCT.md, DESIGN.md   # producto y sistema visual
LICENSE, THIRD_PARTY_NOTICES.md
```

## Limitaciones conocidas

- La aplicación web está pensada para uso local (`127.0.0.1`); no la expongas directamente a Internet sin proxy inverso, TLS y controles adicionales.
- Autenticación local sin registro público, sin recuperación de contraseña ni rate limiting; la protección CSRF se apoya en cookie `SameSite=Lax` y comprobación de `Origin`.
- SQLite es mono-equipo y no apto para acceso concurrente intenso; el ledger usa bloqueo de archivo para append.
- En syslog RFC 3164 sin año, el año se infiere a partir de la fecha de ingesta (se documenta en `attrs.ts_year_inferred`); la zona horaria del log se asume UTC salvo que el formato traiga offset.
- No hay ingesta en streaming ni vigilancia en tiempo real: el análisis es post-mortem sobre archivos.
- La cadena de custodia es local; no incluye sellado de tiempo externo ni firma con clave fuera del equipo.
- El copiloto depende de un modelo local externo; su latencia y calidad varían con el hardware y el modelo elegido.

## Documentación

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): capas, ledger, índice y modelo de amenazas.
- [`docs/RULES.md`](docs/RULES.md): reglas incluidas y cómo escribir nuevas.
- [`docs/AI_COPILOT.md`](docs/AI_COPILOT.md): diseño del copiloto, validación de citas y seguridad.
- [`docs/AI_BENCHMARK.md`](docs/AI_BENCHMARK.md): evaluación de modelos locales en el equipo de referencia.
- [`docs/ISO_27037_ALIGNMENT.md`](docs/ISO_27037_ALIGNMENT.md): mapeo de prácticas.
- [`PRODUCT.md`](PRODUCT.md) y [`DESIGN.md`](DESIGN.md): producto y sistema visual.

## Licencia

Código bajo licencia [MIT](LICENSE). Las fuentes incluidas (Atkinson Hyperlegible y Bitter, SIL OFL 1.1) y HTMX 2.0.4 (0BSD) conservan sus licencias; ver [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). Los logs de `fixtures/logs/` son sintéticos y no contienen datos reales.
