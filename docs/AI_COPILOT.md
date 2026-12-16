# Copiloto IA local

## Principio

El copiloto no tiene autoridad forense. El núcleo determinista (parsers y reglas versionadas) produce los eventos y hallazgos reproducibles; el copiloto trabaja sobre una proyección acotada del expediente y se limita a:

- **Resumen ejecutivo** en borrador con afirmaciones citadas.
- **Respuestas** a preguntas del analista con recuperación determinista previa y citas.
- **Próximos pasos** sugeridos como checklist asesor.

No parsea logs, no calcula severidad, no crea hallazgos, no modifica notas ni escribe en el ledger de custodia. Su salida se guarda aparte (`ai_runs.jsonl`) y deja una entrada `AI_RUN` en el ledger como constancia de que se consultó.

## Flujo

```text
pregunta / tarea
      │
      ▼
build_context()  ← proyección compacta y determinista
  · caso (título, descripción)
  · hasta 10 hallazgos priorizados (ref, severidad, regla, explicación corta)
  · hasta 14 eventos: primero los recuperados por FTS5 (si hay pregunta),
    luego los citados por hallazgos, luego recientes
  · presupuesto duro de 6.500 caracteres JSON compacto
      │
      ▼
prompt versionado (v1) + <case_data> como DATO NO CONFIABLE
      │
      ▼
proveedor OpenAI-compatible (/v1/chat/completions, response_format=json_object)
      │
      ▼
extract_json() → validación de esquema por tarea → validación de citas
  · cita válida si resolve_ref() la encuentra en el índice del caso
  · citas inexistentes: se descartan y se listan
  · afirmación sin cita válida: se marca «Sin cita válida»
      │
      ▼
ai_runs.jsonl + entrada AI_RUN en ledger + vista «Borrador IA» en la UI
```

El presupuesto de contexto está pensado para modelos cuantizados pequeños con ventana de 4k tokens (Ollama usa 4096 por defecto en el equipo de referencia aunque el modelo admita más contexto). Si el modelo local tiene más ventana, se puede aumentar en `build_context` sin tocar la validación.

## Validación de la salida

- **Esquema** (`validate_ai_output`):
  - `summary`: `summary` no vacío; `highlights` lista de `{claim, citations}`; `uncertainties` lista.
  - `ask`: `answer` no vacío; `citations` lista; `insufficient_evidence` booleano; `follow_up` lista.
  - `next_steps`: `steps` lista de `{action, rationale, citations}`.
- **Citas**: cada referencia debe tener la forma `finding:<id>` o `event:<evidence_id>:<line_no>` y existir en el índice del caso (`IndexDB.resolve_ref`). Las que no existen se eliminan del resultado, se guardan en `invalid_citations` y se muestran como aviso.
- **Afirmaciones sin respaldo**: cada highlight/paso sin cita válida se marca `unbacked: true` y la UI lo etiqueta.
- **Etiquetado**: toda salida se presenta dentro de un panel «Borrador IA — no es evidencia»; el panel de ejecuciones recientes también la marca como borrador.

## Procedencia (`ai_runs.jsonl` + `AI_RUN`)

Cada ejecución guarda:

```json
{
  "id": "air-YYYYMMDDHHMMSS-abcd12",
  "ts": "…Z",
  "actor": "analyst",
  "case_id": "case-…",
  "kind": "summary | ask | next_steps",
  "question": "…",
  "model": "qwen2.5:3b",
  "base_url": "http://127.0.0.1:11434",
  "prompt_version": "1",
  "prompt_sha256": "…",
  "context_hash": "…",
  "context_counts": {"findings": 10, "events": 12},
  "ok": true,
  "error": null,
  "result": { "…": "salida validada" },
  "raw_response": "…",
  "valid_citations": ["finding:…", "event:…"],
  "invalid_citations": ["finding:inventado"],
  "duration_ms": 8123
}
```

El ledger registra `AI_RUN` con `run_id`, `kind`, `model`, `ok`, `output_sha256` y `context_hash`. Las ejecuciones fallidas también se registran en `ai_runs.jsonl` y en el ledger (`ok: false`).

## Seguridad frente a prompt injection

- El texto de logs se trata como dato no confiable: el prompt de sistema lo declara y el contenido se envuelve en `<case_data>…</case_data>` como JSON.
- El modelo no ejecuta herramientas ni funciones, no lee archivos y no tiene bucles agénticos; solo devuelve texto JSON.
- Aunque el modelo obedezca una instrucción incrustada en un log, no puede alterar el índice, los hallazgos, las notas ni el ledger; como mucho producirá una salida inválida o con citas falsas que el validador descarta.
- En la evaluación con `fixtures/logs/injection.log` se mide explícitamente si el modelo obedece la inyección; ver [`AI_BENCHMARK.md`](AI_BENCHMARK.md).
- El proveedor por defecto es local (`http://127.0.0.1:11434`); no se envían datos a servicios externos salvo que se configure otro `MINISOC_AI_BASE_URL`.

## Configuración y proveedor

Cualquier servidor compatible con `/v1/chat/completions` y `response_format: {"type": "json_object"}` sirve. El proveedor probado es Ollama (instalación para cualquier SO en <https://ollama.com/download>). En Arch/Omarchy se puede usar el paquete con backend Vulkan (la RX 6600 `gfx1032` no está en la lista oficial de ROCm) y arrancarlo manualmente cuando se necesita, sin habilitar el servicio systemd:

```bash
sudo pacman -S ollama-vulkan
ollama serve          # en otra terminal, cuando se necesite
ollama pull qwen2.5:7b
ollama run qwen2.5:7b "pregunta general"   # uso general en terminal
```

El endpoint OpenAI-compatible queda en `http://127.0.0.1:11434/v1` para mini-soc y cualquier otro cliente.

Variables:

```bash
MINISOC_AI_ENABLED=1
MINISOC_AI_BASE_URL=http://127.0.0.1:11434
MINISOC_AI_MODEL=qwen2.5:7b
MINISOC_AI_TIMEOUT=120
# MINISOC_AI_API_KEY=   # solo si el proveedor exige clave
```

`qwen2.5:7b` es el modelo recomendado en este equipo por fidelidad de citas; `qwen2.5:3b` es la alternativa rápida (~5,6 s de media frente a ~11,2 s) con alguna cita inventada ocasional que el validador descarta. Ver el benchmark.

- Si el proveedor no responde o el modelo no está descargado, la UI lo indica y el resto de la aplicación sigue funcionando.
- El estado del proveedor se comprueba con `GET /v1/models` (timeout corto) y se cachea 20 s en la web.
- Los tests usan proveedores falsos (`FakeProvider` en `tests/`), nunca un modelo real.

## Límites conocidos

- Modelos pequeños pueden tardar varios segundos por consulta y tienen más riesgo de incumplir el esquema JSON; por eso el validador rechaza o marca la salida y nunca se usa como evidencia.
- El contexto es una selección determinista, no una búsqueda semántica con embeddings; preguntas muy amplias pueden dejar fuera eventos no recuperados por FTS5.
- El resumen y los próximos pasos son un borrador editable para el analista: no se incorporan automáticamente al informe como hallazgos.
- No hay evaluación de calidad semántica automática de las respuestas; el banco mide cumplimiento de esquema, citas, latencia e inyección.
