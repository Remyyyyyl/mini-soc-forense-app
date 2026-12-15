# Arquitectura

Mini-SOC Forense separa **la verdad** (archivos inmutables y ledger append-only), el **índice derivado** (SQLite + FTS5) y la **capa de presentación** (CLI y web comparten servicio). El copiloto IA está aislado del camino crítico.

## Capas

```text
CLI ─┐
     ├─► store (blobs + ledger + verificación)
Web ─┤   parsers (5 fuentes) ─► index (SQLite/FTS5)
     │   rules (YAML versionado) ─► findings
     ├─► reports (JSON/MD/HTML + ledger)
     └─► ai (proyección acotada + citas validadas + ai_runs)
```

### 1. Verdad en disco

`var/cases/<case_id>/`:

```text
case.json            {id, title, description, created_at, created_by}
ledger.jsonl         una entrada JSON canónica por línea, append-only
evidence/blobs/<sha> contenido exacto de cada archivo, chmod 0444
ai_runs.jsonl        ejecuciones del copiloto (no probatorio)
exports/             informes exportados
```

- **Identidad de evidencia**: `sha256` del contenido. `evidence_id = ev-<sha[:12]>`. Reingerir el mismo contenido devuelve la evidencia existente sin duplicar ledger.
- **Nunca se sobrescribe un blob**: si existe se comprueba su hash; si no coincide se aborta.
- **Ledger**: cada entrada es `{seq, ts, actor, action, payload, prev_hash, hash}`. `hash = sha256(json_canónico(entrada sin hash))` y `prev_hash` es el hash anterior (`0` × 64 al inicio). El append usa `fcntl.flock` y `fsync`.
- **Acciones**: `CASE_CREATED`, `EVIDENCE_INGESTED`, `NOTE_ADDED`, `TRIAGE_SET`, `VERIFY_RUN`, `REPORT_EXPORTED`, `AI_RUN`.

### 2. Índice derivado

`var/index.sqlite` contiene `cases`, `evidence`, `events`, `events_fts`, `findings`, `finding_state`, `notes`, `meta`. Se reconstruye completo desde disco con `minisoc reindex` y se resincroniza por caso tras una ingesta. `minisoc web` reconstruye al arrancar.

- **Eventos**: `case_id`, `evidence_id`, `seq`, `line_no`, `byte_offset`, `line_sha256`, `line_refs` (JSON con líneas agrupadas de auditd), `raw`, `source_kind`, `parsed`, `ts_utc`, `ts_raw`, `host`, `user`, `action`, `target`, `status`, `attrs`, `parser`, `parse_error`.
- **Provenance**: para cada evento simple `line_sha256` es el sha256 de la línea cruda con su salto de línea; `byte_offset` permite localizarla exactamente en el blob. En eventos auditd agrupados, `line_refs` lista cada línea con su offset y hash y `line_sha256` es el sha256 del texto concatenado.
- **FTS5**: índice externo propio con `raw`, `user`, `action`, `target`; la búsqueda del usuario se convierte en consulta de prefijos con tokens seguros y degrada a `LIKE` si falla.
- **Hallazgos**: derivados de eventos + reglas; incluyen copia de título, severidad y explicación para que el informe no dependa de que el paquete de reglas cambie después. ID estable `f-<sha[:12]>` a partir de `case_id|rule_id|version|evidence_id:line_no:seq` de los eventos citados.
- **Notas y triage**: se reconstruyen replicando `NOTE_ADDED` y `TRIAGE_SET` del ledger; la UI los actualiza también de forma directa tras anotar en el ledger.

### 3. Autenticación

`var/auth.sqlite` guarda usuarios (`username`, `role`, `password_hash`). Contraseñas con `scrypt` (`n=16384, r=8, p=1`, sal aleatoria de 16 bytes) en formato `scrypt$n$r$p$sal$hash`. Sesión web: cookie `HttpOnly`, `SameSite=Lax`, firmada con HMAC-SHA256 con `MINISOC_SECRET_KEY` (o `var/secret.key` generado con permisos 0600). En cada petición se verifica firma, expiración y que el usuario siga existiendo; el rol se lee de la base, no del token. Roles: `admin`, `analyst`, `viewer`. No hay registro público ni usuarios por defecto; se crean por CLI.

## Verificación (`verify`)

Pasos en `CaseStore.verify_case`:

1. Lee `ledger.jsonl` línea a línea; comprueba JSON, `seq` consecutiva, `prev_hash`, y recalcula `hash`.
2. Contrasta `case.json` con el payload de `CASE_CREATED` (`id`, `title`, `description`, `created_at`, `created_by`).
3. Para cada `EVIDENCE_INGESTED`: comprueba que existe el blob, recalcula `sha256` y tamaño y compara con el ledger. Detecta IDs duplicados.
4. Marca como aviso cualquier blob no referenciado en el ledger.
5. Con `--record` (o botón web) añade `VERIFY_RUN` al ledger si la cadena es válida.

El resultado incluye `ok`, `errors`, `warnings`, detalle por evidencia y cabeza del ledger.

## Modelo de amenazas

**Cubierto por el diseño**

- Edición, corrupción o sustitución de un blob: cambia su hash y `verify` falla.
- Edición de notas, triage, timestamps o cualquier entrada del ledger: rompe la cadena de hashes.
- Edición de `case.json`: difiere de `CASE_CREATED`.
- Pérdida del índice SQLite: se reconstruye desde el almacén.
- Inyección de prompt en logs: el copiloto trata el contenido como dato no confiable, valida citas contra el índice y su salida nunca modifica hallazgos ni ledger de custodia.
- XSS en la UI: autoescape de Jinja2 en todo contenido de logs/notas; CSP sin scripts inline ni orígenes externos.

**No cubierto (honestidad)**

- Un atacante con control total y simultáneo del directorio del caso puede reescribir blobs y recalcular todo el ledger (`prev_hash` y `hash`) porque no hay anclaje externo. Mitigación recomendada: sellar externamente la cabeza del ledger o los hashes de informes exportados (timestamping, firma con clave fuera del equipo, copia WORM).
- No hay protección a nivel de sistema operativo contra escritura en disco más allá de `chmod 0444` de los blobs; un usuario con permisos de propietario puede cambiarla.
- Auth local sin rate limiting, sin recuperación de contraseña, sin MFA; CSRF mitigado con `SameSite=Lax` y validación de `Origin`/`Host`.
- La clave de sesión y los usuarios viven en el mismo equipo; un compromiso total del host compromete también el control de acceso.
- El ledger no es una cadena de bloques ni tiene consenso: es un registro local verificable.

## Parser y normalización

- **syslog / auth**: RFC 3164 (`Mon dd hh:mm:ss host prog[pid]: msg`) y RFC 5424 (`<pri>ver ts host app procid msgid sd msg`), más líneas ISO. En RFC 3164 sin año, se infiere el año a partir de la fecha de ingesta (si la fecha resultante queda más de un día en el futuro, se resta un año) y se marca `attrs.ts_year_inferred`. El clasificador de mensajes reconoce sshd (accepted/failed/invalid/disconnect/session), sudo, su y fallos PAM.
- **sudo**: envoltura syslog, formato estructurado con `TTY/PWD/USER/COMMAND`, y formato `user[pid]: comando`. Líneas no reconocidas se guardan como eventos sin parsear.
- **audit**: agrupa por `serial`; conserva `SYSCALL`, `NAME/PATH`, `EXECVE`, `PROCTITLE`, `CWD`; traduce syscalls comunes; extrae `comm`, `exe`, `key`, `uid/auid`, rutas y estado. La acción es `audit_<syscall>` (`audit_openat`, `audit_connect`, `audit_unlink`…).
- **journald**: NDJSON; timestamp en microsegundos, host, identificador, mensaje decodificado y reutilización del clasificador de mensajes.

## Decisión sobre la IA

Se descartó usar un LLM para parsear línea a línea o calcular `risk_level`: no es reproducible, es caro, puede alucinar y mezcla datos no confiables con instrucciones. El núcleo determinista cubre esa función; la IA aporta redacción y preguntas con citas verificadas. Ver [`AI_COPILOT.md`](AI_COPILOT.md).
