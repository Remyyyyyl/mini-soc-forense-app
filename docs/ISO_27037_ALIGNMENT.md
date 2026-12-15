# Alineación con prácticas de ISO/IEC 27037

Este documento mapea de forma **honesta** qué prácticas de la guía ISO/IEC 27037:2012 (identificación, recolección, adquisición y preservación de evidencia digital) están implementadas en Mini-SOC Forense, cómo se comprueban y qué queda fuera. **No constituye una certificación, auditoría ni dictamen de cumplimiento normativo.**

El alcance es la evidencia en forma de archivos de log Linux tratada localmente con fines de análisis post-mortem.

## Mapeo

| Práctica (ISO/IEC 27037) | Implementación | Cómo comprobarlo | Límite |
|---|---|---|---|
| Identificar y clasificar la evidencia digital | Tipo de fuente declarado por nombre o `--kind` (`auth`, `sudo`, `audit`, `journald`, `syslog`); cada ingesta guarda nombre, tipo, tamaño, sha256, notas, fecha y actor | `minisoc events`, `GET /cases/{id}/evidence` | No hay validación de contenido frente a un formato formal ni catálogo de fuentes más allá de las cinco soportadas |
| Recolectar preservando el original | El archivo se copia por streaming a un blob `evidence/blobs/<sha256>` y se marca `0444`; nunca se sobrescribe un blob existente y la reingesta del mismo contenido es idempotente | `minisoc verify <id>`; permisos del blob | El original en disco del analista no se modifica, pero la herramienta no controla el medio de origen ni bloquea escritura a nivel hardware |
| Adquirir con hash criptográfico | SHA-256 calculado durante la ingesta; tamaño registrado; hash y metadatos en la entrada `EVIDENCE_INGESTED` del ledger | `verify` recalcula hash y tamaño de cada blob y los compara con el ledger | SHA-256 es adecuado; no hay firma digital ni sellado de tiempo externo |
| Mantener cadena de custodia | `ledger.jsonl` append-only con `{seq, ts, actor, action, payload, prev_hash, hash}`; cada entrada encadena el hash de la anterior. Acciones registradas: caso, ingesta, notas, triage, verificación, exportación, consultas IA | `verify` comprueba secuencia, `prev_hash` y hash recalculado de cada entrada; `minisoc show` y la UI muestran notas con su número de ledger | No registra lecturas (quién consultó) ni accesos fallidos; no hay anclaje externo de la cabeza del ledger, por lo que un atacante con control total del disco podría reescribir la cadena completa |
| Preservar la integridad de la evidencia | Los datos derivados (eventos, hallazgos, notas, triage) viven en un índice SQLite reconstruible; la verdad es el almacén + ledger; el informe incluye la verificación y un sha256 del contenido | Borrar `var/index.sqlite` y ejecutar `minisoc reindex`; el caso se reconstruye desde disco | Los blobs son de solo lectura por permisos, no por inmutabilidad WORM del sistema de archivos |
| Validar antes de procesar | La sincronización indexa solo evidencia registrada en el ledger; `verify` valida la cadena y los blobs; los parsers conservan líneas no reconocidas como eventos sin parsear en lugar de descartarlas | `verify --record`, estados de integridad en la UI, tests de manipulación | Las reglas pueden ejecutarse sobre un caso aunque `verify` no se haya lanzado en la misma sesión; el sello de integridad de la UI es una comprobación en vivo, no un precondition bloqueante para analizar, porque el análisis es derivado y revisable |
| Documentar y poder reproducir | Informes JSON/Markdown/HTML autocontenidos con evidencia, verificación, hallazgos, eventos citados y notas; cada exportación se registra con su sha256; reglas versionadas y hash del paquete; procedencia de IA en `ai_runs.jsonl` | `minisoc report`, `GET /cases/{id}/reports`, `AI_RUN` y `REPORT_EXPORTED` en el ledger | No genera un paquete de adquisición firmado ni formularios normalizados de cadena de custodia; los informes HTML/Markdown no son editables con control de versiones documental |

## Lo que deliberadamente no se afirma

- No se afirma «cumplimiento estricto», «certificación» ni «admisibilidad legal» de la evidencia o de los informes.
- No se simula una cadena de custodia física ni se cubren dispositivos, discos, memoria o redes en vivo.
- No se resuelve el sellado de tiempo confiable ni la firma con clave custodiada fuera del equipo.
- La IA local no se presenta como perito ni como fuente de verdad; su salida es un borrador con citas validadas.
- La verificación detecta manipulación parcial/local, no reescrituras completas por un atacante con control total del host y del almacenamiento (ver modelo de amenazas en `docs/ARCHITECTURE.md`).

## Mejoras razonables para acercarse más

1. Anclar periódicamente la cabeza del ledger y los hashes de informes en un medio externo (timestamping RFC 3161, firma con clave en HSM/token o copia WORM).
2. Registrar también accesos de lectura y exportaciones fallidas en un registro de auditoría separado.
3. Firmar los blobs o el manifiesto del caso con una clave del analista.
4. Añadir un modo de solo lectura forzado por sistema de archivos o almacenamiento inmutable para los blobs.
5. Exportar un paquete de adquisición con formulario, hashes y verificación reproducible fuera de la herramienta.
